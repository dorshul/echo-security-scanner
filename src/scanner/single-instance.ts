import pg from 'pg';
import type { Logger } from 'pino';
import { abortableSleep } from './cycle.js';

/** Arbitrary constant naming "the scanner" lock; any other app using this DB must not reuse it. */
export const SCANNER_LOCK_KEY = 7_201_812;

export interface ScannerLock {
  release(): Promise<void>;
}

/**
 * Makes sure only one scanner process scans at a time. Two scanners would scan every image twice
 * and race on replacing the same image's findings.
 *
 * Uses a Postgres session-level advisory lock held on a dedicated connection for the process's
 * lifetime: if the process dies, its connection closes and Postgres releases the lock by itself.
 * A second scanner waits on standby, retrying every `retryMs`, and takes over when the first one
 * goes away. Returns null if `signal` aborts while waiting.
 *
 * `onLost` is called once if the held lock's connection breaks, or stops answering a heartbeat (a
 * connection dropped silently by the network raises no error by itself). The caller should stop
 * scanning at once, because a standby may take the lock.
 */
export async function acquireScannerLock(opts: {
  databaseUrl: string;
  retryMs: number;
  /** How often the held lock's connection is checked. */
  heartbeatMs?: number;
  signal: AbortSignal;
  logger: Logger;
  onLost: (err: Error) => void;
}): Promise<ScannerLock | null> {
  const heartbeatMs = opts.heartbeatMs ?? 15_000;
  const client = new pg.Client({ connectionString: opts.databaseUrl });
  await client.connect();
  let held = false;
  let done = false;
  let heartbeat: NodeJS.Timeout | undefined;
  // While on standby there is no lock to lose: a broken connection makes the next lock query
  // throw out of this function instead.
  const lost = (err: Error): void => {
    if (done || !held) return;
    done = true;
    clearInterval(heartbeat);
    void client.end().catch(() => {});
    opts.onLost(err);
  };
  client.on('error', lost);
  client.on('end', () => lost(new Error('scanner lock connection closed')));

  let waitingLogged = false;
  while (!opts.signal.aborted) {
    const { rows } = await client.query<{ ok: boolean }>('SELECT pg_try_advisory_lock($1) AS ok', [
      SCANNER_LOCK_KEY,
    ]);
    if (rows[0]?.ok) {
      held = true;
      // The timeout is what catches a silently dropped connection: the query never answers,
      // and TCP alone would take hours to give up.
      heartbeat = setInterval(() => {
        let timer: NodeJS.Timeout | undefined;
        const timeout = new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error('scanner lock heartbeat timed out')),
            heartbeatMs,
          );
        });
        Promise.race([client.query('SELECT 1'), timeout])
          .catch((err: Error) => lost(err))
          .finally(() => clearTimeout(timer));
      }, heartbeatMs);
      heartbeat.unref();
      return {
        release: async () => {
          if (done) return;
          done = true;
          clearInterval(heartbeat);
          await client.query('SELECT pg_advisory_unlock($1)', [SCANNER_LOCK_KEY]).catch(() => {});
          await client.end().catch(() => {});
        },
      };
    }
    if (!waitingLogged) {
      opts.logger.warn('another scanner is running; standing by until it stops');
      waitingLogged = true;
    }
    await abortableSleep(opts.retryMs, opts.signal);
  }
  done = true;
  await client.end();
  return null;
}
