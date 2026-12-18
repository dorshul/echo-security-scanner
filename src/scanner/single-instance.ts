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
 * `onLost` is called if the lock connection breaks; the caller should exit, because another
 * scanner may now take the lock.
 */
export async function acquireScannerLock(opts: {
  databaseUrl: string;
  retryMs: number;
  signal: AbortSignal;
  logger: Logger;
  onLost: (err: Error) => void;
}): Promise<ScannerLock | null> {
  const client = new pg.Client({ connectionString: opts.databaseUrl });
  await client.connect();
  let released = false;
  client.on('error', (err) => {
    if (!released) opts.onLost(err);
  });

  let waitingLogged = false;
  while (!opts.signal.aborted) {
    const { rows } = await client.query<{ ok: boolean }>('SELECT pg_try_advisory_lock($1) AS ok', [
      SCANNER_LOCK_KEY,
    ]);
    if (rows[0]?.ok) {
      return {
        release: async () => {
          released = true;
          await client.query('SELECT pg_advisory_unlock($1)', [SCANNER_LOCK_KEY]).catch(() => {});
          await client.end();
        },
      };
    }
    if (!waitingLogged) {
      opts.logger.warn('another scanner is running; standing by until it stops');
      waitingLogged = true;
    }
    await abortableSleep(opts.retryMs, opts.signal);
  }
  released = true;
  await client.end();
  return null;
}
