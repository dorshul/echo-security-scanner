import type { Kysely } from 'kysely';
import type { Logger } from 'pino';
import type { Database } from '../db/database.js';
import { formatImageRef } from '../shared/image-ref.js';
import { toScanError, type ScanError } from './errors.js';
import { persistScanFailure, persistScanSuccess, type ScanOutcome } from './persist.js';
import { closeInterruptedRuns, markRunInterrupted, setAttempts, startRun } from './run-log.js';
import type { ScanTarget } from './types.js';

export interface CycleDeps {
  db: Kysely<Database>;
  scan: (image: ScanTarget) => Promise<ScanOutcome>;
  /** How many images are scanned at the same time. */
  concurrency: number;
  /** Total tries per image per cycle, including the first. */
  maxAttempts: number;
  /** Wait before retry n (1-based) is `backoffMs[n-1]`, the last value reused, with ±20% jitter. */
  backoffMs: number[];
  logger: Logger;
  /** Aborted on shutdown: no new image is started and retry waits end early. */
  signal: AbortSignal;
  now?: () => Date;
  random?: () => number;
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
}

export type ImageResult = 'succeeded' | 'failed' | 'interrupted' | 'error';

export interface CycleResult {
  succeeded: number;
  failed: number;
  interrupted: number;
  error: number;
}

/** Resolves after `ms`, or early (without throwing) when `signal` is aborted. */
export function abortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const done = (): void => {
      clearTimeout(timer);
      signal.removeEventListener('abort', done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener('abort', done, { once: true });
  });
}

/** Runs `fn` over `items` with at most `limit` running at once; stops taking items once `stop()`. */
async function forEachLimit<T>(
  items: T[],
  limit: number,
  stop: () => boolean,
  fn: (item: T) => Promise<void>,
): Promise<void> {
  let next = 0;
  const lane = async (): Promise<void> => {
    while (next < items.length && !stop()) {
      const item = items[next++] as T;
      await fn(item);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, lane));
}

/**
 * Scans one image: opens a run, tries up to `maxAttempts` times (retrying only temporary errors,
 * after a jittered backoff), then records the outcome. Never throws: a database error while
 * recording is logged and returns 'error' (the run stays `running` and is closed as INTERRUPTED at
 * the next startup; the next cycle rescans the image anyway).
 */
export async function scanWithRetries(deps: CycleDeps, image: ScanTarget): Promise<ImageResult> {
  const { db, logger, signal } = deps;
  const now = deps.now ?? (() => new Date());
  const random = deps.random ?? Math.random;
  const sleep = deps.sleep ?? abortableSleep;
  const ref = formatImageRef(image);
  const startedAt = Date.now();

  try {
    const runId = await startRun(db, image.imageId, now());
    const run = { runId, imageId: image.imageId };

    for (let attempt = 1; ; attempt++) {
      await setAttempts(db, runId, attempt);
      let error: ScanError;
      try {
        const outcome = await deps.scan(image);
        const { changed } = await persistScanSuccess(db, run, outcome, now());
        logger.info(
          {
            image: ref,
            status: 'succeeded',
            changed,
            sbomGenerated: outcome.sbomGenerated,
            attempts: attempt,
            durationMs: Date.now() - startedAt,
          },
          'scan finished',
        );
        return 'succeeded';
      } catch (e) {
        error = toScanError(e);
      }

      const canRetry = error.transient && attempt < deps.maxAttempts;
      if (canRetry && !signal.aborted) {
        const base = deps.backoffMs[Math.min(attempt - 1, deps.backoffMs.length - 1)] ?? 0;
        const waitMs = Math.round(base * (0.8 + 0.4 * random()));
        logger.warn(
          { image: ref, errorCode: error.code, attempt, waitMs },
          'scan failed, retrying',
        );
        await sleep(waitMs, signal);
        if (!signal.aborted) continue;
      }
      // Shutdown cut this scan short (a pending retry, or Trivy killed): that says nothing about
      // the image, so the run is closed as interrupted and the image's status is left alone.
      if (signal.aborted && (canRetry || error.code === 'INTERRUPTED')) {
        await markRunInterrupted(db, runId, now());
        logger.info({ image: ref }, 'scan interrupted by shutdown');
        return 'interrupted';
      }

      await persistScanFailure(db, run, error, now());
      logger.warn(
        {
          image: ref,
          status: 'failed',
          errorCode: error.code,
          attempts: attempt,
          durationMs: Date.now() - startedAt,
        },
        'scan finished',
      );
      return 'failed';
    }
  } catch (err) {
    logger.error({ err, image: ref }, 'could not record scan result');
    return 'error';
  }
}

/**
 * One cycle: every active image, `concurrency` at a time. It first closes runs still `running`
 * (from a crashed process, or a scan whose result could not be saved). That is safe because
 * no scan is in flight between cycles, and the single-scanner lock rules out another process.
 */
export async function runCycle(deps: CycleDeps): Promise<CycleResult> {
  const closed = await closeInterruptedRuns(deps.db, (deps.now ?? (() => new Date()))());
  if (closed > 0) deps.logger.info({ closed }, 'closed scan runs left open');

  const images = await deps.db
    .selectFrom('images')
    .select(['id as imageId', 'name', 'tag'])
    .where('active', '=', true)
    .orderBy('name')
    .orderBy('tag')
    .execute();

  const result: CycleResult = { succeeded: 0, failed: 0, interrupted: 0, error: 0 };
  await forEachLimit(
    images,
    deps.concurrency,
    () => deps.signal.aborted,
    async (image) => {
      result[await scanWithRetries(deps, image)]++;
    },
  );
  return result;
}

export interface ScanLoopOptions {
  intervalMs: number;
  signal: AbortSignal;
  /** One cycle plus housekeeping. A throw is logged and the loop keeps going. */
  cycle: () => Promise<void>;
  logger: Logger;
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  clock?: () => number;
}

/**
 * Runs a cycle now, then one every `intervalMs`, measured start to start. A cycle that takes
 * longer than the interval is followed immediately by the next one, never overlapped by it.
 */
export async function runScanLoop(opts: ScanLoopOptions): Promise<void> {
  const sleep = opts.sleep ?? abortableSleep;
  const clock = opts.clock ?? Date.now;
  while (!opts.signal.aborted) {
    const started = clock();
    try {
      await opts.cycle();
    } catch (err) {
      opts.logger.error({ err }, 'scan cycle failed');
    }
    const waitMs = Math.max(0, opts.intervalMs - (clock() - started));
    await sleep(waitMs, opts.signal);
  }
}
