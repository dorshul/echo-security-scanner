import type { Kysely } from 'kysely';
import type { Logger } from 'pino';
import type { Database } from '../db/database.js';
import { formatImageRef } from '../shared/image-ref.js';
import { toScanError, type ScanError } from './errors.js';
import { persistScanFailure, persistScanSuccess, type ScanOutcome } from './persist.js';
import { claimNextJob, heartbeat, releaseClaim, type ScanJob } from './queue.js';

export interface ScanWorkerOptions {
  db: Kysely<Database>;
  workerId: string;
  concurrency: number;
  pollIntervalMs: number;
  heartbeatIntervalMs: number;
  backoffMs: number[];
  scan: (job: ScanJob) => Promise<ScanOutcome>;
  logger: Logger;
  /** Claim function; defaults to `claimNextJob`. Injectable so tests can hold a claim in flight. */
  claim?: (db: Kysely<Database>, lockOwner: string) => Promise<ScanJob | null>;
  /** Clock for persisted timestamps (defaults to the app clock). */
  now?: () => Date;
}

/**
 * Keeps up to `concurrency` scan jobs in flight (spec 6.2). Every promise it creates is handled:
 * `runJob` never rejects, and the claim loop catches its own errors, so nothing can surface as an
 * unhandled rejection.
 */
export class ScanWorker {
  private readonly opts: ScanWorkerOptions;
  private readonly inFlight = new Set<Promise<void>>();
  private readonly heartbeatTimers = new Set<NodeJS.Timeout>();
  private claimSeq = 0;
  private stopping = false;
  private loop: Promise<void> | null = null;
  private wake: (() => void) | null = null;

  constructor(opts: ScanWorkerOptions) {
    this.opts = opts;
  }

  start(): void {
    if (this.loop) return;
    this.loop = this.run();
  }

  /**
   * Stops claiming immediately, then waits for in-flight jobs for up to `deadlineMs`. Returns even
   * if jobs are still running (the reaper recovers them); heartbeat timers are always cleared so
   * the process can exit.
   */
  async stop(deadlineMs: number): Promise<void> {
    this.stopping = true;
    this.wake?.();
    let deadline: NodeJS.Timeout | undefined;
    const timedOut = new Promise<void>((resolve) => {
      deadline = setTimeout(resolve, deadlineMs);
    });
    const drained = (async () => {
      await this.loop;
      while (this.inFlight.size > 0) await Promise.all([...this.inFlight]);
    })();
    try {
      await Promise.race([drained, timedOut]);
    } finally {
      clearTimeout(deadline);
      for (const t of this.heartbeatTimers) clearInterval(t);
      this.heartbeatTimers.clear();
    }
  }

  private async run(): Promise<void> {
    const { db, workerId, concurrency, pollIntervalMs, logger } = this.opts;
    while (!this.stopping) {
      if (this.inFlight.size >= concurrency) {
        await Promise.race(this.inFlight);
        continue;
      }
      let job: ScanJob | null = null;
      try {
        // A unique lock owner per claim: if this job is reaped and re-claimed by this same process,
        // the first run's late result is still refused by the ownership guard.
        job = await (this.opts.claim ?? claimNextJob)(db, `${workerId}#${++this.claimSeq}`);
      } catch (err) {
        logger.error({ err }, 'failed to claim a scan job');
      }
      if (!job) {
        // null means "nothing claimable right now", not "queue empty": poll again later.
        await this.sleep(pollIntervalMs);
        continue;
      }
      if (this.stopping) {
        // Claimed while stop() was in flight: don't start it, hand it back right away.
        try {
          await releaseClaim(db, job);
        } catch (err) {
          logger.error({ err, jobId: job.id }, 'failed to release claim on shutdown; reaper will');
        }
        break;
      }
      const p: Promise<void> = this.runJob(job).finally(() => this.inFlight.delete(p));
      this.inFlight.add(p);
    }
  }

  private sleep(ms: number): Promise<void> {
    if (this.stopping) return Promise.resolve();
    return new Promise((resolve) => {
      const done = (): void => {
        clearTimeout(timer);
        this.wake = null;
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.wake = done;
    });
  }

  private startHeartbeat(job: ScanJob): NodeJS.Timeout {
    const { db, heartbeatIntervalMs, logger } = this.opts;
    let busy = false;
    const timer = setInterval(() => {
      if (busy) return;
      busy = true;
      heartbeat(db, job.id, job.workerId)
        .then((owned) => {
          if (!owned) {
            logger.warn(
              { jobId: job.id, image: formatImageRef(job) },
              'heartbeat refused: job was reaped or re-claimed; its result will be discarded',
            );
            clearInterval(timer);
            this.heartbeatTimers.delete(timer);
          }
        })
        .catch((err: unknown) => {
          logger.warn({ err, jobId: job.id }, 'heartbeat failed, will retry');
        })
        .finally(() => {
          busy = false;
        });
    }, heartbeatIntervalMs);
    this.heartbeatTimers.add(timer);
    return timer;
  }

  /** Runs one claimed job to completion. Never rejects. */
  private async runJob(job: ScanJob): Promise<void> {
    const { db, logger, backoffMs } = this.opts;
    const now = this.opts.now ?? (() => new Date());
    const image = formatImageRef(job);
    const startedAt = Date.now();
    const hb = this.startHeartbeat(job);
    try {
      let outcome: ScanOutcome | null = null;
      let error: ScanError | null = null;
      try {
        outcome = await this.opts.scan(job);
      } catch (e) {
        error = toScanError(e);
      }

      if (outcome) {
        // App clock: only feeds finished_at/backoff timestamps, never ownership or reaping.
        const res = await persistScanSuccess(db, job, outcome, now());
        const fields = {
          image,
          jobId: job.id,
          // The image may have been deactivated mid-scan: then the run ends failed IMAGE_INACTIVE.
          status: res.applied ? res.status : 'not_applied',
          changed: res.changed,
          sbomGenerated: outcome.sbomGenerated,
          durationMs: Date.now() - startedAt,
          errorCode: res.applied && res.status === 'failed' ? 'IMAGE_INACTIVE' : null,
          attempt: job.attempt,
        };
        if (res.applied) logger.info(fields, 'scan job finished');
        else logger.warn(fields, 'scan job finished');
      } else if (error) {
        const res = await persistScanFailure(db, job, error, now(), { backoffMs });
        const fields = {
          image,
          jobId: job.id,
          status: res.applied ? res.status : 'not_applied',
          changed: false,
          sbomGenerated: false,
          durationMs: Date.now() - startedAt,
          errorCode: error.code,
          attempt: job.attempt,
        };
        if (res.applied) logger.info(fields, 'scan job finished');
        else logger.warn(fields, 'scan job finished');
      }
    } catch (err) {
      // e.g. database unavailable while persisting. The job stays `running`; once its heartbeats
      // stop, the reaper requeues it. Not rethrown: one bad job must not take the loop down.
      logger.error({ err, jobId: job.id, image }, 'failed to persist scan result');
    } finally {
      clearInterval(hb);
      this.heartbeatTimers.delete(hb);
    }
  }
}
