import { sql, type Kysely } from 'kysely';
import type { Logger } from 'pino';
import type { Database } from '../db/database.js';
import type { Config } from '../shared/config.js';
import { pruneScanRuns, reapStaleJobs } from './queue.js';
import { enqueueDueScans } from './scheduler.js';

/** The database's clock. The reaper compares against `heartbeat_at`, which is written by DB `now()`. */
async function dbNow(db: Kysely<Database>): Promise<Date> {
  const { rows } = await sql<{ now: Date }>`SELECT now() AS now`.execute(db);
  return rows[0]!.now;
}

export interface TickResult {
  enqueued: number;
  requeued: number;
  failed: number;
}

/**
 * One scheduler tick (spec 6.1 / 6.2): enqueue due scans, then recover jobs of dead workers.
 * Both use a single `SELECT now()` from Postgres, so app/DB clock skew cannot make the reaper
 * misjudge a live worker's heartbeat as stale (or a dead one as alive).
 */
export async function runSchedulerTick(
  db: Kysely<Database>,
  config: Pick<Config, 'scanIntervalMinutes' | 'scanMaxAttempts' | 'staleAfterMs'>,
  logger: Logger,
): Promise<TickResult> {
  const now = await dbNow(db);
  const enqueued = await enqueueDueScans(
    db,
    now,
    config.scanIntervalMinutes,
    config.scanMaxAttempts,
  );
  const { requeued, failed } = await reapStaleJobs(db, now, config.staleAfterMs);
  if (enqueued > 0 || requeued > 0 || failed > 0) {
    logger.info({ enqueued, requeued, failed }, 'scheduler tick');
  } else {
    logger.debug('scheduler tick: nothing to do');
  }
  return { enqueued, requeued, failed };
}

/** Deletes old finished runs (keeps each image's latest succeeded and failed run). */
export async function runPrune(
  db: Kysely<Database>,
  config: Pick<Config, 'scanRunRetentionDays'>,
  logger: Logger,
): Promise<number> {
  const deleted = await pruneScanRuns(db, await dbNow(db), config.scanRunRetentionDays);
  if (deleted > 0) logger.info({ deleted }, 'pruned old scan runs');
  return deleted;
}
