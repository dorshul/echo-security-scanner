import { sql, type Kysely } from 'kysely';
import type { Database } from '../db/database.js';

export interface ScanJob {
  id: number;
  imageId: number;
  name: string;
  tag: string;
  attempt: number;
  maxAttempts: number;
  workerId: string;
}

/**
 * Atomically claims the oldest claimable pending job (spec 6.2). `FOR UPDATE SKIP LOCKED` lets
 * concurrent workers pass over rows another worker is claiming. A null result means "nothing
 * claimable right now", not "queue empty": under READ COMMITTED a row claimed concurrently can
 * make the subquery return nothing, so callers simply poll again.
 *
 * Jobs of inactive images are skipped. The `active` filter MUST live inside the subquery: if it
 * were on the outer UPDATE..FROM, the subquery would keep picking (and locking) the oldest inactive
 * job and the outer filter would discard it, so every claim would return 0 rows and one stale job
 * would starve the whole queue.
 *
 * Time here is the DB's `now()` (claim, lock and heartbeat timestamps, run_after comparison), so
 * all workers share one clock regardless of host skew.
 */
export async function claimNextJob(
  db: Kysely<Database>,
  workerId: string,
): Promise<ScanJob | null> {
  const result = await sql<{
    id: number;
    image_id: number;
    name: string;
    tag: string;
    attempt: number;
    max_attempts: number;
  }>`
    UPDATE scan_runs AS sr
    SET status = 'running',
        locked_by = ${workerId},
        locked_at = now(),
        heartbeat_at = now(),
        attempt = sr.attempt + 1,
        started_at = now()
    FROM images AS i
    WHERE sr.id = (
        SELECT sr2.id FROM scan_runs AS sr2
        JOIN images AS img ON img.id = sr2.image_id
        WHERE sr2.status = 'pending' AND sr2.run_after <= now() AND img.active
        ORDER BY sr2.run_after, sr2.id
        LIMIT 1
        FOR UPDATE OF sr2 SKIP LOCKED
      )
      AND i.id = sr.image_id
    RETURNING sr.id, sr.image_id, i.name, i.tag, sr.attempt, sr.max_attempts
  `.execute(db);

  const row = result.rows[0];
  if (!row) return null;
  return {
    id: row.id,
    imageId: row.image_id,
    name: row.name,
    tag: row.tag,
    attempt: row.attempt,
    maxAttempts: row.max_attempts,
    workerId,
  };
}

/** Refreshes the heartbeat. False means the job is no longer running under this worker. */
export async function heartbeat(
  db: Kysely<Database>,
  jobId: number,
  workerId: string,
): Promise<boolean> {
  const result = await db
    .updateTable('scan_runs')
    .set({ heartbeat_at: sql<Date>`now()` })
    .where('id', '=', jobId)
    .where('status', '=', 'running')
    .where('locked_by', '=', workerId)
    .executeTakeFirst();
  return Number(result.numUpdatedRows) > 0;
}

/**
 * Gives back a job that was claimed but never started (shutdown began while the claim query was in
 * flight). Ownership-guarded. `attempt` is decremented because the claim incremented it but no
 * scan ran: without this, repeated restarts would burn attempts without ever trying the image.
 */
export async function releaseClaim(db: Kysely<Database>, job: ScanJob): Promise<boolean> {
  const result = await db
    .updateTable('scan_runs')
    .set({
      status: 'pending',
      locked_by: null,
      locked_at: null,
      heartbeat_at: null,
      started_at: null,
      attempt: sql<number>`attempt - 1`,
    })
    .where('id', '=', job.id)
    .where('status', '=', 'running')
    .where('locked_by', '=', job.workerId)
    .executeTakeFirst();
  return Number(result.numUpdatedRows) > 0;
}

/**
 * Recovers jobs whose worker died. Every update is conditional on `status = 'running' AND
 * heartbeat_at < cutoff`, so a job that heartbeats or finishes concurrently is never clobbered.
 *
 * Clock note: heartbeat_at is written with DB time, so callers must pass DB time as `now`. In
 * production `runSchedulerTick` reads `SELECT now()` once and passes it here, which removes
 * app/DB clock skew from the staleness check. (Tests may pass any Date.) Even a spurious reap is
 * safe: a reaped-but-alive worker is stopped by the ownership-guarded writes (spec 6.5).
 */
export async function reapStaleJobs(
  db: Kysely<Database>,
  now: Date,
  staleAfterMs: number,
): Promise<{ requeued: number; failed: number }> {
  const cutoff = new Date(now.getTime() - staleAfterMs);

  return db.transaction().execute(async (trx) => {
    const requeued = await trx
      .updateTable('scan_runs')
      .set({ status: 'pending', locked_by: null, locked_at: null, run_after: now })
      .where('status', '=', 'running')
      .where('heartbeat_at', '<', cutoff)
      .where('attempt', '<', sql<number>`max_attempts`)
      .returning('id')
      .execute();

    const failed = await trx
      .updateTable('scan_runs')
      .set({
        status: 'failed',
        error_code: 'WORKER_LOST',
        error_message: 'Worker stopped sending heartbeats and attempts are exhausted',
        finished_at: now,
      })
      .where('status', '=', 'running')
      .where('heartbeat_at', '<', cutoff)
      .where('attempt', '>=', sql<number>`max_attempts`)
      .returning(['image_id', 'error_message'])
      .execute();

    for (const run of failed) {
      await trx
        .updateTable('images')
        .set({
          last_scan_status: 'failed',
          last_scan_at: now,
          last_scan_error: `WORKER_LOST: ${run.error_message}`,
        })
        .where('id', '=', run.image_id)
        .execute();
    }

    return { requeued: requeued.length, failed: failed.length };
  });
}

/**
 * Deletes finished (succeeded/failed) runs older than the retention window, always keeping each
 * image's latest succeeded and latest failed run. Pending and running runs are never touched.
 */
export async function pruneScanRuns(
  db: Kysely<Database>,
  now: Date,
  retentionDays: number,
): Promise<number> {
  const cutoff = new Date(now.getTime() - retentionDays * 86_400_000);
  const result = await sql`
    DELETE FROM scan_runs
    WHERE status IN ('succeeded', 'failed')
      AND coalesce(finished_at, created_at) < ${cutoff}
      AND id NOT IN (
        SELECT DISTINCT ON (image_id, status) id
        FROM scan_runs
        WHERE status IN ('succeeded', 'failed')
        ORDER BY image_id, status, coalesce(finished_at, created_at) DESC, id DESC
      )
  `.execute(db);
  return Number(result.numAffectedRows ?? 0);
}
