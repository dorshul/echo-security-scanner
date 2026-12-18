import { sql, type Kysely } from 'kysely';
import type { Database } from '../db/database.js';

/** Opens a `running` row for one scan of one image and returns its id. */
export async function startRun(db: Kysely<Database>, imageId: number, now: Date): Promise<number> {
  const row = await db
    .insertInto('scan_runs')
    .values({ image_id: imageId, started_at: now })
    .returning('id')
    .executeTakeFirstOrThrow();
  return row.id;
}

/** Records the attempt number currently being tried (1-based). */
export async function setAttempts(
  db: Kysely<Database>,
  runId: number,
  attempts: number,
): Promise<void> {
  await db.updateTable('scan_runs').set({ attempts }).where('id', '=', runId).execute();
}

/**
 * Closes a run that was stopped by shutdown. The image's `last_scan_*` is not touched: being
 * interrupted says nothing about the image, and its last result stays what it was.
 */
export async function markRunInterrupted(
  db: Kysely<Database>,
  runId: number,
  now: Date,
): Promise<void> {
  await db
    .updateTable('scan_runs')
    .set({
      status: 'failed',
      finished_at: now,
      error_code: 'INTERRUPTED',
      error_message: 'Scanner stopped before this scan finished',
    })
    .where('id', '=', runId)
    .where('status', '=', 'running')
    .execute();
}

/**
 * Closes every run still `running`. Called at the start of each cycle, when no scan is in flight:
 * such a run belongs to a crashed process or to a scan whose result could not be saved. Nothing
 * needs recovering, because the cycle rescans every image; the rows are closed so the log stays
 * truthful. Safe because only one scanner runs at a time (see single-instance.ts).
 */
export async function closeInterruptedRuns(db: Kysely<Database>, now: Date): Promise<number> {
  const result = await db
    .updateTable('scan_runs')
    .set({
      status: 'failed',
      finished_at: now,
      error_code: 'INTERRUPTED',
      error_message: 'The scan ended without recording a result',
    })
    .where('status', '=', 'running')
    .executeTakeFirst();
  return Number(result.numUpdatedRows);
}

/**
 * Deletes finished runs older than the retention window, always keeping each image's latest
 * succeeded and latest failed run. Running rows are never touched.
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
      AND coalesce(finished_at, started_at) < ${cutoff}
      AND id NOT IN (
        SELECT DISTINCT ON (image_id, status) id
        FROM scan_runs
        WHERE status IN ('succeeded', 'failed')
        ORDER BY image_id, status, coalesce(finished_at, started_at) DESC, id DESC
      )
  `.execute(db);
  return Number(result.numAffectedRows ?? 0);
}
