import { sql, type Kysely } from 'kysely';
import type { Database } from '../db/database.js';

/** Start of the schedule slot containing `now`: floor to a multiple of the interval since epoch. */
export function slotStart(now: Date, intervalMinutes: number): Date {
  const intervalMs = intervalMinutes * 60_000;
  return new Date(Math.floor(now.getTime() / intervalMs) * intervalMs);
}

/**
 * Inserts one pending job per active image for the current slot and returns how many were
 * inserted. Safe to call from any number of replicas (leaderless).
 *
 * `ON CONFLICT DO NOTHING` deliberately has NO conflict target: it then absorbs violations of
 * every unique index, so both guards are handled by the database, not by app code:
 *   - UNIQUE (image_id, scheduled_for): two replicas racing on the same slot;
 *   - scan_runs_one_active_per_image (partial): an older job is still pending/running (no pile-up).
 * A targeted ON CONFLICT would cover only one and raise 23505 on the other.
 *
 * Clock note: `scheduled_for` comes from the caller's `now`; `run_after` takes its DB default
 * `now()`. The two are never compared with each other, so skew between them is harmless.
 */
export async function enqueueDueScans(
  db: Kysely<Database>,
  now: Date,
  intervalMinutes: number,
  maxAttempts: number,
): Promise<number> {
  const slot = slotStart(now, intervalMinutes);
  const result = await db
    .insertInto('scan_runs')
    .columns(['image_id', 'scheduled_for', 'max_attempts'])
    .expression((eb) =>
      eb
        .selectFrom('images')
        .select([
          'images.id as image_id',
          sql<Date>`${slot}::timestamptz`.as('scheduled_for'),
          sql<number>`${maxAttempts}::int`.as('max_attempts'),
        ])
        .where('images.active', '=', true),
    )
    .onConflict((oc) => oc.doNothing())
    .executeTakeFirst();
  return Number(result.numInsertedOrUpdatedRows ?? 0);
}
