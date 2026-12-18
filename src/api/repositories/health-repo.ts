import { sql, type Kysely } from 'kysely';
import type { Database } from '../../db/database.js';

export interface ScannerHealth {
  lastSuccessAt: Date | null;
  imagesOk: number;
  imagesFailing: number;
}

/** One round trip: also doubles as the database reachability check. */
export async function getScannerHealth(db: Kysely<Database>): Promise<ScannerHealth> {
  const row = await db
    .selectFrom('images')
    .where('active', '=', true)
    .select([
      sql<Date | null>`max(last_success_at)`.as('last_success_at'),
      sql<number>`count(*) filter (where last_scan_status = 'succeeded')`.as('images_ok'),
      sql<number>`count(*) filter (where last_scan_status = 'failed')`.as('images_failing'),
    ])
    .executeTakeFirstOrThrow();

  return {
    lastSuccessAt: row.last_success_at,
    imagesOk: Number(row.images_ok),
    imagesFailing: Number(row.images_failing),
  };
}
