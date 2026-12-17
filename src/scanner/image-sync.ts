import type { Kysely } from 'kysely';
import type { Database } from '../db/database.js';
import type { ImageRef } from '../shared/image-ref.js';

/**
 * Makes the `images` table mirror the configured list. Configured images are upserted as active;
 * every other image becomes inactive, its findings are deleted and its current scan state is
 * reset (findings are current state only, and only active images are served). `scan_runs` stay
 * for history. All in one transaction.
 */
export async function syncImages(db: Kysely<Database>, refs: ImageRef[]): Promise<void> {
  const unique = [...new Map(refs.map((r) => [`${r.name}\u0000${r.tag}`, r])).values()];

  await db.transaction().execute(async (trx) => {
    let keepIds: number[] = [];
    if (unique.length > 0) {
      const rows = await trx
        .insertInto('images')
        .values(unique.map((r) => ({ name: r.name, tag: r.tag, active: true })))
        .onConflict((oc) => oc.columns(['name', 'tag']).doUpdateSet({ active: true }))
        .returning('id')
        .execute();
      keepIds = rows.map((r) => r.id);
    }

    const removedQuery = trx.selectFrom('images').select('id');
    const removedIds = await (
      keepIds.length > 0 ? removedQuery.where('id', 'not in', keepIds) : removedQuery
    ).execute();
    if (removedIds.length === 0) return;
    const ids = removedIds.map((r) => r.id);

    // Also forget the image's current scan state. Without this, a re-added image whose rescan
    // produces the same findings hash would short-circuit (changed=false) and never re-insert the
    // findings deleted below, reading as succeeded with 0 CVEs. Cached SBOMs (`image_sboms`) are
    // keyed by digest and stay valid, so they are kept.
    await trx
      .updateTable('images')
      .set({
        active: false,
        current_digest: null,
        current_findings_hash: null,
        last_scan_at: null,
        last_scan_status: null,
        last_scan_error: null,
        last_success_at: null,
      })
      .where('id', 'in', ids)
      .execute();
    await trx.deleteFrom('findings').where('image_id', 'in', ids).execute();
  });
}
