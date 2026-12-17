import type { Kysely } from 'kysely';
import type { Database } from '../db/database.js';

/** Returns the stored CycloneDX document for `(digest, platform)` as JSON text, or null. */
export async function getSbom(
  db: Kysely<Database>,
  digest: string,
  platform: string,
): Promise<string | null> {
  const row = await db
    .selectFrom('image_sboms')
    .select('sbom')
    .where('digest', '=', digest)
    .where('platform', '=', platform)
    .executeTakeFirst();
  if (!row) return null;
  // jsonb comes back parsed by `pg`; callers want the text to write to a temp file for Trivy.
  return JSON.stringify(row.sbom);
}

/**
 * Stores the SBOM for `(digest, platform)` and prunes the image's SBOMs for other digests (only the
 * current digest's SBOM is kept, spec 7). One transaction, so there is never a moment with the
 * old one deleted and the new one missing. The insert ignores an existing `(digest, platform)`
 * row: SBOMs are content-addressed, so a concurrent writer stored the same document.
 */
export async function saveSbom(
  db: Kysely<Database>,
  sbom: { imageId: number; digest: string; platform: string; sbomJson: string },
): Promise<void> {
  await db.transaction().execute(async (trx) => {
    await trx
      .insertInto('image_sboms')
      .values({
        digest: sbom.digest,
        platform: sbom.platform,
        image_id: sbom.imageId,
        sbom: sbom.sbomJson,
      })
      .onConflict((oc) => oc.columns(['digest', 'platform']).doNothing())
      .execute();
    await trx
      .deleteFrom('image_sboms')
      .where('image_id', '=', sbom.imageId)
      .where('digest', '!=', sbom.digest)
      .execute();
  });
}
