import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import type { Database } from '../../src/db/database.js';
import { syncImages } from '../../src/scanner/image-sync.js';
import { getSbom, saveSbom } from '../../src/scanner/sbom-store.js';
import { createTestDb } from '../helpers/test-db.js';

let db: Kysely<Database>;
let destroy: () => Promise<void>;
let imageId: number;

beforeAll(async () => {
  ({ db, destroy } = await createTestDb());
});
afterAll(async () => {
  await destroy();
});
beforeEach(async () => {
  await db.deleteFrom('images').execute();
  await syncImages(db, [{ name: 'img', tag: 'latest' }]);
  imageId = (await db.selectFrom('images').select('id').executeTakeFirstOrThrow()).id;
});

const P = 'linux/amd64';

describe('sbom store', () => {
  it('returns null when nothing is stored', async () => {
    expect(await getSbom(db, 'sha256:a', P)).toBeNull();
  });

  it('save then get returns equivalent JSON', async () => {
    const doc = JSON.stringify({ bomFormat: 'CycloneDX', components: [{ name: 'x' }] });
    await saveSbom(db, { imageId, digest: 'sha256:a', platform: P, sbomJson: doc });
    expect(JSON.parse((await getSbom(db, 'sha256:a', P))!)).toEqual(JSON.parse(doc));
    expect(await getSbom(db, 'sha256:a', 'linux/arm64')).toBeNull();
  });

  it('saving the same digest twice is a no-op', async () => {
    const save = () =>
      saveSbom(db, { imageId, digest: 'sha256:a', platform: P, sbomJson: '{"v":1}' });
    await save();
    await save();
    expect(await db.selectFrom('image_sboms').selectAll().execute()).toHaveLength(1);
  });

  it('a new digest removes the old digest row for that image only', async () => {
    await syncImages(db, [
      { name: 'img', tag: 'latest' },
      { name: 'other', tag: 'latest' },
    ]);
    const other = await db
      .selectFrom('images')
      .select('id')
      .where('name', '=', 'other')
      .executeTakeFirstOrThrow();
    await saveSbom(db, { imageId, digest: 'sha256:a', platform: P, sbomJson: '{"v":1}' });
    await saveSbom(db, { imageId: other.id, digest: 'sha256:z', platform: P, sbomJson: '{"v":9}' });
    await saveSbom(db, { imageId, digest: 'sha256:b', platform: P, sbomJson: '{"v":2}' });
    expect(await getSbom(db, 'sha256:a', P)).toBeNull();
    expect(await getSbom(db, 'sha256:b', P)).not.toBeNull();
    expect(await getSbom(db, 'sha256:z', P)).not.toBeNull();
  });
});
