import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { sql, type Kysely } from 'kysely';
import type { Database } from '../../src/db/database.js';
import { runMigrations } from '../../src/db/migrate.js';
import { createTestDb } from '../helpers/test-db.js';

let db: Kysely<Database>;
let destroy: () => Promise<void>;

beforeAll(async () => {
  ({ db, destroy } = await createTestDb());
});
afterAll(async () => {
  await destroy();
});

async function insertImage(name: string): Promise<number> {
  const row = await db
    .insertInto('images')
    .values({ name, tag: 'latest' })
    .returning('id')
    .executeTakeFirstOrThrow();
  return row.id;
}

const slotA = new Date('2026-01-01T00:00:00Z');
const slotB = new Date('2026-01-01T00:15:00Z');

describe('schema', () => {
  it('applies migrations idempotently', async () => {
    await runMigrations(db);
    await runMigrations(db);
  });

  it('returns bigint ids as numbers', async () => {
    const id = await insertImage('bigint-check');
    expect(typeof id).toBe('number');
  });

  it('orders the severity enum', async () => {
    const r = await sql<{
      m: string;
    }>`select max(s) as m from unnest(array['LOW','CRITICAL','HIGH']::severity[]) s`.execute(db);
    expect(r.rows[0]?.m).toBe('CRITICAL');
  });

  it('allows only one active scan_run per image', async () => {
    const imageId = await insertImage('one-active');
    await db.insertInto('scan_runs').values({ image_id: imageId, scheduled_for: slotA }).execute();
    await expect(
      db.insertInto('scan_runs').values({ image_id: imageId, scheduled_for: slotB }).execute(),
    ).rejects.toMatchObject({ code: '23505' });
  });

  it('skips both duplicate slot and active-job conflicts with targetless ON CONFLICT DO NOTHING', async () => {
    const imageId = await insertImage('on-conflict');
    const insert = (scheduledFor: Date) =>
      db
        .insertInto('scan_runs')
        .values({ image_id: imageId, scheduled_for: scheduledFor })
        .onConflict((oc) => oc.doNothing())
        .execute();
    await insert(slotA);
    await insert(slotA); // same slot: unique (image_id, scheduled_for)
    await insert(slotB); // different slot but an active run exists: partial unique index
    const rows = await db
      .selectFrom('scan_runs')
      .select('id')
      .where('image_id', '=', imageId)
      .execute();
    expect(rows).toHaveLength(1);
  });

  it('allows a new run once the previous one has finished', async () => {
    const imageId = await insertImage('after-finish');
    await db.insertInto('scan_runs').values({ image_id: imageId, scheduled_for: slotA }).execute();
    await db
      .updateTable('scan_runs')
      .set({ status: 'succeeded' })
      .where('image_id', '=', imageId)
      .execute();
    await db.insertInto('scan_runs').values({ image_id: imageId, scheduled_for: slotB }).execute();
  });

  it('rejects duplicate findings on the unique key', async () => {
    const imageId = await insertImage('dup-findings');
    await db.insertInto('vulnerabilities').values({ id: 'CVE-2021-0001' }).execute();
    const finding = {
      image_id: imageId,
      vulnerability_id: 'CVE-2021-0001',
      package_name: 'openssl',
      installed_version: '1.0',
      severity: 'HIGH' as const,
      target: 'os-pkgs/debian',
      scan_run_id: 1,
    };
    await db.insertInto('findings').values(finding).execute();
    await expect(db.insertInto('findings').values(finding).execute()).rejects.toMatchObject({
      code: '23505',
    });
  });
});
