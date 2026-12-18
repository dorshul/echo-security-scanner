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
