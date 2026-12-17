import { randomBytes } from 'node:crypto';
import { sql, type Kysely } from 'kysely';
import { inject } from 'vitest';
import { createDb, type Database } from '../../src/db/database.js';
import { runMigrations } from '../../src/db/migrate.js';

export interface TestDb {
  db: Kysely<Database>;
  destroy(): Promise<void>;
}

/**
 * Creates a fresh, migrated database on the shared testcontainers Postgres. Each caller gets its
 * own database, so test files can run in parallel workers without seeing each other's rows.
 */
export async function createTestDb(): Promise<TestDb> {
  const adminUrl = inject('pgAdminUrl');
  const name = `test_${randomBytes(6).toString('hex')}`;

  const admin = createDb(adminUrl);
  await sql.raw(`CREATE DATABASE ${name}`).execute(admin);
  await admin.destroy();

  const url = new URL(adminUrl);
  url.pathname = `/${name}`;
  const db = createDb(url.toString());
  await runMigrations(db);

  return {
    db,
    async destroy() {
      await db.destroy();
      const cleanup = createDb(adminUrl);
      try {
        await sql.raw(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`).execute(cleanup);
      } finally {
        await cleanup.destroy();
      }
    },
  };
}
