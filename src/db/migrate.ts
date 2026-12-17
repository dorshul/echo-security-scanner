import { pathToFileURL } from 'node:url';
import type { Kysely } from 'kysely';
import { Migrator } from 'kysely/migration';
import { createDb, type Database } from './database.js';
import { migrations } from './migrations/index.js';

/** Applies all pending migrations. Safe to call repeatedly. Throws if any migration fails. */
export async function runMigrations(db: Kysely<Database>): Promise<void> {
  const migrator = new Migrator({ db, provider: { getMigrations: async () => migrations } });
  const { error, results } = await migrator.migrateToLatest();
  for (const r of results ?? []) {
    if (r.status === 'Success') console.log(`migration applied: ${r.migrationName}`);
  }
  if (error) throw error instanceof Error ? error : new Error(String(error));
}

// CLI entry (`npm run migrate`, `node dist/db/migrate.js`).
async function main(): Promise<void> {
  const url = process.env['DATABASE_URL'];
  if (!url) throw new Error('DATABASE_URL is required');
  const db = createDb(url);
  try {
    await runMigrations(db);
  } finally {
    await db.destroy();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err: unknown) => {
    console.error(err);
    process.exit(1);
  });
}
