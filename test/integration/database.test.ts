import { sql } from 'kysely';
import { describe, expect, inject, it } from 'vitest';
import { createDb } from '../../src/db/database.js';

describe('createDb', () => {
  it('survives the server ending an idle connection, and reconnects on the next query', async () => {
    const errors: Error[] = [];
    const db = createDb(inject('pgAdminUrl'), { onIdleError: (err) => errors.push(err) });
    const admin = createDb(inject('pgAdminUrl'));
    try {
      const { rows } = await sql<{ pid: number }>`SELECT pg_backend_pid() AS pid`.execute(db);
      const pid = rows[0]!.pid;
      // The pooled connection is now idle. Ending it from the server side (as a Postgres
      // restart or failover does) used to crash the process with an unhandled 'error' event.
      await sql`SELECT pg_terminate_backend(${pid})`.execute(admin);
      await new Promise((r) => setTimeout(r, 200));
      expect(errors).toHaveLength(1);

      const again = await sql<{ ok: number }>`SELECT 1 AS ok`.execute(db);
      expect(again.rows[0]?.ok).toBe(1);
    } finally {
      await db.destroy();
      await admin.destroy();
    }
  });
});
