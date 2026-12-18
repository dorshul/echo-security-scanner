import { sql } from 'kysely';
import { describe, expect, inject, it } from 'vitest';
import { createDb } from '../../src/db/database.js';
import pino from 'pino';
import { acquireScannerLock, SCANNER_LOCK_KEY } from '../../src/scanner/single-instance.js';

const logger = pino({ level: 'silent' });

describe('acquireScannerLock', () => {
  it('lets one scanner hold the lock; a second stands by and takes over after release', async () => {
    const databaseUrl = inject('pgAdminUrl');
    const onLost = () => {};
    const first = await acquireScannerLock({
      databaseUrl,
      retryMs: 50,
      signal: new AbortController().signal,
      logger,
      onLost,
    });
    expect(first).not.toBeNull();

    let secondAcquired = false;
    const second = acquireScannerLock({
      databaseUrl,
      retryMs: 50,
      signal: new AbortController().signal,
      logger,
      onLost,
    }).then((lock) => {
      secondAcquired = true;
      return lock;
    });

    await new Promise((r) => setTimeout(r, 200));
    expect(secondAcquired).toBe(false); // standing by

    await first!.release();
    const lock2 = await second;
    expect(lock2).not.toBeNull();
    await lock2!.release();
  });

  it('returns null when shutdown starts while standing by', async () => {
    const databaseUrl = inject('pgAdminUrl');
    const holder = await acquireScannerLock({
      databaseUrl,
      retryMs: 50,
      signal: new AbortController().signal,
      logger,
      onLost: () => {},
    });
    const stop = new AbortController();
    const waiting = acquireScannerLock({
      databaseUrl,
      retryMs: 50,
      signal: stop.signal,
      logger,
      onLost: () => {},
    });
    setTimeout(() => stop.abort(), 100);
    expect(await waiting).toBeNull();
    await holder!.release();
  });

  it('reports a lost lock connection once, and lets a standby take over', async () => {
    const databaseUrl = inject('pgAdminUrl');
    const lost: Error[] = [];
    const lock = await acquireScannerLock({
      databaseUrl,
      retryMs: 50,
      heartbeatMs: 50,
      signal: new AbortController().signal,
      logger,
      onLost: (err) => lost.push(err),
    });
    const admin = createDb(databaseUrl);
    try {
      await sql`
        SELECT pg_terminate_backend(pid) FROM pg_locks
        WHERE locktype = 'advisory' AND objid = ${SCANNER_LOCK_KEY} AND granted`.execute(admin);
      await new Promise((r) => setTimeout(r, 300));
      expect(lost).toHaveLength(1);

      const standby = await acquireScannerLock({
        databaseUrl,
        retryMs: 50,
        signal: new AbortController().signal,
        logger,
        onLost: () => {},
      });
      expect(standby).not.toBeNull();
      await standby!.release();
    } finally {
      await lock!.release();
      await admin.destroy();
    }
  });

  it('does not report a loss after a normal release', async () => {
    const lost: Error[] = [];
    const lock = await acquireScannerLock({
      databaseUrl: inject('pgAdminUrl'),
      retryMs: 50,
      heartbeatMs: 20,
      signal: new AbortController().signal,
      logger,
      onLost: (err) => lost.push(err),
    });
    await lock!.release();
    await new Promise((r) => setTimeout(r, 100));
    expect(lost).toEqual([]);
  });
});
