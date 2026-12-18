import { createServer, connect, type Socket } from 'node:net';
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

  it('notices a connection the network drops silently (no error, no close), via the heartbeat', async () => {
    // A TCP proxy to Postgres that can stop forwarding without closing anything, as a dropped
    // network path does. Only the heartbeat timing out can notice that.
    const target = new URL(inject('pgAdminUrl'));
    const sockets: Socket[] = [];
    let blackholed = false;
    const proxy = createServer((client) => {
      const upstream = connect(Number(target.port), target.hostname);
      sockets.push(client, upstream);
      client.on('data', (d) => blackholed || upstream.write(d));
      upstream.on('data', (d) => blackholed || client.write(d));
      client.on('error', () => {});
      upstream.on('error', () => {});
    });
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r));
    const via = new URL(target);
    via.hostname = '127.0.0.1';
    via.port = String((proxy.address() as { port: number }).port);

    const lost: Error[] = [];
    const lock = await acquireScannerLock({
      databaseUrl: via.toString(),
      retryMs: 50,
      heartbeatMs: 100,
      signal: new AbortController().signal,
      logger,
      onLost: (err) => lost.push(err),
    });
    try {
      expect(lock).not.toBeNull();
      blackholed = true;
      await new Promise((r) => setTimeout(r, 500));
      expect(lost).toHaveLength(1);
    } finally {
      await lock!.release();
      for (const s of sockets) s.destroy();
      await new Promise((r) => proxy.close(r));
    }
  });
});
