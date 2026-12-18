import { describe, expect, it } from 'vitest';
import { inject } from 'vitest';
import pino from 'pino';
import { acquireScannerLock } from '../../src/scanner/single-instance.js';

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
});
