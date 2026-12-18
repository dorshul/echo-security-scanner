import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import pino from 'pino';
import type { Database } from '../../src/db/database.js';
import { runCycle, runScanLoop, scanWithRetries, type CycleDeps } from '../../src/scanner/cycle.js';
import { ScanError } from '../../src/scanner/errors.js';
import { syncImages } from '../../src/scanner/image-sync.js';
import type { ScanOutcome } from '../../src/scanner/persist.js';
import type { Finding, ScanTarget } from '../../src/scanner/types.js';
import { createTestDb } from '../helpers/test-db.js';

let db: Kysely<Database>;
let destroy: () => Promise<void>;
const logger = pino({ level: 'silent' });

beforeAll(async () => {
  ({ db, destroy } = await createTestDb());
});
afterAll(async () => {
  await destroy();
});
beforeEach(async () => {
  await db.deleteFrom('findings').execute();
  await db.deleteFrom('scan_runs').execute();
  await db.deleteFrom('images').execute();
});

const finding: Finding = {
  vulnerabilityId: 'CVE-2021-0001',
  packageName: 'openssl',
  installedVersion: '1.0',
  fixedVersion: '1.1',
  severity: 'HIGH',
  severitySource: 'nvd',
  target: 'os-pkgs/debian',
  packagePath: '',
  title: 't',
  primaryUrl: null,
};
const ok = (findings: Finding[] = [finding]): ScanOutcome => ({
  findings,
  digest: 'sha256:abc',
  sbomGenerated: false,
  digestCheckError: null,
  trivyDbVersion: '2',
});
const transient = () => new ScanError('NETWORK', 'net down', { transient: true });
const permanent = () => new ScanError('IMAGE_NOT_FOUND', 'gone', { transient: false });

async function seed(n: number): Promise<ScanTarget[]> {
  await syncImages(
    db,
    Array.from({ length: n }, (_, i) => ({ name: `img${i}`, tag: 'latest' })),
  );
  const rows = await db
    .selectFrom('images')
    .select(['id as imageId', 'name', 'tag'])
    .orderBy('name')
    .execute();
  return rows;
}

function deps(over: Partial<CycleDeps> & Pick<CycleDeps, 'scan'>): CycleDeps & {
  sleeps: number[];
} {
  const sleeps: number[] = [];
  return {
    db,
    concurrency: 2,
    maxAttempts: 3,
    backoffMs: [30_000, 120_000],
    logger,
    signal: new AbortController().signal,
    random: () => 0.5,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
    sleeps,
    ...over,
  };
}

const runs = () => db.selectFrom('scan_runs').selectAll().orderBy('id').execute();
const imageOf = (id: number) =>
  db.selectFrom('images').selectAll().where('id', '=', id).executeTakeFirstOrThrow();

describe('scanWithRetries', () => {
  it('records a succeeded run with attempts 1 and stores findings', async () => {
    const [img] = await seed(1);
    const d = deps({ scan: async () => ok() });
    expect(await scanWithRetries(d, img!)).toBe('succeeded');
    expect(await runs()).toMatchObject([{ status: 'succeeded', attempts: 1, findings_count: 1 }]);
    expect((await imageOf(img!.imageId)).last_scan_status).toBe('succeeded');
  });

  it('retries a temporary error after the backoff, then succeeds', async () => {
    const [img] = await seed(1);
    let calls = 0;
    const d = deps({
      scan: async () => {
        if (++calls < 3) throw transient();
        return ok();
      },
    });
    expect(await scanWithRetries(d, img!)).toBe('succeeded');
    expect(d.sleeps).toEqual([30_000, 120_000]); // random 0.5 = no jitter offset
    expect(await runs()).toMatchObject([{ status: 'succeeded', attempts: 3 }]);
  });

  it('gives up after maxAttempts and keeps the previous findings', async () => {
    const [img] = await seed(1);
    await scanWithRetries(deps({ scan: async () => ok() }), img!);
    const d = deps({ scan: async () => Promise.reject(transient()) });
    expect(await scanWithRetries(d, img!)).toBe('failed');
    expect(d.sleeps).toHaveLength(2);
    const last = (await runs()).at(-1);
    expect(last).toMatchObject({ status: 'failed', attempts: 3, error_code: 'NETWORK' });
    expect(await db.selectFrom('findings').select('id').execute()).toHaveLength(1);
    expect(await imageOf(img!.imageId)).toMatchObject({
      last_scan_status: 'failed',
      last_scan_error: 'NETWORK: net down',
    });
  });

  it('does not retry a permanent error', async () => {
    const [img] = await seed(1);
    const d = deps({ scan: async () => Promise.reject(permanent()) });
    expect(await scanWithRetries(d, img!)).toBe('failed');
    expect(d.sleeps).toEqual([]);
    expect(await runs()).toMatchObject([{ attempts: 1, error_code: 'IMAGE_NOT_FOUND' }]);
  });

  it('treats a plain Error as a temporary UNKNOWN error', async () => {
    const [img] = await seed(1);
    const d = deps({ maxAttempts: 2, scan: async () => Promise.reject(new Error('boom')) });
    expect(await scanWithRetries(d, img!)).toBe('failed');
    expect(d.sleeps).toHaveLength(1);
    expect((await runs())[0]).toMatchObject({ error_code: 'UNKNOWN', attempts: 2 });
  });

  it('a scan killed by shutdown is closed as INTERRUPTED, not recorded as a failure', async () => {
    const [img] = await seed(1);
    const stop = new AbortController();
    const d = deps({
      signal: stop.signal,
      scan: async () => {
        stop.abort();
        throw new ScanError('INTERRUPTED', 'killed', { transient: false });
      },
    });
    expect(await scanWithRetries(d, img!)).toBe('interrupted');
    expect(await runs()).toMatchObject([{ status: 'failed', error_code: 'INTERRUPTED' }]);
    expect((await imageOf(img!.imageId)).last_scan_status).toBeNull();
  });

  it('on shutdown during a retry wait, closes the run as INTERRUPTED without failing the image', async () => {
    const [img] = await seed(1);
    const stop = new AbortController();
    const d = deps({
      signal: stop.signal,
      scan: async () => Promise.reject(transient()),
      sleep: async () => {
        stop.abort();
      },
    });
    expect(await scanWithRetries(d, img!)).toBe('interrupted');
    expect(await runs()).toMatchObject([{ status: 'failed', error_code: 'INTERRUPTED' }]);
    expect((await imageOf(img!.imageId)).last_scan_status).toBeNull();
  });
});

describe('runCycle', () => {
  it('first closes runs a previous scan left open (e.g. its result could not be saved)', async () => {
    const [img] = await seed(1);
    const left = await db
      .insertInto('scan_runs')
      .values({ image_id: img!.imageId })
      .returning('id')
      .executeTakeFirstOrThrow();
    await runCycle(deps({ scan: async () => ok() }));
    const row = await db
      .selectFrom('scan_runs')
      .selectAll()
      .where('id', '=', left.id)
      .executeTakeFirstOrThrow();
    expect(row).toMatchObject({ status: 'failed', error_code: 'INTERRUPTED' });
    expect((await runs()).filter((r) => r.status === 'running')).toEqual([]);
  });

  it('scans every active image with at most `concurrency` in flight', async () => {
    await seed(5);
    await syncImages(
      db,
      [0, 1, 2, 3].map((i) => ({ name: `img${i}`, tag: 'latest' })),
    ); // img4 inactive
    let inFlight = 0;
    let maxInFlight = 0;
    const scanned: string[] = [];
    const d = deps({
      concurrency: 2,
      scan: async (image) => {
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        await new Promise((r) => setTimeout(r, 20));
        inFlight--;
        scanned.push(image.name);
        return ok();
      },
    });
    expect(await runCycle(d)).toEqual({ succeeded: 4, failed: 0, interrupted: 0, error: 0 });
    expect(maxInFlight).toBe(2);
    expect(scanned.sort()).toEqual(['img0', 'img1', 'img2', 'img3']);
  });

  it('one failing image does not stop the others', async () => {
    await seed(3);
    const d = deps({
      scan: async (image) => {
        if (image.name === 'img1') throw permanent();
        return ok();
      },
    });
    expect(await runCycle(d)).toEqual({ succeeded: 2, failed: 1, interrupted: 0, error: 0 });
  });

  it('starts no new image after shutdown begins', async () => {
    await seed(4);
    const stop = new AbortController();
    const d = deps({
      concurrency: 1,
      signal: stop.signal,
      scan: async () => {
        stop.abort();
        return ok();
      },
    });
    const result = await runCycle(d);
    expect(result.succeeded).toBe(1);
    expect(await runs()).toHaveLength(1);
  });
});

describe('runScanLoop', () => {
  it('runs immediately, waits the rest of the interval, and never overlaps cycles', async () => {
    const stop = new AbortController();
    let t = 0;
    const waits: number[] = [];
    const cycleDurations = [100, 2_000];
    let cycles = 0;
    await runScanLoop({
      intervalMs: 1_000,
      signal: stop.signal,
      logger,
      clock: () => t,
      cycle: async () => {
        t += cycleDurations[cycles++] ?? 0;
      },
      sleep: async (ms) => {
        waits.push(ms);
        if (waits.length === 2) stop.abort();
      },
    });
    // Cycle 1 took 100 ms: wait 900. Cycle 2 took 2 s (longer than the interval): start at once.
    expect(waits).toEqual([900, 0]);
    expect(cycles).toBe(2);
  });

  it('keeps looping after a cycle throws', async () => {
    const stop = new AbortController();
    let cycles = 0;
    await runScanLoop({
      intervalMs: 10,
      signal: stop.signal,
      logger,
      cycle: async () => {
        if (++cycles === 1) throw new Error('db down');
      },
      sleep: async () => {
        if (cycles === 2) stop.abort();
      },
    });
    expect(cycles).toBe(2);
  });
});
