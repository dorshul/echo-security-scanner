import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { sql, type Kysely } from 'kysely';
import pino from 'pino';
import type { Database } from '../../src/db/database.js';
import { claimNextJob } from '../../src/scanner/queue.js';
import { ScanError } from '../../src/scanner/errors.js';
import { syncImages } from '../../src/scanner/image-sync.js';
import type { ScanOutcome } from '../../src/scanner/persist.js';
import type { ScanJob } from '../../src/scanner/queue.js';
import { enqueueDueScans } from '../../src/scanner/scheduler.js';
import { runSchedulerTick } from '../../src/scanner/scheduler-loop.js';
import { ScanWorker } from '../../src/scanner/worker.js';
import { createTestDb } from '../helpers/test-db.js';

let db: Kysely<Database>;
let destroy: () => Promise<void>;

beforeAll(async () => {
  ({ db, destroy } = await createTestDb());
});
afterAll(async () => {
  await destroy();
});
beforeEach(async () => {
  await db.deleteFrom('scan_runs').execute();
  await db.deleteFrom('findings').execute();
  await db.deleteFrom('images').execute();
});

const D1 = 'sha256:' + '1'.repeat(64);
const outcome = (): ScanOutcome => ({
  findings: [],
  digest: D1,
  sbomGenerated: false,
  digestCheckError: null,
  trivyDbVersion: null,
});

interface LogLine {
  level: number;
  msg: string;
  [k: string]: unknown;
}
function captureLogger() {
  const lines: LogLine[] = [];
  const logger = pino(
    { level: 'debug' },
    {
      write: (s: string) => {
        lines.push(JSON.parse(s) as LogLine);
      },
    },
  );
  return { logger, lines };
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}

async function waitFor(cond: () => boolean | Promise<boolean>, timeoutMs = 15_000): Promise<void> {
  const start = Date.now();
  while (!(await cond())) {
    if (Date.now() - start > timeoutMs) throw new Error('waitFor timed out');
    await new Promise((r) => setTimeout(r, 10));
  }
}

async function seedJobs(n: number): Promise<void> {
  await syncImages(
    db,
    Array.from({ length: n }, (_, i) => ({ name: `img${i}`, tag: 'latest' })),
  );
  await enqueueDueScans(db, new Date(), 15, 3);
}

async function runs() {
  return db.selectFrom('scan_runs').selectAll().orderBy('id').execute();
}

function makeWorker(
  scan: (job: ScanJob) => Promise<ScanOutcome>,
  over: Partial<ConstructorParameters<typeof ScanWorker>[0]> = {},
) {
  const { logger, lines } = captureLogger();
  const worker = new ScanWorker({
    db,
    workerId: 'test-worker',
    concurrency: 2,
    pollIntervalMs: 20,
    heartbeatIntervalMs: 50,
    backoffMs: [30_000, 120_000],
    scan,
    logger,
    ...over,
  });
  return { worker, lines };
}

describe('ScanWorker', () => {
  it('never exceeds the concurrency limit and finishes every job', async () => {
    await seedJobs(6);
    let inFlight = 0;
    let max = 0;
    const { worker } = makeWorker(async () => {
      inFlight++;
      max = Math.max(max, inFlight);
      await new Promise((r) => setTimeout(r, 50));
      inFlight--;
      return outcome();
    });
    worker.start();
    await waitFor(async () => (await runs()).every((r) => r.status === 'succeeded'));
    await worker.stop(5_000);
    expect(max).toBe(2);
    expect(await runs()).toHaveLength(6);
  });

  it('sends a transient ScanError back to pending with attempt 1 and a future run_after', async () => {
    await seedJobs(1);
    const { worker, lines } = makeWorker(async () => {
      throw new ScanError('RATE_LIMITED', 'slow down', { transient: true });
    });
    worker.start();
    await waitFor(async () => (await runs())[0]?.error_code === 'RATE_LIMITED');
    await worker.stop(5_000);
    const [run] = await runs();
    expect(run?.status).toBe('pending');
    expect(run?.attempt).toBe(1);
    expect(run?.run_after.getTime()).toBeGreaterThan(Date.now() + 10_000);
    const line = lines.find((l) => l.msg === 'scan job finished');
    expect(line).toMatchObject({
      status: 'pending',
      errorCode: 'RATE_LIMITED',
      attempt: 1,
      image: 'img0:latest',
    });
  });

  it('records a plain Error as UNKNOWN and retries it', async () => {
    await seedJobs(1);
    const { worker } = makeWorker(async () => {
      throw new Error('boom');
    });
    worker.start();
    await waitFor(async () => (await runs())[0]?.error_code === 'UNKNOWN');
    await worker.stop(5_000);
    const [run] = await runs();
    expect(run?.status).toBe('pending');
    expect(run?.error_message).toContain('boom');
  });

  it('marks a permanent failure as failed', async () => {
    await seedJobs(1);
    const { worker } = makeWorker(async () => {
      throw new ScanError('IMAGE_NOT_FOUND', 'gone', { transient: false });
    });
    worker.start();
    await waitFor(async () => (await runs())[0]?.status === 'failed');
    await worker.stop(5_000);
  });

  it('keeps heartbeating a long scan', async () => {
    await seedJobs(1);
    const gate = deferred();
    const { worker } = makeWorker(async () => {
      await gate.promise;
      return outcome();
    });
    worker.start();
    await waitFor(async () => {
      const r = (await runs())[0];
      return !!r?.heartbeat_at && !!r.started_at && r.heartbeat_at > r.started_at;
    });
    gate.resolve();
    await waitFor(async () => (await runs())[0]?.status === 'succeeded');
    await worker.stop(5_000);
  });

  it('stop() stops claiming and waits for in-flight jobs', async () => {
    await seedJobs(3);
    const gate = deferred();
    let calls = 0;
    const { worker } = makeWorker(async () => {
      calls++;
      await gate.promise;
      return outcome();
    });
    worker.start();
    await waitFor(() => calls === 2);
    let stopped = false;
    const stopping = worker.stop(10_000).then(() => (stopped = true));
    await new Promise((r) => setTimeout(r, 150));
    expect(stopped).toBe(false);
    gate.resolve();
    await stopping;
    const all = await runs();
    expect(all.filter((r) => r.status === 'succeeded')).toHaveLength(2);
    expect(all.filter((r) => r.status === 'pending')).toHaveLength(1);
    expect(calls).toBe(2);
  });

  it('stop() returns at the deadline even if a job is still running, leaving it to the reaper', async () => {
    await seedJobs(1);
    const gate = deferred();
    let started = false;
    const { worker } = makeWorker(async () => {
      started = true;
      await gate.promise;
      return outcome();
    });
    worker.start();
    await waitFor(() => started);
    await worker.stop(100);
    expect((await runs())[0]?.status).toBe('running');
    // no heartbeat timer may survive stop(): the heartbeat must stay frozen
    const before = (await runs())[0]?.heartbeat_at;
    await new Promise((r) => setTimeout(r, 300));
    expect((await runs())[0]?.heartbeat_at).toEqual(before);
    gate.resolve();
    await waitFor(async () => (await runs())[0]?.status === 'succeeded');
  });

  it('a reaped job logs a warning, stops heartbeating, and the late result writes nothing', async () => {
    await seedJobs(1);
    const gate = deferred();
    let started = false;
    const { worker, lines } = makeWorker(async () => {
      started = true;
      await gate.promise;
      return outcome();
    });
    worker.start();
    await waitFor(() => started);
    await db
      .updateTable('scan_runs')
      .set({
        status: 'pending',
        locked_by: null,
        locked_at: null,
        run_after: new Date(Date.now() + 3_600_000),
      })
      .execute();
    await waitFor(() => lines.some((l) => l.level === 40 && /heartbeat/i.test(l.msg)));
    gate.resolve();
    await waitFor(() => lines.some((l) => l.msg === 'scan job finished'));
    await worker.stop(5_000);
    expect((await runs())[0]?.status).toBe('pending');
    expect(lines.find((l) => l.msg === 'scan job finished')).toMatchObject({
      status: 'not_applied',
      level: 40,
    });
  });

  it('logs failed IMAGE_INACTIVE when the image is removed mid-scan', async () => {
    await seedJobs(1);
    const { worker, lines } = makeWorker(async () => {
      await syncImages(db, []); // image removed from the config while the scan runs
      return outcome();
    });
    worker.start();
    await waitFor(() => lines.some((l) => l.msg === 'scan job finished'));
    await worker.stop(5_000);
    expect((await runs())[0]).toMatchObject({ status: 'failed', error_code: 'IMAGE_INACTIVE' });
    expect(lines.find((l) => l.msg === 'scan job finished')).toMatchObject({
      status: 'failed',
      errorCode: 'IMAGE_INACTIVE',
    });
  });

  it('survives a throw inside persist: logs it, frees the slot, keeps working', async () => {
    await seedJobs(2);
    const { worker, lines } = makeWorker(
      async (job) =>
        job.name === 'img0'
          ? ({ ...outcome(), findings: null } as unknown as ScanOutcome)
          : outcome(),
      { concurrency: 1 },
    );
    worker.start();
    await waitFor(async () => (await runs()).some((r) => r.status === 'succeeded'));
    await worker.stop(5_000);
    const all = await runs();
    expect(all.find((r) => r.status === 'running')).toBeDefined();
    expect(lines.some((l) => l.level === 50)).toBe(true);
  });
});

describe('ScanWorker re-claim and shutdown races', () => {
  it('a reaped job re-claimed by the SAME worker: first result discarded, second owns the row', async () => {
    await seedJobs(1);
    const gates = [deferred(), deferred()];
    const digests = ['sha256:' + 'a'.repeat(64), 'sha256:' + 'b'.repeat(64)];
    let calls = 0;
    const { worker, lines } = makeWorker(async () => {
      const i = calls++;
      await gates[i]!.promise;
      return { ...outcome(), digest: digests[i]! };
    });
    worker.start();
    await waitFor(() => calls === 1);
    const firstOwner = (await runs())[0]?.locked_by;
    // reaped, immediately claimable again
    await sql`UPDATE scan_runs SET status='pending', locked_by=NULL, locked_at=NULL, run_after=now()`.execute(
      db,
    );
    await waitFor(() => calls === 2);
    const owner = (await runs())[0]?.locked_by;
    expect(owner).toBeTruthy();
    expect(owner).not.toBe(firstOwner);

    gates[0]!.resolve();
    await waitFor(() => lines.some((l) => l.msg === 'scan job finished'));
    expect(lines.find((l) => l.msg === 'scan job finished')).toMatchObject({
      status: 'not_applied',
    });
    let row = (await runs())[0]!;
    expect(row.status).toBe('running');
    expect(row.locked_by).toBe(owner);
    expect(row.image_digest).toBeNull();

    gates[1]!.resolve();
    await waitFor(async () => (await runs())[0]?.status === 'succeeded');
    await worker.stop(5_000);
    row = (await runs())[0]!;
    expect(row.image_digest).toBe(digests[1]);
  });

  it('stop() is prompt even with a long poll interval', async () => {
    const { worker } = makeWorker(async () => outcome(), { pollIntervalMs: 60_000 });
    worker.start();
    await new Promise((r) => setTimeout(r, 100));
    const started = Date.now();
    await worker.stop(10_000);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('a job claimed after stop() began is released, not started', async () => {
    await seedJobs(1);
    const gate = deferred();
    let claimStarted = false;
    let scans = 0;
    const { worker } = makeWorker(
      async () => {
        scans++;
        return outcome();
      },
      {
        claim: async (d, id) => {
          claimStarted = true;
          await gate.promise;
          return claimNextJob(d, id);
        },
      },
    );
    worker.start();
    await waitFor(() => claimStarted);
    const stopping = worker.stop(5_000);
    gate.resolve();
    await stopping;
    expect(scans).toBe(0);
    const row = (await runs())[0]!;
    expect(row.status).toBe('pending');
    expect(row.locked_by).toBeNull();
    expect(row.attempt).toBe(0);
  });
});

describe('runSchedulerTick', () => {
  it('enqueues due scans and reaps stale jobs using the database clock', async () => {
    await syncImages(db, [
      { name: 'a', tag: '1' },
      { name: 'b', tag: '1' },
    ]);
    const [a] = await db.selectFrom('images').select('id').where('name', '=', 'a').execute();
    await db
      .insertInto('scan_runs')
      .values({
        image_id: a!.id,
        scheduled_for: new Date('2020-01-01T00:00:00Z'),
        status: 'running',
        attempt: 1,
        max_attempts: 3,
        locked_by: 'dead',
        heartbeat_at: sql<Date>`now() - interval '10 minutes'`,
      } as never)
      .execute();

    const { logger } = captureLogger();
    const res = await runSchedulerTick(
      db,
      { scanIntervalMinutes: 15, scanMaxAttempts: 3, staleAfterMs: 120_000 },
      logger,
    );
    expect(res.requeued).toBe(1);
    // image a's reaped job is pending again (one active job per image), so only b gets a new job
    expect(res.enqueued).toBe(1);
    const all = await runs();
    expect(all.map((r) => r.status).sort()).toEqual(['pending', 'pending']);
  });
});
