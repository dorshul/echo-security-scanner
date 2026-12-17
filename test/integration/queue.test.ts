import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import type { Database, ScanStatus } from '../../src/db/database.js';
import { syncImages } from '../../src/scanner/image-sync.js';
import { enqueueDueScans } from '../../src/scanner/scheduler.js';
import {
  claimNextJob,
  heartbeat,
  pruneScanRuns,
  reapStaleJobs,
  type ScanJob,
} from '../../src/scanner/queue.js';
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
  await db.deleteFrom('images').execute();
});

const NOW = new Date('2026-12-17T12:00:00Z');
const minutesAgo = (m: number) => new Date(NOW.getTime() - m * 60_000);
const daysAgo = (d: number) => new Date(NOW.getTime() - d * 86_400_000);

async function seedImages(n: number): Promise<number[]> {
  await syncImages(
    db,
    Array.from({ length: n }, (_, i) => ({ name: `img${i}`, tag: 'latest' })),
  );
  const rows = await db.selectFrom('images').select('id').orderBy('id').execute();
  return rows.map((r) => r.id);
}

async function insertRun(
  imageId: number,
  slot: Date,
  values: Partial<{
    status: ScanStatus;
    attempt: number;
    heartbeat_at: Date;
    locked_by: string;
    finished_at: Date;
  }>,
): Promise<number> {
  const row = await db
    .insertInto('scan_runs')
    .values({ image_id: imageId, scheduled_for: slot, ...values })
    .returning('id')
    .executeTakeFirstOrThrow();
  return row.id;
}

async function getRun(id: number) {
  return db.selectFrom('scan_runs').selectAll().where('id', '=', id).executeTakeFirstOrThrow();
}

describe('claimNextJob', () => {
  it('claims a pending job: running, attempt 1, locked, joined to image name/tag', async () => {
    await seedImages(1);
    await enqueueDueScans(db, NOW, 15, 3);
    const job = await claimNextJob(db, 'w1');
    expect(job).toMatchObject({
      name: 'img0',
      tag: 'latest',
      attempt: 1,
      maxAttempts: 3,
      workerId: 'w1',
    });
    const run = await getRun(job!.id);
    expect(run.status).toBe('running');
    expect(run.attempt).toBe(1);
    expect(run.locked_by).toBe('w1');
    expect(run.heartbeat_at).not.toBeNull();
    expect(run.started_at).not.toBeNull();
    expect(await claimNextJob(db, 'w2')).toBeNull();
  });

  it('does not claim jobs whose run_after is in the future', async () => {
    const [id] = await seedImages(1);
    const runId = await insertRun(id!, NOW, {});
    await db
      .updateTable('scan_runs')
      .set({ run_after: new Date(Date.now() + 3_600_000) })
      .where('id', '=', runId)
      .execute();
    expect(await claimNextJob(db, 'w1')).toBeNull();
  });

  it('skips jobs of inactive images without starving active ones', async () => {
    const [inactive, active] = await seedImages(2);
    await insertRun(inactive!, NOW, {});
    await insertRun(active!, NOW, {});
    await db
      .updateTable('scan_runs')
      .set({ run_after: new Date(Date.now() - 3_600_000) })
      .where('image_id', '=', inactive!)
      .execute();
    await db
      .updateTable('scan_runs')
      .set({ run_after: new Date(Date.now() - 60_000) })
      .where('image_id', '=', active!)
      .execute();
    await db.updateTable('images').set({ active: false }).where('id', '=', inactive!).execute();

    const job = await claimNextJob(db, 'w1');
    expect(job?.imageId).toBe(active);
    expect(await claimNextJob(db, 'w1')).toBeNull();
    const left = await db
      .selectFrom('scan_runs')
      .select('status')
      .where('image_id', '=', inactive!)
      .executeTakeFirstOrThrow();
    expect(left.status).toBe('pending');
  });

  it('never hands the same job to two concurrent workers', async () => {
    await seedImages(10);
    await enqueueDueScans(db, NOW, 15, 3);
    const claimed: ScanJob[] = [];
    // Each loop runs on its own pooled connection; 0 rows only means "nothing claimable right
    // now" (spec 6.2), so a worker stops after several consecutive misses.
    const worker = async (id: string) => {
      let misses = 0;
      while (misses < 3) {
        const job = await claimNextJob(db, id);
        if (job) {
          claimed.push(job);
          misses = 0;
        } else {
          misses++;
        }
      }
    };
    await Promise.all(['w1', 'w2', 'w3', 'w4', 'w5'].map(worker));
    const ids = claimed.map((j) => j.id);
    expect(ids).toHaveLength(10);
    expect(new Set(ids).size).toBe(10);
  });
});

describe('heartbeat', () => {
  it('refreshes for the owner and reports false for anyone else', async () => {
    await seedImages(1);
    await enqueueDueScans(db, NOW, 15, 3);
    const job = (await claimNextJob(db, 'w1'))!;
    await db
      .updateTable('scan_runs')
      .set({ heartbeat_at: minutesAgo(60) })
      .where('id', '=', job.id)
      .execute();
    expect(await heartbeat(db, job.id, 'other-worker')).toBe(false);
    expect((await getRun(job.id)).heartbeat_at!.getTime()).toBe(minutesAgo(60).getTime());
    expect(await heartbeat(db, job.id, 'w1')).toBe(true);
    expect((await getRun(job.id)).heartbeat_at!.getTime()).toBeGreaterThan(minutesAgo(1).getTime());
  });

  it('returns false once the job is no longer running', async () => {
    await seedImages(1);
    await enqueueDueScans(db, NOW, 15, 3);
    const job = (await claimNextJob(db, 'w1'))!;
    await db
      .updateTable('scan_runs')
      .set({ status: 'succeeded' })
      .where('id', '=', job.id)
      .execute();
    expect(await heartbeat(db, job.id, 'w1')).toBe(false);
  });
});

describe('reapStaleJobs', () => {
  it('requeues stale jobs with attempts left and fails exhausted ones as WORKER_LOST', async () => {
    const [a, b, c] = await seedImages(3);
    const requeue = await insertRun(a!, NOW, {
      status: 'running',
      attempt: 1,
      locked_by: 'dead',
      heartbeat_at: minutesAgo(3),
    });
    const exhausted = await insertRun(b!, NOW, {
      status: 'running',
      attempt: 3,
      locked_by: 'dead',
      heartbeat_at: minutesAgo(3),
    });
    const fresh = await insertRun(c!, NOW, {
      status: 'running',
      attempt: 1,
      locked_by: 'alive',
      heartbeat_at: minutesAgo(1),
    });

    expect(await reapStaleJobs(db, NOW, 120_000)).toEqual({ requeued: 1, failed: 1 });

    const r = await getRun(requeue);
    expect(r).toMatchObject({ status: 'pending', locked_by: null, attempt: 1 });
    expect(r.run_after.getTime()).toBe(NOW.getTime());

    const f = await getRun(exhausted);
    expect(f).toMatchObject({ status: 'failed', error_code: 'WORKER_LOST' });
    expect(f.finished_at!.getTime()).toBe(NOW.getTime());
    const img = await db
      .selectFrom('images')
      .select(['last_scan_status', 'last_scan_at', 'last_scan_error'])
      .where('id', '=', b!)
      .executeTakeFirstOrThrow();
    expect(img.last_scan_status).toBe('failed');
    expect(img.last_scan_at!.getTime()).toBe(NOW.getTime());
    expect(img.last_scan_error).toContain('heartbeat');

    expect((await getRun(fresh)).status).toBe('running');
    const untouched = await db
      .selectFrom('images')
      .select('last_scan_status')
      .where('id', '=', c!)
      .executeTakeFirstOrThrow();
    expect(untouched.last_scan_status).toBeNull();
  });

  it('lets a requeued job be claimed again with attempt incremented', async () => {
    const [a] = await seedImages(1);
    await insertRun(a!, NOW, {
      status: 'running',
      attempt: 1,
      locked_by: 'dead',
      heartbeat_at: minutesAgo(3),
    });
    await reapStaleJobs(db, NOW, 120_000);
    const job = await claimNextJob(db, 'w2');
    expect(job).toMatchObject({ attempt: 2, workerId: 'w2' });
  });

  it('does not touch jobs that are not running', async () => {
    const [a] = await seedImages(1);
    await insertRun(a!, NOW, { status: 'succeeded', heartbeat_at: minutesAgo(10) });
    expect(await reapStaleJobs(db, NOW, 120_000)).toEqual({ requeued: 0, failed: 0 });
  });
});

describe('pruneScanRuns', () => {
  it('keeps the latest succeeded and failed run per image plus recent runs', async () => {
    const [a] = await seedImages(1);
    const s = [
      await insertRun(a!, daysAgo(30), { status: 'succeeded', finished_at: daysAgo(30) }),
      await insertRun(a!, daysAgo(29), { status: 'succeeded', finished_at: daysAgo(29) }),
      await insertRun(a!, daysAgo(28), { status: 'succeeded', finished_at: daysAgo(28) }),
    ];
    const f = [
      await insertRun(a!, daysAgo(27), { status: 'failed', finished_at: daysAgo(27) }),
      await insertRun(a!, daysAgo(26), { status: 'failed', finished_at: daysAgo(26) }),
    ];
    const recent = await insertRun(a!, daysAgo(1), {
      status: 'succeeded',
      finished_at: daysAgo(1),
    });

    // The image's latest succeeded run is `recent`, so all three old succeeded runs go.
    expect(await pruneScanRuns(db, NOW, 7)).toBe(4);

    const left = (await db.selectFrom('scan_runs').select('id').execute()).map((r) => r.id).sort();
    expect(left).toEqual([f[1]!, recent].sort());
    expect(s).toHaveLength(3);
  });

  it('keeps the newest old succeeded and failed runs when nothing newer exists', async () => {
    const [a] = await seedImages(1);
    const s = [
      await insertRun(a!, daysAgo(30), { status: 'succeeded', finished_at: daysAgo(30) }),
      await insertRun(a!, daysAgo(29), { status: 'succeeded', finished_at: daysAgo(29) }),
    ];
    const f = [
      await insertRun(a!, daysAgo(28), { status: 'failed', finished_at: daysAgo(28) }),
      await insertRun(a!, daysAgo(27), { status: 'failed', finished_at: daysAgo(27) }),
    ];
    expect(await pruneScanRuns(db, NOW, 7)).toBe(2);
    const left = (await db.selectFrom('scan_runs').select('id').execute()).map((r) => r.id).sort();
    expect(left).toEqual([s[1]!, f[1]!].sort());
  });

  it('never deletes pending or running runs, however old', async () => {
    const [a, b] = await seedImages(2);
    const pending = await insertRun(a!, daysAgo(30), { status: 'pending' });
    const running = await insertRun(b!, daysAgo(30), {
      status: 'running',
      heartbeat_at: daysAgo(30),
    });
    // Backdate both rows so that, without the status filter, they would be deleted.
    await db
      .updateTable('scan_runs')
      .set({ created_at: daysAgo(30), finished_at: daysAgo(30) })
      .execute();
    expect(await pruneScanRuns(db, NOW, 7)).toBe(0);
    const ids = (await db.selectFrom('scan_runs').select('id').execute()).map((r) => r.id).sort();
    expect(ids).toEqual([pending, running].sort());
  });

  it("keeps each image's latest runs independently", async () => {
    const [a, b] = await seedImages(2);
    await insertRun(a!, daysAgo(30), { status: 'succeeded', finished_at: daysAgo(30) });
    await insertRun(b!, daysAgo(30), { status: 'succeeded', finished_at: daysAgo(30) });
    expect(await pruneScanRuns(db, NOW, 7)).toBe(0);
  });
});
