import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import type { Database, ScanStatus } from '../../src/db/database.js';
import { syncImages } from '../../src/scanner/image-sync.js';
import {
  closeInterruptedRuns,
  markRunInterrupted,
  pruneScanRuns,
  startRun,
} from '../../src/scanner/run-log.js';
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
const daysAgo = (d: number) => new Date(NOW.getTime() - d * 86_400_000);

async function seedImages(n: number): Promise<number[]> {
  await syncImages(
    db,
    Array.from({ length: n }, (_, i) => ({ name: `img${i}`, tag: 'latest' })),
  );
  const rows = await db.selectFrom('images').select('id').orderBy('id').execute();
  return rows.map((r) => r.id);
}

async function insertRun(imageId: number, status: ScanStatus, at: Date): Promise<number> {
  const row = await db
    .insertInto('scan_runs')
    .values({
      image_id: imageId,
      status,
      started_at: at,
      finished_at: status === 'running' ? null : at,
    })
    .returning('id')
    .executeTakeFirstOrThrow();
  return row.id;
}

const runOf = (id: number) =>
  db.selectFrom('scan_runs').selectAll().where('id', '=', id).executeTakeFirstOrThrow();

describe('startRun', () => {
  it('opens a running run with attempts 0', async () => {
    const [a] = await seedImages(1);
    const id = await startRun(db, a!, NOW);
    expect(await runOf(id)).toMatchObject({ status: 'running', attempts: 0, started_at: NOW });
  });
});

describe('closing interrupted runs', () => {
  it('closeInterruptedRuns fails every running run as INTERRUPTED and leaves images alone', async () => {
    const [a, b] = await seedImages(2);
    await db
      .updateTable('images')
      .set({ last_scan_status: 'succeeded' })
      .where('id', '=', a!)
      .execute();
    const r1 = await insertRun(a!, 'running', daysAgo(1));
    const r2 = await insertRun(b!, 'running', daysAgo(1));
    const done = await insertRun(b!, 'succeeded', daysAgo(1));

    expect(await closeInterruptedRuns(db, NOW)).toBe(2);
    for (const id of [r1, r2]) {
      expect(await runOf(id)).toMatchObject({
        status: 'failed',
        error_code: 'INTERRUPTED',
        finished_at: NOW,
      });
    }
    expect((await runOf(done)).status).toBe('succeeded');
    const img = await db
      .selectFrom('images')
      .select('last_scan_status')
      .where('id', '=', a!)
      .executeTakeFirstOrThrow();
    expect(img.last_scan_status).toBe('succeeded');
  });

  it('markRunInterrupted only closes a run that is still running', async () => {
    const [a] = await seedImages(1);
    const running = await insertRun(a!, 'running', NOW);
    const finished = await insertRun(a!, 'succeeded', NOW);
    await markRunInterrupted(db, running, NOW);
    await markRunInterrupted(db, finished, NOW);
    expect((await runOf(running)).error_code).toBe('INTERRUPTED');
    expect((await runOf(finished)).status).toBe('succeeded');
  });
});

describe('pruneScanRuns', () => {
  it('keeps the latest succeeded and failed run per image plus recent runs', async () => {
    const [a] = await seedImages(1);
    for (const d of [30, 29, 28]) await insertRun(a!, 'succeeded', daysAgo(d));
    await insertRun(a!, 'failed', daysAgo(27));
    const newestOldFailed = await insertRun(a!, 'failed', daysAgo(26));
    const recent = await insertRun(a!, 'succeeded', daysAgo(1));

    expect(await pruneScanRuns(db, NOW, 7)).toBe(4);
    const left = (await db.selectFrom('scan_runs').select('id').execute()).map((r) => r.id).sort();
    expect(left).toEqual([newestOldFailed, recent].sort());
  });

  it('keeps the newest old runs when nothing newer exists', async () => {
    const [a] = await seedImages(1);
    await insertRun(a!, 'succeeded', daysAgo(30));
    const s = await insertRun(a!, 'succeeded', daysAgo(29));
    await insertRun(a!, 'failed', daysAgo(28));
    const f = await insertRun(a!, 'failed', daysAgo(27));
    expect(await pruneScanRuns(db, NOW, 7)).toBe(2);
    const left = (await db.selectFrom('scan_runs').select('id').execute()).map((r) => r.id).sort();
    expect(left).toEqual([s, f].sort());
  });

  it('never deletes running runs, however old', async () => {
    const [a] = await seedImages(1);
    const running = await insertRun(a!, 'running', daysAgo(30));
    expect(await pruneScanRuns(db, NOW, 7)).toBe(0);
    expect((await runOf(running)).status).toBe('running');
  });

  it("keeps each image's latest runs independently", async () => {
    const [a, b] = await seedImages(2);
    await insertRun(a!, 'succeeded', daysAgo(30));
    await insertRun(b!, 'succeeded', daysAgo(30));
    expect(await pruneScanRuns(db, NOW, 7)).toBe(0);
  });
});
