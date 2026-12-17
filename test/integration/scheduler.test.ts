import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import type { Database } from '../../src/db/database.js';
import { syncImages } from '../../src/scanner/image-sync.js';
import { enqueueDueScans, slotStart } from '../../src/scanner/scheduler.js';
import type { ImageRef } from '../../src/shared/image-ref.js';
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

const t = (hhmm: string) => new Date(`2026-12-17T${hhmm.length === 5 ? `${hhmm}:00` : hhmm}Z`);
const refs = (n: number): ImageRef[] =>
  Array.from({ length: n }, (_, i) => ({ name: `img${i}`, tag: 'latest' }));

async function countRuns(): Promise<number> {
  const row = await db
    .selectFrom('scan_runs')
    .select((eb) => eb.fn.countAll<number>().as('n'))
    .executeTakeFirstOrThrow();
  return Number(row.n);
}

describe('slotStart', () => {
  it('floors to a multiple of the interval since the epoch', () => {
    expect(slotStart(new Date('2026-12-17T10:07:12Z'), 15).toISOString()).toBe(
      '2026-12-17T10:00:00.000Z',
    );
    expect(slotStart(new Date('2026-12-17T10:15:00Z'), 15).toISOString()).toBe(
      '2026-12-17T10:15:00.000Z',
    );
  });
});

describe('syncImages', () => {
  it('upserts refs as active and deactivates removed ones, deleting only their findings', async () => {
    await syncImages(db, refs(10));
    const active = await db.selectFrom('images').select('id').where('active', '=', true).execute();
    expect(active).toHaveLength(10);

    await db
      .insertInto('vulnerabilities')
      .values({ id: 'CVE-2021-0001', title: null, primary_url: null })
      .execute();
    const all = await db.selectFrom('images').select(['id', 'name']).orderBy('id').execute();
    for (const img of all) {
      await db
        .insertInto('findings')
        .values({
          image_id: img.id,
          vulnerability_id: 'CVE-2021-0001',
          package_name: 'p',
          installed_version: '1',
          fixed_version: null,
          severity: 'LOW',
          severity_source: null,
          target: 'os-pkgs/debian',
          scan_run_id: 1,
        })
        .execute();
    }
    const removed = all[9]!;
    await db
      .insertInto('scan_runs')
      .values({ image_id: removed.id, scheduled_for: t('10:00') })
      .execute();

    await syncImages(db, refs(9));

    const row = await db
      .selectFrom('images')
      .select('active')
      .where('id', '=', removed.id)
      .executeTakeFirstOrThrow();
    expect(row.active).toBe(false);
    const stillActive = await db
      .selectFrom('images')
      .select('id')
      .where('active', '=', true)
      .execute();
    expect(stillActive).toHaveLength(9);
    const findings = await db.selectFrom('findings').select('image_id').execute();
    expect(findings).toHaveLength(9);
    expect(findings.some((f) => f.image_id === removed.id)).toBe(false);
    expect(await countRuns()).toBe(1); // history kept
  });

  it('reactivates an image that returns to the config and tolerates duplicate refs', async () => {
    await syncImages(db, refs(2));
    await syncImages(db, refs(1));
    await syncImages(db, [...refs(2), ...refs(2)]);
    const rows = await db.selectFrom('images').select(['name', 'active']).execute();
    expect(rows).toHaveLength(2);
    expect(rows.every((r) => r.active)).toBe(true);
  });

  it('deactivates everything when given no refs', async () => {
    await syncImages(db, refs(2));
    await syncImages(db, []);
    const rows = await db.selectFrom('images').select('active').execute();
    expect(rows.every((r) => !r.active)).toBe(true);
  });
});

describe('enqueueDueScans', () => {
  it('enqueues once per slot and never piles up behind an active job', async () => {
    await syncImages(db, refs(10));
    expect(await enqueueDueScans(db, t('10:07'), 15, 3)).toBe(10);
    expect(await enqueueDueScans(db, t('10:07:30'), 15, 3)).toBe(0); // same slot
    expect(await enqueueDueScans(db, t('10:15'), 15, 3)).toBe(0); // previous jobs still pending
    const run = await db.selectFrom('scan_runs').selectAll().executeTakeFirstOrThrow();
    expect(run.scheduled_for.toISOString()).toBe('2026-12-17T10:00:00.000Z');
    expect(run.max_attempts).toBe(3);
    expect(run.status).toBe('pending');
  });

  it('enqueues the next slot once the previous job finished', async () => {
    await syncImages(db, refs(2));
    await enqueueDueScans(db, t('10:07'), 15, 3);
    await db.updateTable('scan_runs').set({ status: 'succeeded' }).execute();
    expect(await enqueueDueScans(db, t('10:15'), 15, 3)).toBe(2);
  });

  it('skips inactive images', async () => {
    await syncImages(db, refs(3));
    await syncImages(db, refs(2));
    expect(await enqueueDueScans(db, t('10:07'), 15, 3)).toBe(2);
  });

  it('is safe when two replicas tick at once', async () => {
    await syncImages(db, refs(10));
    const counts = await Promise.all([
      enqueueDueScans(db, t('10:07'), 15, 3),
      enqueueDueScans(db, t('10:07'), 15, 3),
    ]);
    expect(counts[0] + counts[1]).toBe(10);
    expect(await countRuns()).toBe(10);
  });
});
