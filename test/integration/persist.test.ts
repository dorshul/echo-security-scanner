import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import type { Database } from '../../src/db/database.js';
import { buildApp } from '../../src/api/app.js';
import { ScanError } from '../../src/scanner/errors.js';
import { syncImages } from '../../src/scanner/image-sync.js';
import { persistScanFailure, persistScanSuccess } from '../../src/scanner/persist.js';
import { claimNextJob, reapStaleJobs, type ScanJob } from '../../src/scanner/queue.js';
import { enqueueDueScans } from '../../src/scanner/scheduler.js';
import type { Finding } from '../../src/scanner/types.js';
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
  await db.deleteFrom('findings').execute();
  await db.deleteFrom('scan_runs').execute();
  await db.deleteFrom('images').execute();
  await db.deleteFrom('vulnerabilities').execute();
});

const NOW = new Date('2026-12-17T12:00:00Z');

function finding(id: string, over: Partial<Finding> = {}): Finding {
  return {
    vulnerabilityId: id,
    packageName: 'openssl',
    installedVersion: '1.0',
    fixedVersion: '1.1',
    severity: 'HIGH',
    severitySource: 'nvd',
    target: 'os-pkgs/debian',
    packagePath: '',
    title: `title ${id}`,
    primaryUrl: `https://example.test/${id}`,
    ...over,
  };
}

function outcome(findings: Finding[], over: Record<string, unknown> = {}) {
  return {
    findings,
    digest: 'sha256:aaa',
    sbomGenerated: true,
    digestCheckError: null,
    trivyDbVersion: '2',
    ...over,
  };
}

/** Seeds one image with a fresh pending run and claims it; `slot` varies the run's schedule. */
async function claim(worker = 'w1', slot = NOW): Promise<ScanJob> {
  const existing = await db.selectFrom('images').select('id').executeTakeFirst();
  if (!existing) await syncImages(db, [{ name: 'img', tag: 'latest' }]);
  await enqueueDueScans(db, slot, 15, 3);
  const job = await claimNextJob(db, worker);
  if (!job) throw new Error('no job claimed');
  return job;
}

const findingsOf = (imageId: number) =>
  db.selectFrom('findings').selectAll().where('image_id', '=', imageId).orderBy('id').execute();
const runOf = (id: number) =>
  db.selectFrom('scan_runs').selectAll().where('id', '=', id).executeTakeFirstOrThrow();
const imageOf = (id: number) =>
  db.selectFrom('images').selectAll().where('id', '=', id).executeTakeFirstOrThrow();

describe('persistScanSuccess', () => {
  it('first success writes findings, run and image summaries', async () => {
    const job = await claim();
    const res = await persistScanSuccess(
      db,
      job,
      outcome([finding('CVE-1'), finding('CVE-2'), finding('CVE-3')]),
      NOW,
    );
    expect(res).toEqual({ applied: true, changed: true, status: 'succeeded' });
    const rows = await findingsOf(job.imageId);
    expect(rows).toHaveLength(3);
    expect(rows.every((r) => r.scan_run_id === job.id)).toBe(true);
    const run = await runOf(job.id);
    expect(run).toMatchObject({
      status: 'succeeded',
      changed: true,
      findings_count: 3,
      image_digest: 'sha256:aaa',
      sbom_generated: true,
      trivy_db_version: '2',
    });
    expect(run.finished_at).toEqual(NOW);
    expect(await imageOf(job.imageId)).toMatchObject({
      current_digest: 'sha256:aaa',
      last_scan_status: 'succeeded',
      last_scan_error: null,
      last_success_at: NOW,
    });
  });

  it('identical findings again: changed=false and findings rows untouched', async () => {
    const job1 = await claim();
    await persistScanSuccess(db, job1, outcome([finding('CVE-1'), finding('CVE-2')]), NOW);
    const before = await findingsOf(job1.imageId);

    const t2 = new Date(NOW.getTime() + 15 * 60_000);
    const job2 = await claim('w1', t2);
    const res = await persistScanSuccess(
      db,
      job2,
      outcome([finding('CVE-2'), finding('CVE-1')]),
      t2,
    );
    expect(res).toEqual({ applied: true, changed: false, status: 'succeeded' });
    const after = await findingsOf(job1.imageId);
    expect(after.map((f) => f.id)).toEqual(before.map((f) => f.id));
    expect(after.every((f) => f.scan_run_id === job1.id)).toBe(true);
    const v = await db
      .selectFrom('vulnerabilities')
      .select('last_seen_at')
      .where('id', '=', 'CVE-1')
      .executeTakeFirstOrThrow();
    expect(v.last_seen_at).toEqual(t2);
    expect((await runOf(job2.id)).changed).toBe(false);
  });

  it('success with no findings deletes the previous findings (Review Focus 4)', async () => {
    const job1 = await claim();
    await persistScanSuccess(db, job1, outcome([finding('CVE-1')]), NOW);
    const job2 = await claim('w1', new Date(NOW.getTime() + 15 * 60_000));
    const res = await persistScanSuccess(db, job2, outcome([]), NOW);
    expect(res).toEqual({ applied: true, changed: true, status: 'succeeded' });
    expect(await findingsOf(job1.imageId)).toHaveLength(0);
    expect((await runOf(job2.id)).findings_count).toBe(0);
  });

  it('a late worker whose job was reaped and re-claimed writes nothing (Review Focus 5)', async () => {
    const job = await claim('w1');
    const later = new Date(NOW.getTime() + 10 * 60_000);
    await db
      .updateTable('scan_runs')
      .set({ heartbeat_at: new Date(NOW.getTime() - 60_000) })
      .execute();
    await reapStaleJobs(db, later, 120_000);
    const reclaimed = await claimNextJob(db, 'w2');
    expect(reclaimed?.id).toBe(job.id);

    const res = await persistScanSuccess(db, job, outcome([finding('CVE-1')]), later);
    expect(res).toEqual({ applied: false, changed: false, status: 'succeeded' });
    expect(await findingsOf(job.imageId)).toHaveLength(0);
    expect(await db.selectFrom('vulnerabilities').selectAll().execute()).toHaveLength(0);
    const run = await runOf(job.id);
    expect(run.status).toBe('running');
    expect(run.locked_by).toBe('w2');
    expect((await imageOf(job.imageId)).last_scan_status).toBeNull();
  });

  it('an image deactivated mid-scan gets no findings and the run fails IMAGE_INACTIVE', async () => {
    const job = await claim();
    await syncImages(db, []);
    const res = await persistScanSuccess(db, job, outcome([finding('CVE-1')]), NOW);
    expect(res).toEqual({ applied: true, changed: false, status: 'failed' });
    expect(await findingsOf(job.imageId)).toHaveLength(0);
    expect(await db.selectFrom('vulnerabilities').selectAll().execute()).toHaveLength(0);
    const run = await runOf(job.id);
    expect(run).toMatchObject({ status: 'failed', error_code: 'IMAGE_INACTIVE' });
    expect(run.error_message).toBeTruthy();
    expect((await imageOf(job.imageId)).last_scan_status).toBeNull();
  });

  it('a removed then re-added image rescans from scratch: same findings are re-inserted', async () => {
    const ref = { name: 'img', tag: 'latest' };
    const job1 = await claim();
    const same = [finding('CVE-1'), finding('CVE-2')];
    await persistScanSuccess(db, job1, outcome(same), NOW);
    expect(await findingsOf(job1.imageId)).toHaveLength(2);

    await syncImages(db, []); // removed from the config: findings deleted
    await syncImages(db, [ref]); // re-added
    // Until its next scan the re-added image must read as never scanned, not as clean.
    expect(await imageOf(job1.imageId)).toMatchObject({
      active: true,
      current_digest: null,
      current_findings_hash: null,
      last_scan_at: null,
      last_scan_status: null,
      last_scan_error: null,
      last_success_at: null,
    });

    const t2 = new Date(NOW.getTime() + 15 * 60_000);
    const job2 = await claim('w1', t2);
    expect(job2.imageId).toBe(job1.imageId);
    const res = await persistScanSuccess(db, job2, outcome(same), t2);
    expect(res).toMatchObject({ applied: true, changed: true, status: 'succeeded' });
    expect(await findingsOf(job1.imageId)).toHaveLength(2);

    const app = await buildApp({
      db,
      config: { scanIntervalMinutes: 15 },
      logger: false,
      now: () => t2,
    });
    try {
      const body = (await app.inject({ method: 'GET', url: '/api/images/img/latest/cves' })).json<{
        scan: { status: string };
        data: unknown[];
      }>();
      expect(body.scan.status).toBe('succeeded');
      expect(body.data).toHaveLength(2);
    } finally {
      await app.close();
    }
  });

  it('vulnerabilities upsert keeps first_seen_at and bumps last_seen_at, title, url', async () => {
    const job1 = await claim();
    await persistScanSuccess(db, job1, outcome([finding('CVE-1', { title: 'old' })]), NOW);
    const t2 = new Date(NOW.getTime() + 15 * 60_000);
    const job2 = await claim('w1', t2);
    await persistScanSuccess(
      db,
      job2,
      outcome([finding('CVE-1', { title: 'new', primaryUrl: 'https://new.test' })]),
      t2,
    );
    const v = await db
      .selectFrom('vulnerabilities')
      .selectAll()
      .where('id', '=', 'CVE-1')
      .executeTakeFirstOrThrow();
    expect(v.first_seen_at).toEqual(NOW);
    expect(v.last_seen_at).toEqual(t2);
    expect(v.title).toBe('new');
    expect(v.primary_url).toBe('https://new.test');
  });

  it('same CVE in several findings with different titles does not break the upsert', async () => {
    const job = await claim();
    const res = await persistScanSuccess(
      db,
      job,
      outcome([
        finding('CVE-1', { packageName: 'a', title: null }),
        finding('CVE-1', { packageName: 'b', title: 'second' }),
        finding('CVE-1', { packageName: 'c', title: 'third' }),
      ]),
      NOW,
    );
    expect(res.applied).toBe(true);
    const v = await db
      .selectFrom('vulnerabilities')
      .select('title')
      .where('id', '=', 'CVE-1')
      .executeTakeFirstOrThrow();
    expect(v.title).toBe('second');
    expect(await findingsOf(job.imageId)).toHaveLength(3);
  });

  it('duplicate findings (same unique key) never fail the scan; first is kept', async () => {
    const job = await claim();
    const res = await persistScanSuccess(
      db,
      job,
      outcome([finding('CVE-1', { severity: 'LOW' }), finding('CVE-1', { severity: 'CRITICAL' })]),
      NOW,
    );
    expect(res).toEqual({ applied: true, changed: true, status: 'succeeded' });
    const rows = await findingsOf(job.imageId);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.severity).toBe('LOW');
    expect((await runOf(job.id)).findings_count).toBe(1);
  });

  it('inserts more than one chunk of findings', async () => {
    const job = await claim();
    const many = Array.from({ length: 2500 }, (_, i) => finding(`CVE-${i}`));
    await persistScanSuccess(db, job, outcome(many), NOW);
    expect(await findingsOf(job.imageId)).toHaveLength(2500);
  });
});

describe('persistScanFailure', () => {
  const opts = { backoffMs: [30_000, 120_000], random: () => 0.5 };

  it('transient with attempts left: back to pending with backoff, image untouched', async () => {
    const job = await claim();
    const res = await persistScanFailure(
      db,
      job,
      new ScanError('NETWORK', 'boom', { transient: true, detail: 'stderr text' }),
      NOW,
      opts,
    );
    expect(res).toEqual({ applied: true, status: 'pending' });
    const run = await runOf(job.id);
    expect(run).toMatchObject({ status: 'pending', locked_by: null, error_code: 'NETWORK' });
    expect(run.error_message).toBe('boom\nstderr text');
    expect(run.run_after).toEqual(new Date(NOW.getTime() + 30_000));
    expect((await imageOf(job.imageId)).last_scan_status).toBeNull();
  });

  it('reuses the last backoff value for attempts beyond the list', async () => {
    const job = { ...(await claim()), attempt: 4, maxAttempts: 5 };
    await db.updateTable('scan_runs').set({ attempt: 4, max_attempts: 5 }).execute();
    await persistScanFailure(
      db,
      job,
      new ScanError('NETWORK', 'x', { transient: true }),
      NOW,
      opts,
    );
    expect((await runOf(job.id)).run_after).toEqual(new Date(NOW.getTime() + 120_000));
  });

  it('applies +-20% jitter', async () => {
    const job = await claim();
    await persistScanFailure(db, job, new ScanError('NETWORK', 'x', { transient: true }), NOW, {
      backoffMs: [30_000],
      random: () => 1,
    });
    expect((await runOf(job.id)).run_after).toEqual(new Date(NOW.getTime() + 36_000));
  });

  it('applies minimum jitter at random=0', async () => {
    const job = await claim();
    await persistScanFailure(db, job, new ScanError('NETWORK', 'x', { transient: true }), NOW, {
      backoffMs: [30_000],
      random: () => 0,
    });
    expect((await runOf(job.id)).run_after).toEqual(new Date(NOW.getTime() + 24_000));
  });

  it('transient failure on an inactive image fails the run IMAGE_INACTIVE instead of requeuing', async () => {
    const job = await claim();
    await syncImages(db, []);
    const res = await persistScanFailure(
      db,
      job,
      new ScanError('NETWORK', 'x', { transient: true }),
      NOW,
      opts,
    );
    expect(res).toEqual({ applied: true, status: 'failed' });
    expect(await runOf(job.id)).toMatchObject({ status: 'failed', error_code: 'IMAGE_INACTIVE' });
    expect((await imageOf(job.imageId)).last_scan_status).toBeNull();
  });

  it('transient on the last attempt fails the run and the image, keeping findings', async () => {
    const job1 = await claim();
    await persistScanSuccess(db, job1, outcome([finding('CVE-1')]), NOW);
    const job2 = await claim('w1', new Date(NOW.getTime() + 15 * 60_000));
    const last = { ...job2, attempt: 3, maxAttempts: 3 };
    await db.updateTable('scan_runs').set({ attempt: 3 }).where('id', '=', job2.id).execute();
    const res = await persistScanFailure(
      db,
      last,
      new ScanError('TIMEOUT', 'slow', { transient: true }),
      NOW,
      opts,
    );
    expect(res).toEqual({ applied: true, status: 'failed' });
    expect(await findingsOf(job1.imageId)).toHaveLength(1);
    expect(await imageOf(job1.imageId)).toMatchObject({
      last_scan_status: 'failed',
      last_scan_error: 'TIMEOUT: slow',
    });
  });

  it('permanent error fails immediately', async () => {
    const job = await claim();
    const res = await persistScanFailure(
      db,
      job,
      new ScanError('IMAGE_NOT_FOUND', 'gone', { transient: false }),
      NOW,
      opts,
    );
    expect(res.status).toBe('failed');
    expect((await runOf(job.id)).status).toBe('failed');
    expect((await imageOf(job.imageId)).last_scan_error).toBe('IMAGE_NOT_FOUND: gone');
  });

  it('truncates the stored message to 4096 characters', async () => {
    const job = await claim();
    await persistScanFailure(
      db,
      job,
      new ScanError('UNKNOWN', 'm', { transient: false, detail: 'x'.repeat(9000) }),
      NOW,
      opts,
    );
    expect((await runOf(job.id)).error_message).toHaveLength(4096);
  });

  it('a late worker writes nothing', async () => {
    const job = await claim('w1');
    await db
      .updateTable('scan_runs')
      .set({ heartbeat_at: new Date(NOW.getTime() - 60_000) })
      .execute();
    await reapStaleJobs(db, new Date(NOW.getTime() + 600_000), 120_000);
    await claimNextJob(db, 'w2');
    const res = await persistScanFailure(
      db,
      job,
      new ScanError('NETWORK', 'x', { transient: false }),
      NOW,
      opts,
    );
    expect(res.applied).toBe(false);
    expect((await runOf(job.id)).status).toBe('running');
  });

  it('records the run failure but leaves an inactive image last_scan_* alone', async () => {
    const job = await claim();
    await syncImages(db, []);
    const res = await persistScanFailure(
      db,
      job,
      new ScanError('IMAGE_NOT_FOUND', 'gone', { transient: false }),
      NOW,
      opts,
    );
    expect(res).toEqual({ applied: true, status: 'failed' });
    expect((await runOf(job.id)).status).toBe('failed');
    expect((await imageOf(job.imageId)).last_scan_status).toBeNull();
  });
});
