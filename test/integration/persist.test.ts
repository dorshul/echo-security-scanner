import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import type { Database } from '../../src/db/database.js';
import { buildApp } from '../../src/api/app.js';
import { ScanError } from '../../src/scanner/errors.js';
import { syncImages } from '../../src/scanner/image-sync.js';
import { persistScanFailure, persistScanSuccess } from '../../src/scanner/persist.js';
import { startRun } from '../../src/scanner/run-log.js';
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

/** Seeds one image (once) and opens a new running scan run for it. */
async function openRun(at = NOW): Promise<{ id: number; imageId: number; runId: number }> {
  const existing = await db.selectFrom('images').select('id').executeTakeFirst();
  if (!existing) await syncImages(db, [{ name: 'img', tag: 'latest' }]);
  const img = await db.selectFrom('images').select('id').executeTakeFirstOrThrow();
  const runId = await startRun(db, img.id, at);
  return { id: runId, runId, imageId: img.id };
}

const findingsOf = (imageId: number) =>
  db.selectFrom('findings').selectAll().where('image_id', '=', imageId).orderBy('id').execute();
const runOf = (id: number) =>
  db.selectFrom('scan_runs').selectAll().where('id', '=', id).executeTakeFirstOrThrow();
const imageOf = (id: number) =>
  db.selectFrom('images').selectAll().where('id', '=', id).executeTakeFirstOrThrow();

describe('persistScanSuccess', () => {
  it('first success writes findings, run and image summaries', async () => {
    const run = await openRun();
    const res = await persistScanSuccess(
      db,
      run,
      outcome([finding('CVE-1'), finding('CVE-2'), finding('CVE-3')]),
      NOW,
    );
    expect(res).toEqual({ changed: true });
    const rows = await findingsOf(run.imageId);
    expect(rows).toHaveLength(3);
    expect(rows.every((r) => r.scan_run_id === run.id)).toBe(true);
    const row = await runOf(run.id);
    expect(row).toMatchObject({
      status: 'succeeded',
      changed: true,
      findings_count: 3,
      image_digest: 'sha256:aaa',
      sbom_generated: true,
      trivy_db_version: '2',
    });
    expect(row.finished_at).toEqual(NOW);
    expect(await imageOf(run.imageId)).toMatchObject({
      current_digest: 'sha256:aaa',
      last_scan_status: 'succeeded',
      last_scan_error: null,
      last_success_at: NOW,
    });
  });

  it('identical findings again: changed=false and findings rows untouched', async () => {
    const run1 = await openRun();
    await persistScanSuccess(db, run1, outcome([finding('CVE-1'), finding('CVE-2')]), NOW);
    const before = await findingsOf(run1.imageId);

    const t2 = new Date(NOW.getTime() + 15 * 60_000);
    const run2 = await openRun(t2);
    const res = await persistScanSuccess(
      db,
      run2,
      outcome([finding('CVE-2'), finding('CVE-1')]),
      t2,
    );
    expect(res).toEqual({ changed: false });
    const after = await findingsOf(run1.imageId);
    expect(after.map((f) => f.id)).toEqual(before.map((f) => f.id));
    expect(after.every((f) => f.scan_run_id === run1.id)).toBe(true);
    const v = await db
      .selectFrom('vulnerabilities')
      .select('last_seen_at')
      .where('id', '=', 'CVE-1')
      .executeTakeFirstOrThrow();
    expect(v.last_seen_at).toEqual(t2);
    expect((await runOf(run2.id)).changed).toBe(false);
  });

  it('success with no findings deletes the previous findings', async () => {
    const run1 = await openRun();
    await persistScanSuccess(db, run1, outcome([finding('CVE-1')]), NOW);
    const run2 = await openRun(new Date(NOW.getTime() + 15 * 60_000));
    const res = await persistScanSuccess(db, run2, outcome([]), NOW);
    expect(res).toEqual({ changed: true });
    expect(await findingsOf(run1.imageId)).toHaveLength(0);
    expect((await runOf(run2.id)).findings_count).toBe(0);
  });

  it('a removed then re-added image rescans from scratch: same findings are re-inserted', async () => {
    const ref = { name: 'img', tag: 'latest' };
    const run1 = await openRun();
    const same = [finding('CVE-1'), finding('CVE-2')];
    await persistScanSuccess(db, run1, outcome(same), NOW);
    expect(await findingsOf(run1.imageId)).toHaveLength(2);

    await syncImages(db, []); // removed from the config: findings deleted
    await syncImages(db, [ref]); // re-added
    // Until its next scan the re-added image must read as never scanned, not as clean.
    expect(await imageOf(run1.imageId)).toMatchObject({
      active: true,
      current_digest: null,
      current_findings_hash: null,
      last_scan_at: null,
      last_scan_status: null,
      last_scan_error: null,
      last_success_at: null,
    });

    const t2 = new Date(NOW.getTime() + 15 * 60_000);
    const run2 = await openRun(t2);
    expect(run2.imageId).toBe(run1.imageId);
    const res = await persistScanSuccess(db, run2, outcome(same), t2);
    expect(res).toEqual({ changed: true });
    expect(await findingsOf(run1.imageId)).toHaveLength(2);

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
    const run1 = await openRun();
    await persistScanSuccess(db, run1, outcome([finding('CVE-1', { title: 'old' })]), NOW);
    const t2 = new Date(NOW.getTime() + 15 * 60_000);
    const run2 = await openRun(t2);
    await persistScanSuccess(
      db,
      run2,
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
    const run = await openRun();
    const res = await persistScanSuccess(
      db,
      run,
      outcome([
        finding('CVE-1', { packageName: 'a', title: null }),
        finding('CVE-1', { packageName: 'b', title: 'second' }),
        finding('CVE-1', { packageName: 'c', title: 'third' }),
      ]),
      NOW,
    );
    expect(res.changed).toBe(true);
    const v = await db
      .selectFrom('vulnerabilities')
      .select('title')
      .where('id', '=', 'CVE-1')
      .executeTakeFirstOrThrow();
    expect(v.title).toBe('second');
    expect(await findingsOf(run.imageId)).toHaveLength(3);
  });

  it('duplicate findings (same unique key) never fail the scan; first is kept', async () => {
    const run = await openRun();
    const res = await persistScanSuccess(
      db,
      run,
      outcome([finding('CVE-1', { severity: 'LOW' }), finding('CVE-1', { severity: 'CRITICAL' })]),
      NOW,
    );
    expect(res).toEqual({ changed: true });
    const rows = await findingsOf(run.imageId);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.severity).toBe('LOW');
    expect((await runOf(run.id)).findings_count).toBe(1);
  });

  it('inserts more than one chunk of findings', async () => {
    const run = await openRun();
    const many = Array.from({ length: 2500 }, (_, i) => finding(`CVE-${i}`));
    await persistScanSuccess(db, run, outcome(many), NOW);
    expect(await findingsOf(run.imageId)).toHaveLength(2500);
  });
});

describe('persistScanFailure', () => {
  it('fails the run and the image, keeping the last good findings', async () => {
    const run1 = await openRun();
    await persistScanSuccess(db, run1, outcome([finding('CVE-1')]), NOW);
    const run2 = await openRun(new Date(NOW.getTime() + 15 * 60_000));
    await persistScanFailure(db, run2, new ScanError('TIMEOUT', 'slow', { transient: true }), NOW);
    expect(await findingsOf(run1.imageId)).toHaveLength(1);
    expect(await runOf(run2.runId)).toMatchObject({
      status: 'failed',
      error_code: 'TIMEOUT',
      finished_at: NOW,
    });
    expect(await imageOf(run1.imageId)).toMatchObject({
      last_scan_status: 'failed',
      last_scan_error: 'TIMEOUT: slow',
      last_success_at: NOW,
    });
  });

  it('records a permanent error', async () => {
    const run = await openRun();
    await persistScanFailure(
      db,
      run,
      new ScanError('IMAGE_NOT_FOUND', 'gone', { transient: false }),
      NOW,
    );
    expect((await runOf(run.runId)).status).toBe('failed');
    expect((await imageOf(run.imageId)).last_scan_error).toBe('IMAGE_NOT_FOUND: gone');
  });

  it('truncates the stored message to 4096 characters', async () => {
    const run = await openRun();
    await persistScanFailure(
      db,
      run,
      new ScanError('UNKNOWN', 'm', { transient: false, detail: 'x'.repeat(9000) }),
      NOW,
    );
    expect((await runOf(run.runId)).error_message).toHaveLength(4096);
  });
});
