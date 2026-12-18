import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../../src/api/app.js';
import { createTestDb, type TestDb } from '../helpers/test-db.js';
import { CVE, IMAGE, SEED_INTERVAL_MINUTES, SEED_NOW, seedScenario } from '../helpers/seed.js';

let testDb: TestDb;
let app: FastifyInstance;

beforeAll(async () => {
  testDb = await createTestDb();
  await seedScenario(testDb.db);
  app = await buildApp({
    db: testDb.db,
    config: { scanIntervalMinutes: SEED_INTERVAL_MINUTES },
    logger: false,
    now: () => SEED_NOW,
  });
});

afterAll(async () => {
  await app.close();
  await testDb.destroy();
});

const getRaw = (url: string) => app.inject({ method: 'GET', url });
async function get(url: string) {
  const res = await getRaw(url);
  expect(res.statusCode, res.body).toBe(200);
  return res.json();
}
const ids = (data: { cve_id: string }[]) => data.map((c) => c.cve_id);

describe('GET /api/cves', () => {
  it('orders by max severity desc, affected images desc, then CVE id', async () => {
    const list = await get('/api/cves');
    // A (HIGH, 2 images) > B (MEDIUM, 2 images) > D (MEDIUM, 1 image); C is CRITICAL.
    expect(ids(list.data)).toEqual([CVE.C, CVE.A, CVE.B, CVE.D]);
    expect(list.pagination).toEqual({ limit: 50, offset: 0, total: 4 });
  });

  it('excludes CVEs that are only on inactive images', async () => {
    const list = await get('/api/cves');
    expect(ids(list.data)).not.toContain(CVE.E);
  });

  it('filters by severity but summarises over ALL of the CVE findings', async () => {
    const high = await get('/api/cves?severity=HIGH');
    expect(ids(high.data)).toEqual([CVE.A]);
    expect(high.data[0]).toEqual({
      cve_id: CVE.A,
      title: 'OpenSSL SM2 decryption buffer overflow',
      primary_url: 'https://avd.aquasec.com/nvd/cve-2021-3711',
      severities: ['HIGH', 'LOW'],
      max_severity: 'HIGH',
      affected_images_count: 2,
      affected_packages: ['libssl1.1', 'libssl3', 'openssl'],
    });
    expect(high.pagination.total).toBe(1);
  });

  it('accepts a messy multi-value severity filter', async () => {
    const list = await get('/api/cves?severity=critical,%20low');
    expect(ids(list.data)).toEqual([CVE.C, CVE.A, CVE.B]);
  });

  it('reports the full total while paginating', async () => {
    const page = await get('/api/cves?limit=2&offset=1');
    expect(ids(page.data)).toEqual([CVE.A, CVE.B]);
    expect(page.pagination).toEqual({ limit: 2, offset: 1, total: 4 });
  });

  it('rejects bad input with 400 VALIDATION_ERROR', async () => {
    for (const url of ['/api/cves?severity=nope', '/api/cves?severity=', '/api/cves?limit=0']) {
      const res = await getRaw(url);
      expect(res.statusCode, url).toBe(400);
      expect(res.json().error.code).toBe('VALIDATION_ERROR');
    }
  });
});

describe('edge cases with temporary rows', () => {
  async function addImageWithFindings(
    name: string,
    active: boolean,
    findings: { cve: string; pkg: string; severity: 'LOW' | 'CRITICAL' }[],
  ): Promise<number> {
    const { db } = testDb;
    const image = await db
      .insertInto('images')
      .values({ name, tag: '1', active })
      .returning('id')
      .executeTakeFirstOrThrow();
    await db
      .insertInto('findings')
      .values(
        findings.map((f) => ({
          image_id: image.id,
          vulnerability_id: f.cve,
          package_name: f.pkg,
          installed_version: '1',
          severity: f.severity,
          target: 'os-pkgs/debian',
          scan_run_id: 1,
        })),
      )
      .execute();
    return image.id;
  }

  it('ignores inactive images in the summary and in the image list', async () => {
    const id = await addImageWithFindings('ghost', false, [
      { cve: CVE.D, pkg: 'ghostpkg', severity: 'CRITICAL' },
    ]);
    try {
      const list = await get('/api/cves');
      const d = list.data.find((c: { cve_id: string }) => c.cve_id === CVE.D);
      expect(d).toMatchObject({
        severities: ['MEDIUM'],
        max_severity: 'MEDIUM',
        affected_images_count: 1,
        affected_packages: ['nodejs'],
      });
      const images = await get(`/api/cves/${CVE.D}/images`);
      expect(images.data.map((i: { image: string }) => i.image)).toEqual([IMAGE.node]);
    } finally {
      await testDb.db.deleteFrom('images').where('id', '=', id).execute();
    }
  });

  it('looks up a GHSA id in any case and returns its canonical form', async () => {
    const { db } = testDb;
    const ghsa = 'GHSA-537c-gmf6-5ccf';
    await db.insertInto('vulnerabilities').values({ id: ghsa }).execute();
    const id = await addImageWithFindings('ghsa', true, [{ cve: ghsa, pkg: 'p', severity: 'LOW' }]);
    try {
      for (const asked of ['GHSA-537C-GMF6-5CCF', 'ghsa-537c-gmf6-5ccf']) {
        const res = await get(`/api/cves/${asked}/images`);
        expect(res.cve_id).toBe(ghsa);
      }
    } finally {
      await db.deleteFrom('images').where('id', '=', id).execute();
      await db.deleteFrom('vulnerabilities').where('id', '=', ghsa).execute();
    }
  });

  it('breaks ties on max severity and image count by CVE id', async () => {
    const { db } = testDb;
    // Inserted in reverse id order; both tie with CVE.C (CRITICAL, 1 image) and sort before it.
    await db
      .insertInto('vulnerabilities')
      .values([{ id: 'CVE-0000-0002' }, { id: 'CVE-0000-0001' }])
      .execute();
    const id = await addImageWithFindings('tie', true, [
      { cve: 'CVE-0000-0002', pkg: 'p', severity: 'CRITICAL' },
      { cve: 'CVE-0000-0001', pkg: 'p', severity: 'CRITICAL' },
    ]);
    try {
      const list = await get('/api/cves');
      expect(ids(list.data).slice(0, 3)).toEqual(['CVE-0000-0001', 'CVE-0000-0002', CVE.C]);
    } finally {
      await db.deleteFrom('images').where('id', '=', id).execute();
      await db.deleteFrom('vulnerabilities').where('id', 'like', 'CVE-0000-%').execute();
    }
  });
});

describe('GET /api/cves/:cve_id/images', () => {
  it('finds the CVE in any case and lists each image once with its packages', async () => {
    const a = await get(`/api/cves/${CVE.A.toLowerCase()}/images`);
    expect(a.cve_id).toBe(CVE.A);
    expect(a.title).toBe('OpenSSL SM2 decryption buffer overflow');
    expect(a.data.map((i: { image: string }) => i.image)).toEqual([IMAGE.nginx, IMAGE.node]);
    expect(a.data[0].packages.map((p: { name: string }) => p.name)).toEqual([
      'libssl1.1',
      'openssl',
    ]);
    expect(a.data[0].packages[0]).toEqual({
      name: 'libssl1.1',
      installed_version: '1.1.1d-0',
      fixed_version: '1.1.1k-1',
      severity: 'HIGH',
      severity_source: 'debian',
      target: 'os-pkgs/debian',
    });
    expect(a.data[0].name).toBe('nginx');
    expect(a.data[0].tag).toBe('1.19');
    expect(a.data[0].scan.stale).toBe(false);
  });

  it('shows the failed image with stale: true, ordered by name', async () => {
    const b = await get(`/api/cves/${CVE.B}/images`);
    expect(b.data.map((i: { image: string }) => i.image)).toEqual([IMAGE.mongo, IMAGE.nginx]);
    expect(b.data[0].scan).toMatchObject({ status: 'failed', stale: true });
  });

  it('returns 404 for unknown CVEs and CVEs only on inactive images', async () => {
    for (const id of ['CVE-ZZZ', CVE.E]) {
      const res = await getRaw(`/api/cves/${id}/images`);
      expect(res.statusCode, id).toBe(404);
      expect(res.json().error.code).toBe('NOT_FOUND');
    }
  });
});

describe('OpenAPI document', () => {
  it('lists all five endpoints', async () => {
    const spec = await get('/docs/json');
    expect(Object.keys(spec.paths).sort()).toEqual([
      '/api/cves',
      '/api/cves/{cve_id}/images',
      '/api/images',
      '/api/images/{image_name}/{tag}/cves',
      '/health',
    ]);
  });
});
