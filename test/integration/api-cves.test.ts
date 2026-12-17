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
