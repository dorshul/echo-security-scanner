import type { FastifyInstance } from 'fastify';
import type { Kysely } from 'kysely';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../../src/api/app.js';
import type { Database } from '../../src/db/database.js';
import { createTestDb, type TestDb } from '../helpers/test-db.js';
import {
  CVE,
  IMAGE,
  NGINX_DIGEST,
  SEED_INTERVAL_MINUTES,
  SEED_NOW,
  seedScenario,
} from '../helpers/seed.js';

let testDb: TestDb;
let db: Kysely<Database>;
let app: FastifyInstance;

beforeAll(async () => {
  testDb = await createTestDb();
  db = testDb.db;
  await seedScenario(db);
  app = await buildApp({
    db,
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

describe('GET /api/images', () => {
  it('lists active images ordered by name and tag, excluding inactive ones', async () => {
    const list = await get('/api/images');
    expect(list.data.map((i: { image: string }) => i.image)).toEqual([
      IMAGE.mongo,
      IMAGE.nginx,
      IMAGE.node,
      IMAGE.redis,
    ]);
    expect(list.pagination).toEqual({ limit: 50, offset: 0, total: 4 });
  });

  it('counts distinct CVEs per severity, and findings separately', async () => {
    const { data } = await get('/api/images');
    const by = (image: string) => data.find((i: { image: string }) => i.image === image);
    expect(by(IMAGE.nginx)).toMatchObject({
      name: 'nginx',
      tag: '1.19',
      digest: NGINX_DIGEST,
      cves: {
        total: 3,
        by_severity: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 1, UNKNOWN: 0 },
        findings_total: 4,
      },
      scan: { status: 'succeeded', stale: false },
    });
    expect(by(IMAGE.node).cves).toEqual({
      total: 2,
      by_severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 1, UNKNOWN: 0 },
      findings_total: 2,
    });
  });

  it('lists a never-scanned image with zero counts and a stale status', async () => {
    const { data } = await get('/api/images');
    const redis = data.find((i: { image: string }) => i.image === IMAGE.redis);
    expect(redis.scan).toMatchObject({
      status: 'never_scanned',
      stale: true,
      last_success_at: null,
    });
    expect(redis.digest).toBeNull();
    expect(redis.cves).toEqual({
      total: 0,
      by_severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      findings_total: 0,
    });
  });

  it('shows a failed image as failed and stale, keeping its last findings count', async () => {
    const { data } = await get('/api/images');
    const mongo = data.find((i: { image: string }) => i.image === IMAGE.mongo);
    expect(mongo.scan).toMatchObject({
      status: 'failed',
      stale: true,
      last_error: 'trivy timed out',
    });
    expect(mongo.cves.total).toBe(1);
  });

  it('counts a CVE with two severities in one image once, under its highest', async () => {
    const image = await db
      .insertInto('images')
      .values({ name: 'dup', tag: '1' })
      .returning('id')
      .executeTakeFirstOrThrow();
    await db
      .insertInto('findings')
      .values(
        (['LOW', 'CRITICAL'] as const).map((severity, n) => ({
          image_id: image.id,
          vulnerability_id: CVE.D,
          package_name: `pkg${n}`,
          installed_version: '1',
          severity,
          target: 'os-pkgs/debian',
          scan_run_id: 1,
        })),
      )
      .execute();
    try {
      const { data } = await get('/api/images');
      expect(data.find((i: { image: string }) => i.image === 'dup:1').cves).toEqual({
        total: 1,
        by_severity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
        findings_total: 2,
      });
    } finally {
      await db.deleteFrom('images').where('id', '=', image.id).execute();
    }
  });

  it('paginates with the full total', async () => {
    expect((await get('/api/images?limit=1&offset=10')).pagination).toEqual({
      limit: 1,
      offset: 10,
      total: 4,
    });
    const page = await get('/api/images?limit=2&offset=1');
    expect(page.data.map((i: { image: string }) => i.image)).toEqual([IMAGE.nginx, IMAGE.node]);
    expect(page.pagination.total).toBe(4);
  });

  it('rejects an out-of-range limit', async () => {
    const res = await getRaw('/api/images?limit=501');
    expect(res.statusCode).toBe(400);
    expect(res.json().error.code).toBe('VALIDATION_ERROR');
  });
});

describe('GET /api/images/:image_name/:tag/cves', () => {
  it('filters by severity and orders by severity desc, CVE id, package', async () => {
    const res = await get('/api/images/nginx/1.19/cves?severity=high,critical');
    expect(res.image).toBe('nginx:1.19');
    expect(res.scan.status).toBe('succeeded');
    expect(
      res.data.map((r: { cve_id: string; package: { name: string } }) => [
        r.cve_id,
        r.package.name,
      ]),
    ).toEqual([
      [CVE.C, 'zlib1g'],
      [CVE.A, 'libssl1.1'],
      [CVE.A, 'openssl'],
    ]);
    expect(res.pagination).toEqual({ limit: 50, offset: 0, total: 3 });
  });

  it('returns finding details, with a null fix when none exists', async () => {
    const res = await get('/api/images/nginx/1.19/cves');
    expect(res.data).toHaveLength(4);
    const c = res.data.find(
      (r: { cve_id: string; package: { name: string } }) => r.cve_id === CVE.C,
    );
    expect(c).toMatchObject({
      severity: 'CRITICAL',
      severity_source: 'debian',
      title: 'Example critical zlib flaw',
      package: { name: 'zlib1g', installed_version: '1:1.2.11', target: 'os-pkgs/debian' },
    });
    expect(c.package.fixed_version).toBeNull();
    // Lowest severity last.
    expect(res.data.at(-1).severity).toBe('LOW');
  });

  it('paginates findings with the total of the filtered set', async () => {
    const res = await get('/api/images/nginx/1.19/cves?limit=1&offset=1');
    expect(res.data).toHaveLength(1);
    expect(res.data[0].cve_id).toBe(CVE.A);
    expect(res.pagination).toEqual({ limit: 1, offset: 1, total: 4 });
  });

  it('rejects an empty or unknown severity with VALIDATION_ERROR', async () => {
    expect((await getRaw('/api/images/nginx/1.19/cves?severity=')).statusCode).toBe(400);
    const res = await getRaw('/api/images/nginx/1.19/cves?severity=SEVERE');
    expect(res.statusCode).toBe(400);
    expect(res.json().error.code).toBe('VALIDATION_ERROR');
  });

  it('returns 404 for unknown and for inactive images', async () => {
    const unknown = await getRaw('/api/images/nope/1/cves');
    expect(unknown.statusCode).toBe(404);
    expect(unknown.json().error.code).toBe('NOT_FOUND');
    expect((await getRaw('/api/images/old/1/cves')).statusCode).toBe(404);
  });

  it('returns 200 with empty data for a tracked but never-scanned image', async () => {
    const res = await get('/api/images/redis/6.0/cves');
    expect(res.data).toEqual([]);
    expect(res.scan).toMatchObject({ status: 'never_scanned', stale: true });
    expect(res.pagination.total).toBe(0);
  });

  it('serves a failed image with its last findings, flagged stale', async () => {
    const res = await get('/api/images/mongo/4.4/cves');
    expect(res.scan).toMatchObject({ status: 'failed', stale: true });
    expect(res.data.map((r: { cve_id: string; package: { name: string } }) => r.cve_id)).toEqual([
      CVE.B,
    ]);
  });

  it('resolves an encoded slash in the image name', async () => {
    const image = await db
      .insertInto('images')
      .values({ name: 'bitnami/nginx', tag: 'latest' })
      .returning('id')
      .executeTakeFirstOrThrow();
    try {
      const res = await get('/api/images/bitnami%2Fnginx/latest/cves');
      expect(res.image).toBe('bitnami/nginx:latest');
    } finally {
      await db.deleteFrom('images').where('id', '=', image.id).execute();
    }
  });

  it('documents the endpoints and their error bodies in OpenAPI', async () => {
    const doc = (await get('/docs/json')).paths;
    expect(doc['/api/images']).toBeDefined();
    const op = doc['/api/images/{image_name}/{tag}/cves'].get;
    expect(Object.keys(op.responses)).toEqual(expect.arrayContaining(['200', '400', '404']));
  });
});
