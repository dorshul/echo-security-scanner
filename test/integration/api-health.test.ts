import { createServer, type Server } from 'node:net';
import type { Kysely } from 'kysely';
import type { FastifyInstance } from 'fastify';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { buildApp } from '../../src/api/app.js';
import { NotFoundError } from '../../src/api/errors.js';
import { paginationQuery, severityQuery } from '../../src/api/schemas.js';
import { createDb, type Database } from '../../src/db/database.js';
import { createTestDb, type TestDb } from '../helpers/test-db.js';

const now = new Date('2026-12-17T12:00:00.000Z');
const minutesAgo = (m: number) => new Date(now.getTime() - m * 60_000);
const config = { scanIntervalMinutes: 15 };

let testDb: TestDb;
let db: Kysely<Database>;
const apps: FastifyInstance[] = [];

async function app(useDb: Kysely<Database> = db): Promise<FastifyInstance> {
  const instance = await buildApp({ db: useDb, config, logger: false, now: () => now });
  apps.push(instance);
  return instance;
}

async function seedImage(
  name: string,
  values: Partial<{
    last_scan_status: 'pending' | 'running' | 'succeeded' | 'failed' | null;
    last_success_at: Date | null;
    active: boolean;
  }>,
): Promise<void> {
  await db
    .insertInto('images')
    .values({ name, tag: 'latest', last_scan_at: values.last_success_at ?? null, ...values })
    .execute();
}

beforeAll(async () => {
  testDb = await createTestDb();
  db = testDb.db;
});

afterEach(async () => {
  await db.deleteFrom('scan_runs').execute();
  await db.deleteFrom('images').execute();
});

afterAll(async () => {
  await Promise.all(apps.map((a) => a.close()));
  await testDb.destroy();
});

describe('GET /health', () => {
  it('is ok when every image succeeded recently', async () => {
    for (const name of ['a', 'b', 'c']) {
      await seedImage(name, { last_scan_status: 'succeeded', last_success_at: minutesAgo(10) });
    }
    const res = await (await app()).inject({ method: 'GET', url: '/health' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({
      status: 'ok',
      checks: {
        database: 'ok',
        scanner: {
          last_success_at: minutesAgo(10).toISOString(),
          images_ok: 3,
          images_failing: 0,
          pending_jobs: 0,
        },
      },
    });
  });

  it('is degraded (still 200) when an active image last failed', async () => {
    await seedImage('a', { last_scan_status: 'succeeded', last_success_at: minutesAgo(10) });
    await seedImage('b', { last_scan_status: 'failed', last_success_at: minutesAgo(10) });
    const res = await (await app()).inject({ method: 'GET', url: '/health' });
    expect(res.statusCode).toBe(200);
    expect(res.json().status).toBe('degraded');
    expect(res.json().checks.scanner).toMatchObject({ images_ok: 1, images_failing: 1 });
  });

  it('ignores inactive images', async () => {
    await seedImage('a', { last_scan_status: 'succeeded', last_success_at: minutesAgo(10) });
    await seedImage('gone', { last_scan_status: 'failed', active: false });
    const res = await (await app()).inject({ method: 'GET', url: '/health' });
    expect(res.json().status).toBe('ok');
    expect(res.json().checks.scanner.images_failing).toBe(0);
  });

  it('is degraded when no scan succeeded within 2 intervals', async () => {
    await seedImage('a', { last_scan_status: 'succeeded', last_success_at: minutesAgo(31) });
    const res = await (await app()).inject({ method: 'GET', url: '/health' });
    expect(res.statusCode).toBe(200);
    expect(res.json().status).toBe('degraded');
  });

  it('is degraded with null last_success_at when nothing was ever scanned', async () => {
    await seedImage('a', {});
    const res = await (await app()).inject({ method: 'GET', url: '/health' });
    expect(res.statusCode).toBe(200);
    expect(res.json().status).toBe('degraded');
    expect(res.json().checks.scanner.last_success_at).toBeNull();
  });

  it('counts pending scan_runs as pending_jobs', async () => {
    await seedImage('a', { last_scan_status: 'succeeded', last_success_at: minutesAgo(1) });
    await seedImage('b', { last_scan_status: 'succeeded', last_success_at: minutesAgo(1) });
    const images = await db.selectFrom('images').select('id').orderBy('id').execute();
    // At most one active (pending/running) run per image, so: one pending each, plus history.
    await db
      .insertInto('scan_runs')
      .values([
        ...images.map((i) => ({ image_id: i.id, scheduled_for: now, status: 'pending' as const })),
        { image_id: images[0]!.id, scheduled_for: minutesAgo(30), status: 'succeeded' as const },
      ])
      .execute();
    const res = await (await app()).inject({ method: 'GET', url: '/health' });
    expect(res.json().checks.scanner.pending_jobs).toBe(2);
  });

  it('is degraded when there are no active images', async () => {
    await seedImage('gone', {
      last_scan_status: 'succeeded',
      last_success_at: minutesAgo(1),
      active: false,
    });
    const res = await (await app()).inject({ method: 'GET', url: '/health' });
    expect(res.statusCode).toBe(200);
    expect(res.json().status).toBe('degraded');
    expect(res.json().checks.scanner).toMatchObject({ images_ok: 0, images_failing: 0 });
  });

  it('does not count pending runs of inactive images', async () => {
    await seedImage('gone', { active: false });
    const image = await db.selectFrom('images').select('id').executeTakeFirstOrThrow();
    await db.insertInto('scan_runs').values({ image_id: image.id, scheduled_for: now }).execute();
    const res = await (await app()).inject({ method: 'GET', url: '/health' });
    expect(res.json().checks.scanner.pending_jobs).toBe(0);
  });

  it('returns 503 quickly when the database accepts connections but never answers', async () => {
    // A TCP server that accepts and stays silent: deterministic, unlike a non-routable address.
    const sockets = new Set<import('node:net').Socket>();
    const silent: Server = createServer((socket) => sockets.add(socket));
    await new Promise<void>((resolve) => silent.listen(0, '127.0.0.1', resolve));
    const { port } = silent.address() as { port: number };
    const stalled = createDb(`postgres://u:p@127.0.0.1:${port}/db`, {
      connectionTimeoutMillis: 300,
      queryTimeoutMillis: 300,
    });
    try {
      const started = Date.now();
      const res = await (await app(stalled)).inject({ method: 'GET', url: '/health' });
      expect(res.statusCode).toBe(503);
      expect(res.json()).toEqual({ status: 'down', checks: { database: 'error' } });
      expect(Date.now() - started).toBeLessThan(3_000);
    } finally {
      await stalled.destroy();
      sockets.forEach((s) => s.destroy());
      await new Promise((resolve) => silent.close(resolve));
    }
  });

  it('returns 503 down when the database is unreachable', async () => {
    const dead = createDb('postgres://nobody:nothing@127.0.0.1:1/none');
    try {
      const res = await (await app(dead)).inject({ method: 'GET', url: '/health' });
      expect(res.statusCode).toBe(503);
      expect(res.json()).toEqual({ status: 'down', checks: { database: 'error' } });
    } finally {
      await dead.destroy();
    }
  });
});

describe('error model and docs', () => {
  it('returns 404 NOT_FOUND for an unknown route', async () => {
    const res = await (await app()).inject({ method: 'GET', url: '/nope' });
    expect(res.statusCode).toBe(404);
    expect(res.json()).toEqual({
      error: { code: 'NOT_FOUND', message: 'Route GET /nope not found' },
    });
  });

  it('serves the OpenAPI document with /health', async () => {
    const res = await (await app()).inject({ method: 'GET', url: '/docs/json' });
    expect(res.statusCode).toBe(200);
    const doc = res.json();
    expect(doc.openapi).toMatch(/^3\./);
    expect(doc.info.title).toBe('Container Security Scanner API');
    expect(doc.paths['/health']).toBeDefined();
  });
});

describe('error handler (via probe routes using the shared schemas)', () => {
  it('keeps the real 4xx status for non-validation client errors', async () => {
    const instance = await probeApp();
    const res = await instance.inject({
      method: 'POST',
      url: '/probe/post',
      headers: { 'content-type': 'text/weird' },
      payload: 'x',
    });
    expect(res.statusCode).toBe(415);
    expect(res.json().error.code).toBe('REQUEST_REJECTED');
  });

  async function probeApp(): Promise<FastifyInstance> {
    const instance = await app();
    const typed = instance.withTypeProvider<ZodTypeProvider>();
    typed.get(
      '/probe',
      {
        schema: {
          querystring: z.object({ severity: severityQuery }).extend(paginationQuery.shape),
        },
      },
      async (req) => req.query,
    );
    typed.post('/probe/post', async () => ({}));
    typed.get('/probe/missing', async () => {
      throw new NotFoundError('thing not found');
    });
    typed.get('/probe/boom', async () => {
      throw new Error('secret internal detail');
    });
    return instance;
  }

  it('accepts a messy severity list', async () => {
    const res = await (
      await probeApp()
    ).inject({ method: 'GET', url: '/probe?severity=high,%20Critical' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ severity: ['HIGH', 'CRITICAL'], limit: 50, offset: 0 });
  });

  it('returns 400 VALIDATION_ERROR naming the bad severity', async () => {
    const res = await (await probeApp()).inject({ method: 'GET', url: '/probe?severity=SEVERE' });
    expect(res.statusCode).toBe(400);
    expect(res.json().error.code).toBe('VALIDATION_ERROR');
    expect(res.json().error.message).toContain('SEVERE');
  });

  it('returns 400 for an empty severity', async () => {
    const res = await (await probeApp()).inject({ method: 'GET', url: '/probe?severity=' });
    expect(res.statusCode).toBe(400);
    expect(res.json().error.code).toBe('VALIDATION_ERROR');
  });

  it('returns 400 for an out-of-range limit', async () => {
    const res = await (await probeApp()).inject({ method: 'GET', url: '/probe?limit=501' });
    expect(res.statusCode).toBe(400);
    expect(res.json().error.code).toBe('VALIDATION_ERROR');
  });

  it('maps NotFoundError to 404 NOT_FOUND', async () => {
    const res = await (await probeApp()).inject({ method: 'GET', url: '/probe/missing' });
    expect(res.statusCode).toBe(404);
    expect(res.json()).toEqual({ error: { code: 'NOT_FOUND', message: 'thing not found' } });
  });

  it('maps unexpected errors to a generic 500 without leaking details', async () => {
    const res = await (await probeApp()).inject({ method: 'GET', url: '/probe/boom' });
    expect(res.statusCode).toBe(500);
    expect(res.json()).toEqual({
      error: { code: 'INTERNAL_ERROR', message: 'Internal server error' },
    });
    expect(res.body).not.toContain('secret');
    expect(res.body).not.toContain('at ');
  });
});
