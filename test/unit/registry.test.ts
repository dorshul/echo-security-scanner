import { describe, expect, it, vi } from 'vitest';
import { createDockerHubResolver } from '../../src/scanner/registry.js';

const NGINX = { name: 'nginx', tag: '1.19' };
const DIGEST = 'sha256:df13abe416e37eb3db4722840dd479b00ba193ac6606e7902331dcea50f4f1f2';

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
}

interface FakeOpts {
  tokenStatus?: number;
  tokenBody?: unknown;
  headStatus?: number;
  headHeaders?: Record<string, string>;
  throwOn?: 'token' | 'head';
}

function fake(opts: FakeOpts = {}) {
  const calls: Call[] = [];
  const fetchFn = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const isToken = url.startsWith('https://auth.docker.io/');
    calls.push({
      url,
      method: init?.method ?? 'GET',
      headers: Object.fromEntries(new Headers(init?.headers).entries()),
    });
    if (opts.throwOn === (isToken ? 'token' : 'head')) throw new TypeError('fetch failed');
    if (isToken) {
      const status = opts.tokenStatus ?? 200;
      const body = opts.tokenBody ?? { token: 'tok', expires_in: 300 };
      return new Response(status === 200 ? JSON.stringify(body) : 'x', { status });
    }
    const status = opts.headStatus ?? 200;
    return new Response(null, {
      status,
      headers: opts.headHeaders ?? { 'docker-content-digest': DIGEST },
    });
  }) as typeof fetch;
  return { calls, fetchFn };
}

const tokenCalls = (calls: Call[]) =>
  calls.filter((c) => c.url.startsWith('https://auth.docker.io/'));

describe('createDockerHubResolver', () => {
  it('requests a token then HEADs the manifest with all four Accept types', async () => {
    const { calls, fetchFn } = fake();
    const r = createDockerHubResolver({ fetchFn });
    expect(await r.resolveDigest(NGINX)).toBe(DIGEST);
    expect(calls[0]?.url).toBe(
      'https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/nginx:pull',
    );
    expect(calls[1]).toMatchObject({
      url: 'https://registry-1.docker.io/v2/library/nginx/manifests/1.19',
      method: 'HEAD',
    });
    expect(calls[1]?.headers['authorization']).toBe('Bearer tok');
    for (const t of [
      'application/vnd.oci.image.index.v1+json',
      'application/vnd.docker.distribution.manifest.list.v2+json',
      'application/vnd.oci.image.manifest.v1+json',
      'application/vnd.docker.distribution.manifest.v2+json',
    ])
      expect(calls[1]?.headers['accept']).toContain(t);
  });

  it('uses the namespaced repo without library/ for non-official images', async () => {
    const { calls, fetchFn } = fake();
    await createDockerHubResolver({ fetchFn }).resolveDigest({
      name: 'bitnami/nginx',
      tag: 'latest',
    });
    expect(calls[0]?.url).toContain('scope=repository:bitnami/nginx:pull');
    expect(calls[1]?.url).toBe('https://registry-1.docker.io/v2/bitnami/nginx/manifests/latest');
  });

  it('sends Basic auth on the token request only when both credentials are set', async () => {
    const withCreds = fake();
    await createDockerHubResolver({
      fetchFn: withCreds.fetchFn,
      username: 'u',
      token: 't',
    }).resolveDigest(NGINX);
    expect(withCreds.calls[0]?.headers['authorization']).toBe(
      `Basic ${Buffer.from('u:t').toString('base64')}`,
    );

    const partial = fake();
    await createDockerHubResolver({ fetchFn: partial.fetchFn, username: 'u' }).resolveDigest(NGINX);
    expect(partial.calls[0]?.headers['authorization']).toBeUndefined();
  });

  describe('token cache', () => {
    it('reuses the token within 200s and refetches after 300s', async () => {
      let t = 1_000_000;
      const { calls, fetchFn } = fake();
      const r = createDockerHubResolver({ fetchFn, now: () => t });
      await r.resolveDigest(NGINX);
      t += 200_000;
      await r.resolveDigest(NGINX);
      expect(tokenCalls(calls)).toHaveLength(1);
      t += 100_000;
      await r.resolveDigest(NGINX);
      expect(tokenCalls(calls)).toHaveLength(2);
    });

    it('caps the TTL at 270s even for long-lived tokens', async () => {
      let t = 0;
      const { calls, fetchFn } = fake({ tokenBody: { token: 'tok', expires_in: 3600 } });
      const r = createDockerHubResolver({ fetchFn, now: () => t });
      await r.resolveDigest(NGINX);
      t = 271_000;
      await r.resolveDigest(NGINX);
      expect(tokenCalls(calls)).toHaveLength(2);
    });

    it('defaults expires_in to 60s (30s of validity after the safety margin)', async () => {
      let t = 0;
      const { calls, fetchFn } = fake({ tokenBody: { token: 'tok' } });
      const r = createDockerHubResolver({ fetchFn, now: () => t });
      await r.resolveDigest(NGINX);
      t = 29_000;
      await r.resolveDigest(NGINX);
      expect(tokenCalls(calls)).toHaveLength(1);
      t = 31_000;
      await r.resolveDigest(NGINX);
      expect(tokenCalls(calls)).toHaveLength(2);
    });

    it('honours issued_at when the token was issued in the past', async () => {
      const now = Date.parse('2026-01-01T00:10:00Z');
      const { calls, fetchFn } = fake({
        tokenBody: { token: 'tok', expires_in: 300, issued_at: '2026-01-01T00:08:00Z' },
      });
      // issued 120s ago => expires at +300-30-120 = 150s from now
      let t = now;
      const r = createDockerHubResolver({ fetchFn, now: () => t });
      await r.resolveDigest(NGINX);
      t = now + 140_000;
      await r.resolveDigest(NGINX);
      expect(tokenCalls(calls)).toHaveLength(1);
      t = now + 160_000;
      await r.resolveDigest(NGINX);
      expect(tokenCalls(calls)).toHaveLength(2);
    });

    it('caches per repository', async () => {
      const { calls, fetchFn } = fake();
      const r = createDockerHubResolver({ fetchFn, now: () => 0 });
      await r.resolveDigest(NGINX);
      await r.resolveDigest({ name: 'redis', tag: '7' });
      await r.resolveDigest({ name: 'redis', tag: '8' });
      expect(tokenCalls(calls)).toHaveLength(2);
    });
  });

  describe('HEAD error mapping', () => {
    it.each([
      [404, 'IMAGE_NOT_FOUND', false],
      // Docker Hub answers a manifest request for a repository that doesn't exist with 401.
      [401, 'IMAGE_NOT_FOUND', false],
      [403, 'UNAUTHORIZED', false],
      [429, 'RATE_LIMITED', true],
      [503, 'REGISTRY_ERROR', true],
    ])('maps %i to %s', async (status, code, transient) => {
      const { fetchFn } = fake({ headStatus: status });
      await expect(createDockerHubResolver({ fetchFn }).resolveDigest(NGINX)).rejects.toMatchObject(
        {
          name: 'ScanError',
          code,
          transient,
        },
      );
    });

    it('maps a thrown fetch to NETWORK', async () => {
      const { fetchFn } = fake({ throwOn: 'head' });
      await expect(createDockerHubResolver({ fetchFn }).resolveDigest(NGINX)).rejects.toMatchObject(
        {
          code: 'NETWORK',
          transient: true,
        },
      );
    });

    it('evicts the cached token on HEAD 401 so the next call fetches a new one', async () => {
      const { calls, fetchFn } = fake({ headStatus: 401 });
      const r = createDockerHubResolver({ fetchFn, now: () => 0 });
      await expect(r.resolveDigest(NGINX)).rejects.toMatchObject({ code: 'IMAGE_NOT_FOUND' });
      await expect(r.resolveDigest(NGINX)).rejects.toMatchObject({ code: 'IMAGE_NOT_FOUND' });
      expect(tokenCalls(calls)).toHaveLength(2);
    });

    it('says a HEAD 401 means the repository was not found or access was denied', async () => {
      const { fetchFn } = fake({ headStatus: 401 });
      await expect(createDockerHubResolver({ fetchFn }).resolveDigest(NGINX)).rejects.toThrow(
        /not found or access denied/,
      );
    });

    it('keeps the cached token on HEAD 404', async () => {
      const { calls, fetchFn } = fake({ headStatus: 404 });
      const r = createDockerHubResolver({ fetchFn, now: () => 0 });
      await expect(r.resolveDigest(NGINX)).rejects.toMatchObject({ code: 'IMAGE_NOT_FOUND' });
      await expect(r.resolveDigest(NGINX)).rejects.toMatchObject({ code: 'IMAGE_NOT_FOUND' });
      expect(tokenCalls(calls)).toHaveLength(1);
    });

    it('a rejecting body.cancel() never masks the real error or the digest', async () => {
      const failingBody = (status: number, headers: Record<string, string> = {}) =>
        ({
          ok: status >= 200 && status < 300,
          status,
          headers: new Headers(headers),
          body: { cancel: () => Promise.reject(new Error('cancel failed')) },
        }) as unknown as Response;
      const make = (token: number, head: number, headHeaders?: Record<string, string>) =>
        (async (input: string | URL | Request) =>
          String(input).startsWith('https://auth.docker.io/')
            ? token === 200
              ? new Response(JSON.stringify({ token: 'tok' }))
              : failingBody(token)
            : failingBody(head, headHeaders)) as typeof fetch;

      const resolve = (fetchFn: typeof fetch) =>
        createDockerHubResolver({ fetchFn }).resolveDigest(NGINX);
      await expect(resolve(make(503, 200))).rejects.toMatchObject({ code: 'REGISTRY_ERROR' });
      await expect(resolve(make(200, 404))).rejects.toMatchObject({ code: 'IMAGE_NOT_FOUND' });
      expect(await resolve(make(200, 200, { 'docker-content-digest': DIGEST }))).toBe(DIGEST);
    });

    it('maps 200 without a digest header to REGISTRY_ERROR', async () => {
      const { fetchFn } = fake({ headHeaders: {} });
      await expect(createDockerHubResolver({ fetchFn }).resolveDigest(NGINX)).rejects.toMatchObject(
        {
          code: 'REGISTRY_ERROR',
          transient: true,
        },
      );
    });
  });

  describe('request timeout', () => {
    /** A fetch that never answers, but rejects like undici when its signal aborts. */
    const hanging = (on: 'token' | 'head') => {
      const { fetchFn: answer } = fake();
      return (async (input: string | URL | Request, init?: RequestInit) => {
        const isToken = String(input).startsWith('https://auth.docker.io/');
        if ((on === 'token') !== isToken) return answer(input, init);
        return new Promise<Response>((_, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal?.reason));
        });
      }) as typeof fetch;
    };

    it('a token body that stalls past the timeout is a TIMEOUT too', async () => {
      const fetchFn = (async (_input: string | URL | Request, init?: RequestInit) => {
        const body = new ReadableStream({
          start(controller) {
            init?.signal?.addEventListener('abort', () => controller.error(init.signal?.reason));
          },
        });
        return new Response(body, { status: 200 });
      }) as typeof fetch;
      const r = createDockerHubResolver({ fetchFn, requestTimeoutMs: 20 });
      await expect(r.resolveDigest(NGINX)).rejects.toMatchObject({ code: 'TIMEOUT' });
    });

    it.each(['token', 'head'] as const)(
      'a %s request that never answers fails as a temporary TIMEOUT',
      async (on) => {
        const r = createDockerHubResolver({ fetchFn: hanging(on), requestTimeoutMs: 20 });
        await expect(r.resolveDigest(NGINX)).rejects.toMatchObject({
          code: 'TIMEOUT',
          transient: true,
        });
      },
    );
  });

  describe('token error mapping', () => {
    it.each([
      [401, 'UNAUTHORIZED', false],
      [403, 'UNAUTHORIZED', false],
      [404, 'REGISTRY_ERROR', true],
      [400, 'REGISTRY_ERROR', true],
      [429, 'RATE_LIMITED', true],
      [500, 'REGISTRY_ERROR', true],
      [503, 'REGISTRY_ERROR', true],
    ])('maps token %i to %s', async (tokenStatus, code, transient) => {
      const { calls, fetchFn } = fake({ tokenStatus });
      await expect(createDockerHubResolver({ fetchFn }).resolveDigest(NGINX)).rejects.toMatchObject(
        {
          code,
          transient,
        },
      );
      expect(calls).toHaveLength(1); // never reaches the HEAD
    });

    it('maps a thrown token fetch to NETWORK', async () => {
      const { fetchFn } = fake({ throwOn: 'token' });
      await expect(createDockerHubResolver({ fetchFn }).resolveDigest(NGINX)).rejects.toMatchObject(
        {
          code: 'NETWORK',
          transient: true,
        },
      );
    });

    it.each([[{}], [{ token: '' }], [{ token: 42 }]])(
      'maps token body %j to REGISTRY_ERROR',
      async (tokenBody) => {
        const { fetchFn } = fake({ tokenBody });
        await expect(
          createDockerHubResolver({ fetchFn }).resolveDigest(NGINX),
        ).rejects.toMatchObject({
          code: 'REGISTRY_ERROR',
          transient: true,
        });
      },
    );

    it('accepts access_token when token is absent', async () => {
      const { calls, fetchFn } = fake({ tokenBody: { access_token: 'at', expires_in: 300 } });
      await createDockerHubResolver({ fetchFn }).resolveDigest(NGINX);
      expect(calls[1]?.headers['authorization']).toBe('Bearer at');
    });

    it('does not cache a failed token request', async () => {
      const { calls, fetchFn } = fake({ tokenStatus: 500 });
      const r = createDockerHubResolver({ fetchFn });
      await expect(r.resolveDigest(NGINX)).rejects.toBeDefined();
      await expect(r.resolveDigest(NGINX)).rejects.toBeDefined();
      expect(tokenCalls(calls)).toHaveLength(2);
    });
  });

  it('logs ratelimit-remaining at debug without leaking credentials', async () => {
    const logger = { debug: vi.fn() };
    const { fetchFn } = fake({
      headHeaders: { 'docker-content-digest': DIGEST, 'ratelimit-remaining': '99;w=21600' },
    });
    await createDockerHubResolver({
      fetchFn,
      username: 'u',
      token: 'secret-pat',
      logger: logger as never,
    }).resolveDigest(NGINX);
    expect(logger.debug).toHaveBeenCalled();
    const logged = JSON.stringify(logger.debug.mock.calls);
    expect(logged).toContain('99;w=21600');
    expect(logged).not.toContain('secret-pat');
    expect(logged).not.toContain('tok');
  });
});
