import type { Logger } from 'pino';
import { registryRepository, type ImageRef } from '../shared/image-ref.js';
import { ScanError } from './errors.js';

export interface DigestResolver {
  resolveDigest(ref: ImageRef): Promise<string>;
}

export interface DockerHubResolverOptions {
  fetchFn?: typeof fetch;
  now?: () => number;
  username?: string;
  token?: string;
  logger?: Logger;
  /** Per-request limit. Without one, a stalled Docker Hub holds a scan for minutes. */
  requestTimeoutMs?: number;
}

const AUTH_URL = 'https://auth.docker.io/token';
const REGISTRY_URL = 'https://registry-1.docker.io/v2';

const ACCEPT = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');

const SAFETY_MARGIN_MS = 30_000;
const MAX_TTL_MS = 270_000; // keep anonymous tokens well under 300s
const DEFAULT_EXPIRES_IN_S = 60; // Docker's documented default when omitted
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;

const noopLogger = { debug: () => undefined } as unknown as Logger;

/** Map an unexpected HTTP status from the token endpoint or the registry to a ScanError. */
function statusError(what: string, status: number, opts: { notFoundIsImage: boolean }): ScanError {
  const message = `${what} returned HTTP ${status}`;
  // auth.docker.io issues a token even for missing repos, so a token 404 is an endpoint/proxy problem.
  if (status === 404 && opts.notFoundIsImage)
    return new ScanError('IMAGE_NOT_FOUND', message, { transient: false });
  if (status === 401 || status === 403)
    return new ScanError('UNAUTHORIZED', message, { transient: false });
  if (status === 429) return new ScanError('RATE_LIMITED', message, { transient: true });
  // Any other non-2xx is transient: retries are bounded, and wrongly marking it permanent is worse.
  return new ScanError('REGISTRY_ERROR', message, { transient: true });
}

function networkError(what: string, err: unknown): ScanError {
  if (err instanceof Error && err.name === 'TimeoutError') {
    return new ScanError('TIMEOUT', `${what} timed out`, { transient: true, detail: err.message });
  }
  return new ScanError('NETWORK', `${what} failed`, {
    transient: true,
    detail: err instanceof Error ? err.message : String(err),
  });
}

/**
 * Resolves a tag to its current manifest digest with a manifest HEAD request.
 * Docker Hub does not count HEAD requests toward the pull rate limit, so this
 * is the cheap "did the image change?" check that runs before any real scan.
 */
export function createDockerHubResolver(opts: DockerHubResolverOptions = {}): DigestResolver {
  const fetchFn = opts.fetchFn ?? fetch;
  const now = opts.now ?? Date.now;
  const logger = opts.logger ?? noopLogger;
  const timeoutMs = opts.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const basicAuth =
    opts.username && opts.token
      ? `Basic ${Buffer.from(`${opts.username}:${opts.token}`).toString('base64')}`
      : undefined;

  const tokenCache = new Map<string, { token: string; expiresAt: number }>();

  async function getToken(repo: string): Promise<string> {
    const cached = tokenCache.get(repo);
    if (cached && now() < cached.expiresAt) return cached.token;

    const url = `${AUTH_URL}?service=registry.docker.io&scope=repository:${repo}:pull`;
    let res: Response;
    try {
      res = await fetchFn(url, {
        signal: AbortSignal.timeout(timeoutMs),
        ...(basicAuth && { headers: { authorization: basicAuth } }),
      });
    } catch (err) {
      throw networkError('Docker Hub token request', err);
    }
    if (!res.ok) {
      // Here and below: a failing cancel() must never replace the real outcome.
      await res.body?.cancel().catch(() => {});
      throw statusError('Docker Hub token request', res.status, { notFoundIsImage: false });
    }

    let body: unknown;
    try {
      body = await res.json();
    } catch (err) {
      if (err instanceof Error && err.name === 'TimeoutError') {
        throw networkError('Docker Hub token request', err);
      }
      throw new ScanError('REGISTRY_ERROR', 'Docker Hub token response was not valid JSON', {
        transient: true,
      });
    }
    const b = (body ?? {}) as {
      token?: unknown;
      access_token?: unknown;
      expires_in?: unknown;
      issued_at?: unknown;
    };
    const token = [b.token, b.access_token].find(
      (t): t is string => typeof t === 'string' && t.length > 0,
    );
    if (!token) {
      throw new ScanError('REGISTRY_ERROR', 'Docker Hub token response contained no token', {
        transient: true,
      });
    }

    const expiresIn =
      typeof b.expires_in === 'number' && b.expires_in > 0 ? b.expires_in : DEFAULT_EXPIRES_IN_S;
    const issuedParsed = typeof b.issued_at === 'string' ? Date.parse(b.issued_at) : NaN;
    const issuedAt = Number.isNaN(issuedParsed) ? now() : issuedParsed;
    const expiresAt = Math.min(issuedAt + expiresIn * 1000 - SAFETY_MARGIN_MS, now() + MAX_TTL_MS);
    tokenCache.set(repo, { token, expiresAt });
    return token;
  }

  return {
    async resolveDigest(ref) {
      const repo = registryRepository(ref.name);
      const token = await getToken(repo);
      let res: Response;
      try {
        res = await fetchFn(`${REGISTRY_URL}/${repo}/manifests/${ref.tag}`, {
          method: 'HEAD',
          headers: { authorization: `Bearer ${token}`, accept: ACCEPT },
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (err) {
        throw networkError('Docker Hub manifest request', err);
      }

      const remaining = res.headers.get('ratelimit-remaining');
      if (remaining !== null)
        logger.debug({ repo, ratelimitRemaining: remaining }, 'registry rate limit');

      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        // A rejected bearer token may be stale; force a fresh one on the next attempt.
        if (res.status === 401) {
          tokenCache.delete(repo);
          // Docker Hub answers 401, not 404, for a repository that doesn't exist (checked live).
          throw new ScanError(
            'IMAGE_NOT_FOUND',
            `Docker Hub manifest request returned HTTP 401: repository not found or access denied`,
            { transient: false },
          );
        }
        throw statusError('Docker Hub manifest request', res.status, { notFoundIsImage: true });
      }
      await res.body?.cancel().catch(() => {});
      const digest = res.headers.get('docker-content-digest');
      if (!digest) {
        throw new ScanError(
          'REGISTRY_ERROR',
          'Docker Hub response had no docker-content-digest header',
          {
            transient: true,
          },
        );
      }
      return digest;
    },
  };
}
