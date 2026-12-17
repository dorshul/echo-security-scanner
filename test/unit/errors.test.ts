import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { ScanError, classifyTrivyFailure, toScanError } from '../../src/scanner/errors.js';

const read = (name: string) =>
  readFileSync(new URL(`../fixtures/trivy-stderr/${name}`, import.meta.url), 'utf8');
const classify = (stderr: string, exitCode: number | null = 1, timedOut = false) =>
  classifyTrivyFailure({ stderr, exitCode, timedOut });

describe('classifyTrivyFailure (real captured stderr)', () => {
  it.each([
    ['not-found.txt', 'IMAGE_NOT_FOUND', false],
    ['invalid-ref.txt', 'INVALID_REFERENCE', false],
    ['server-down.txt', 'TRIVY_SERVER_UNAVAILABLE', true],
    ['rate-limited.txt', 'RATE_LIMITED', true],
    ['unauthorized.txt', 'UNAUTHORIZED', false],
  ] as const)('%s -> %s', (file, code, transient) => {
    expect(classify(read(file))).toMatchObject({ code, transient });
  });

  it('server-down stays TRIVY_SERVER_UNAVAILABLE even though it also says "connection refused"', () => {
    expect(read('server-down.txt')).toContain('connection refused');
    expect(classify(read('server-down.txt')).code).toBe('TRIVY_SERVER_UNAVAILABLE');
  });

  it('checks RATE_LIMITED before UNAUTHORIZED', () => {
    expect(classify('UNAUTHORIZED: x\nTOOMANYREQUESTS: slow down').code).toBe('RATE_LIMITED');
  });

  it('does not treat unrelated "not found" or "permission denied" text as permanent registry errors', () => {
    expect(classify('open /cache/db: permission denied').code).toBe('UNKNOWN');
    expect(classify('open /tmp/x/sbom.json: file not found').code).toBe('UNKNOWN');
  });

  describe('Trivy "unable to find the specified image" wrapper', () => {
    const wrap = (cause: string) =>
      `FATAL\tunable to find the specified image "a:b" in ["remote"]: 1 error occurred:\n\t* remote error: ${cause}\n`;
    it('keeps wrapped network errors transient', () => {
      expect(
        classify(wrap('Get "https://index.docker.io/v2/": dial tcp 1.2.3.4:443: i/o timeout')),
      ).toMatchObject({
        code: 'NETWORK',
        transient: true,
      });
    });
    it('keeps wrapped 5xx errors transient', () => {
      const r = classify(
        wrap('GET https://index.docker.io/v2/: unexpected HTTP status: 503 Service Unavailable'),
      );
      expect(r).toMatchObject({ code: 'REGISTRY_ERROR', transient: true });
    });
    it('still classifies the real not-found sample as IMAGE_NOT_FOUND', () => {
      expect(read('not-found.txt')).toContain('unable to find the specified image');
      expect(classify(read('not-found.txt'))).toMatchObject({
        code: 'IMAGE_NOT_FOUND',
        transient: false,
      });
    });
  });

  it('classifies timeouts', () => {
    expect(classify('', null, true)).toMatchObject({ code: 'TIMEOUT', transient: true });
    expect(classify('FATAL context deadline exceeded')).toMatchObject({
      code: 'TIMEOUT',
      transient: true,
    });
  });

  it('classifies registry 5xx and plain network failures as transient', () => {
    expect(classify('unexpected HTTP status: 503 Service Unavailable')).toMatchObject({
      code: 'REGISTRY_ERROR',
      transient: true,
    });
    expect(classify('dial tcp: lookup index.docker.io: no such host')).toMatchObject({
      code: 'NETWORK',
      transient: true,
    });
  });

  it('falls back to UNKNOWN (transient) and truncates detail to 4096 chars', () => {
    const r = classify('x'.repeat(10_000), 2);
    expect(r).toMatchObject({ code: 'UNKNOWN', transient: true });
    expect(r.detail).toHaveLength(4096);
  });
});

describe('toScanError', () => {
  it('returns ScanErrors unchanged', () => {
    const e = new ScanError('PARSE_ERROR', 'x', { transient: false });
    expect(toScanError(e)).toBe(e);
  });
  it('wraps other values as transient UNKNOWN', () => {
    expect(toScanError(new Error('boom'))).toMatchObject({
      code: 'UNKNOWN',
      transient: true,
      message: 'boom',
    });
    expect(toScanError('str')).toMatchObject({ code: 'UNKNOWN', transient: true, message: 'str' });
  });
});
