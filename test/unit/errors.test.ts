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
