import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createTrivyClient } from '../../src/scanner/trivy-client.js';

const FAKE = fileURLToPath(new URL('../fixtures/fake-trivy.mjs', import.meta.url));
const SERVER = 'http://trivy:4954';

let logDir: string;
let logFile: string;

beforeEach(() => {
  logDir = mkdtempSync(join(tmpdir(), 'fake-trivy-log-'));
  logFile = join(logDir, 'calls.log');
  vi.stubEnv('FAKE_TRIVY_LOG', logFile);
});
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(logDir, { recursive: true, force: true });
});

function client(
  mode?: string,
  extra: {
    timeoutMsOverride?: number;
    maxBufferOverride?: number;
    fetchFn?: typeof fetch;
    registryUsername?: string;
    registryPassword?: string;
    signal?: AbortSignal;
  } = {},
) {
  if (mode) vi.stubEnv('FAKE_TRIVY_MODE', mode);
  return createTrivyClient({ binary: FAKE, serverUrl: SERVER, timeoutSeconds: 30, ...extra });
}

/** The last argv element the fake received on its (single) call: image ref or SBOM file. */
const lastArg = () => readFileSync(logFile, 'utf8').trim().split('\n').at(-1)!;

describe('generateSbom', () => {
  it('runs `trivy image` for the remote registry on the requested platform, without --server', async () => {
    const out = JSON.parse(await client().generateSbom('nginx:1.19', 'linux/amd64')) as {
      argv: string[];
    };
    const { argv } = out;
    expect(argv[0]).toBe('image');
    expect(argv).toEqual(
      expect.arrayContaining(['--platform', 'linux/amd64', '--image-src', 'remote']),
    );
    expect(argv).toEqual(expect.arrayContaining(['--format', 'cyclonedx', '--timeout', '30s']));
    expect(argv).not.toContain('--server');
    // Never download the vulnerability DB for SBOM generation, even if Trivy's defaults change.
    expect(argv).toContain('--skip-db-update');
    // The Java DB must stay available: the jar analyzer needs it, and with a fresh cache dir per
    // call `--skip-java-db-update` makes Trivy fail on any image that contains jars.
    expect(argv).not.toContain('--skip-java-db-update');
    expect(argv.at(-1)).toBe('nginx:1.19');
  });

  it('gives every invocation its own Trivy cache dir (concurrent scans must not share one) and removes it', async () => {
    const c = client();
    const [a, b] = await Promise.all([
      c.generateSbom('a:1', 'linux/amd64'),
      c.generateSbom('b:1', 'linux/amd64'),
    ]);
    for (const o of [a, b]) {
      expect((JSON.parse(o) as { cacheDirExistedDuring: boolean }).cacheDirExistedDuring).toBe(
        true,
      );
    }
    const dirs = [a, b].map((o) => {
      const { argv } = JSON.parse(o) as { argv: string[] };
      return argv[argv.indexOf('--cache-dir') + 1]!;
    });
    expect(dirs[0]).toBeTruthy();
    expect(dirs[0]).not.toBe(dirs[1]);
    for (const d of dirs) expect(existsSync(d)).toBe(false);
  });

  it('passes registry credentials to the layer pull via env only, never argv', async () => {
    vi.stubEnv('TRIVY_USERNAME', undefined);
    vi.stubEnv('TRIVY_PASSWORD', undefined);
    const c = client(undefined, { registryUsername: 'hubuser', registryPassword: 's3cret-token' });
    const out = JSON.parse(await c.generateSbom('nginx:1.19', 'linux/amd64')) as {
      argv: string[];
      credentials: { username: string | null; passwordSet: boolean; passwordInArgv: boolean };
    };
    expect(out.credentials).toEqual({
      username: 'hubuser',
      passwordSet: true,
      passwordInArgv: false,
    });
    expect(out.argv.join(' ')).not.toContain('s3cret-token');
  });

  it('runs anonymously when no credentials are configured', async () => {
    vi.stubEnv('TRIVY_USERNAME', undefined);
    vi.stubEnv('TRIVY_PASSWORD', undefined);
    const out = JSON.parse(await client().generateSbom('nginx:1.19', 'linux/amd64')) as {
      credentials: { username: string | null; passwordSet: boolean };
    };
    expect(out.credentials).toMatchObject({ username: null, passwordSet: false });
  });

  it('rejects output that is JSON but not a CycloneDX SBOM (PARSE_ERROR, never cached)', async () => {
    await expect(
      client('not-cyclonedx').generateSbom('nginx:1.19', 'linux/amd64'),
    ).rejects.toMatchObject({ code: 'PARSE_ERROR', transient: false });
  });

  it('classifies failures from stderr', async () => {
    await expect(client('fail-notfound').generateSbom('x:y', 'linux/amd64')).rejects.toMatchObject({
      code: 'IMAGE_NOT_FOUND',
      transient: false,
    });
  });

  it('classifies a killed process as TIMEOUT', async () => {
    await expect(
      client('sleep', { timeoutMsOverride: 300 }).generateSbom('x:y', 'linux/amd64'),
    ).rejects.toMatchObject({
      code: 'TIMEOUT',
      transient: true,
    });
  });

  it('stops a running trivy when the kill signal aborts, as INTERRUPTED', async () => {
    const kill = new AbortController();
    const started = Date.now();
    setTimeout(() => kill.abort(), 100);
    await expect(
      client('sleep', { signal: kill.signal }).generateSbom('x:y', 'linux/amd64'),
    ).rejects.toMatchObject({ code: 'INTERRUPTED' });
    expect(Date.now() - started).toBeLessThan(5_000);
  });

  it('does not report maxBuffer overflow as TIMEOUT', async () => {
    await expect(
      client('big', { maxBufferOverride: 1000 }).generateSbom('x:y', 'linux/amd64'),
    ).rejects.toMatchObject({
      code: 'PARSE_ERROR',
      transient: false,
    });
  });

  it.each(['empty', 'garbage'])(
    'fails fast with PARSE_ERROR on exit 0 with %s stdout',
    async (mode) => {
      await expect(client(mode).generateSbom('x:y', 'linux/amd64')).rejects.toMatchObject({
        code: 'PARSE_ERROR',
        transient: false,
      });
    },
  );

  it('reports a missing binary as UNKNOWN rather than throwing a raw error', async () => {
    const c = createTrivyClient({
      binary: '/nonexistent/trivy',
      serverUrl: SERVER,
      timeoutSeconds: 5,
    });
    await expect(c.generateSbom('x:y', 'linux/amd64')).rejects.toMatchObject({ code: 'UNKNOWN' });
  });
});

describe('scanSbom', () => {
  it('runs `trivy sbom --server` on a temp file holding the SBOM, then deletes it', async () => {
    const report = (await client().scanSbom('{"bomFormat":"CycloneDX"}')) as {
      argv: string[];
      sbomContent: string;
    };
    expect(report.argv[0]).toBe('sbom');
    expect(report.argv).toEqual(
      expect.arrayContaining(['--server', SERVER, '--scanners', 'vuln', '--format', 'json']),
    );
    expect(report.sbomContent).toBe('{"bomFormat":"CycloneDX"}');
    const file = report.argv.at(-1)!;
    expect(existsSync(file)).toBe(false);
    expect(existsSync(dirname(file))).toBe(false);
  });

  it('never passes registry credentials to the server-side vuln scan', async () => {
    vi.stubEnv('TRIVY_USERNAME', undefined);
    vi.stubEnv('TRIVY_PASSWORD', undefined);
    const c = client(undefined, { registryUsername: 'hubuser', registryPassword: 's3cret-token' });
    const report = (await c.scanSbom('{"bomFormat":"CycloneDX"}')) as {
      credentials: { username: string | null; passwordSet: boolean };
    };
    expect(report.credentials).toMatchObject({ username: null, passwordSet: false });
  });

  it('deletes the temp dir when Trivy fails', async () => {
    await expect(client('fail-notfound').scanSbom('{}')).rejects.toMatchObject({
      code: 'IMAGE_NOT_FOUND',
    });
    expect(existsSync(dirname(lastArg()))).toBe(false);
  });

  it('deletes the temp dir on timeout', async () => {
    await expect(client('sleep', { timeoutMsOverride: 300 }).scanSbom('{}')).rejects.toMatchObject({
      code: 'TIMEOUT',
    });
    expect(existsSync(dirname(lastArg()))).toBe(false);
  });

  it('turns unparseable stdout into a permanent PARSE_ERROR and still cleans up', async () => {
    await expect(client('garbage').scanSbom('{}')).rejects.toMatchObject({
      code: 'PARSE_ERROR',
      transient: false,
    });
    expect(existsSync(dirname(lastArg()))).toBe(false);
  });
});

describe('dbVersion', () => {
  const json = (body: unknown) => (async () => new Response(JSON.stringify(body))) as typeof fetch;

  it('returns Version@UpdatedAt from GET /version', async () => {
    const fetchFn = vi.fn(
      json({
        Version: '0.77.0',
        VulnerabilityDB: { Version: 2, UpdatedAt: '2026-12-17T13:12:33.173774472Z' },
      }),
    );
    expect(await client(undefined, { fetchFn }).dbVersion()).toBe(
      '2@2026-12-17T13:12:33.173774472Z',
    );
    expect(fetchFn.mock.calls[0]![0]).toBe(`${SERVER}/version`);
    expect(fetchFn.mock.calls[0]![1]?.signal).toBeInstanceOf(AbortSignal);
  });

  it('returns null when the DB block is absent', async () => {
    expect(
      await client(undefined, { fetchFn: json({ Version: '0.77.0' }) }).dbVersion(),
    ).toBeNull();
  });

  it('returns null when the request fails or returns non-2xx', async () => {
    const boom = (async () => {
      throw new Error('ECONNREFUSED');
    }) as typeof fetch;
    expect(await client(undefined, { fetchFn: boom }).dbVersion()).toBeNull();
    const err = (async () => new Response('x', { status: 500 })) as typeof fetch;
    expect(await client(undefined, { fetchFn: err }).dbVersion()).toBeNull();
  });
});
