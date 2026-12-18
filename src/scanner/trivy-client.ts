import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { MAX_DETAIL_CHARS, ScanError, classifyTrivyFailure } from './errors.js';

/** Prefixes of the per-call temp dirs; `tmp-cleanup.ts` sweeps leftovers of these at startup. */
export const CACHE_DIR_PREFIX = 'echo-trivy-cache-';
export const SBOM_DIR_PREFIX = 'echo-sbom-';

const execFileAsync = promisify(execFile);

const MAX_BUFFER_BYTES = 256 * 1024 * 1024;
const EXEC_TIMEOUT_GRACE_MS = 10_000;
const VERSION_REQUEST_TIMEOUT_MS = 5_000;

export interface TrivyClient {
  /** CycloneDX SBOM (JSON text) for an image in the remote registry. */
  generateSbom(ref: string, platform: string): Promise<string>;
  /** Scans an SBOM against the Trivy server's vulnerability DB; returns the parsed JSON report. */
  scanSbom(sbomJson: string): Promise<unknown>;
  /** `<DB version>@<DB UpdatedAt>` of the server, or null if unknown (no DB yet, or unreachable). */
  dbVersion(): Promise<string | null>;
}

export interface TrivyClientOptions {
  binary: string;
  serverUrl: string;
  timeoutSeconds: number;
  fetchFn?: typeof fetch;
  /** TEST ONLY. Overrides the `execFile` kill timeout (ms) to exercise the timeout path quickly. */
  timeoutMsOverride?: number;
  /** Aborting it kills any running trivy process (used when shutdown runs out of time). */
  signal?: AbortSignal;
  /** TEST ONLY. Overrides the stdout/stderr `maxBuffer` (bytes) to exercise overflow handling. */
  maxBufferOverride?: number;
  /**
   * Registry credentials for the layer pull in `generateSbom` (e.g. a Docker Hub user and access
   * token). Passed to Trivy as TRIVY_USERNAME / TRIVY_PASSWORD in the child's environment, never
   * in argv (argv is visible to every process on the host via `ps`). Both or neither.
   */
  registryUsername?: string;
  registryPassword?: string;
}

interface ExecFailure {
  stdout?: string;
  stderr?: string;
  code?: number | string | null;
  killed?: boolean;
  message?: string;
}

function parseJsonOutput(stdout: string): unknown {
  try {
    return JSON.parse(stdout) as unknown;
  } catch {
    throw new ScanError('PARSE_ERROR', 'Trivy produced output that is not valid JSON', {
      transient: false,
      detail: stdout.slice(0, MAX_DETAIL_CHARS),
    });
  }
}

export function createTrivyClient(opts: TrivyClientOptions): TrivyClient {
  const { binary, serverUrl, timeoutSeconds } = opts;
  const fetchFn = opts.fetchFn ?? fetch;
  const maxBuffer = opts.maxBufferOverride ?? MAX_BUFFER_BYTES;
  const execTimeoutMs = opts.timeoutMsOverride ?? timeoutSeconds * 1000 + EXEC_TIMEOUT_GRACE_MS;

  // Trivy's on-disk cache is a BoltDB file that only one process may open at a time; a second
  // concurrent `trivy` on the same cache dir fails with "cache may be in use by another process".
  // The scan cycle runs SCAN_CONCURRENCY scans at once, so every invocation gets its own cache dir.
  // Nothing is lost: SBOMs are cached by digest in Postgres, and the vulnerability DB lives in
  // trivy-server, not in this client-side cache.
  async function run(args: string[], env?: NodeJS.ProcessEnv): Promise<string> {
    const cacheDir = await mkdtemp(join(tmpdir(), CACHE_DIR_PREFIX));
    try {
      const { stdout } = await execFileAsync(
        binary,
        [args[0]!, '--cache-dir', cacheDir, ...args.slice(1)],
        {
          timeout: execTimeoutMs,
          maxBuffer,
          encoding: 'utf8',
          ...(env ? { env } : {}),
          ...(opts.signal ? { signal: opts.signal } : {}),
        },
      );
      return stdout;
    } catch (e) {
      const err = e as ExecFailure;
      if (opts.signal?.aborted) {
        throw new ScanError(
          'INTERRUPTED',
          'Trivy was stopped because the scanner is shutting down',
          {
            transient: false,
          },
        );
      }
      // Node also sets `killed` on maxBuffer overflow; that is not a timeout.
      if (err.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        throw new ScanError('PARSE_ERROR', 'Trivy output exceeded the maximum buffer size', {
          transient: false,
        });
      }
      // Classify on stderr only. `err.message` embeds the command line (image ref, paths),
      // which could false-match; use it only for spawn errors (string code, e.g. ENOENT).
      const spawnError = typeof err.code === 'string';
      throw classifyTrivyFailure({
        stderr: err.stderr || (spawnError ? (err.message ?? '') : ''),
        exitCode: typeof err.code === 'number' ? err.code : null,
        timedOut: err.killed === true && !spawnError,
      });
    } finally {
      await rm(cacheDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  // Only the layer pull needs registry access; `trivy sbom` talks to trivy-server alone.
  const pullEnv: NodeJS.ProcessEnv | undefined =
    opts.registryUsername !== undefined && opts.registryPassword !== undefined
      ? {
          ...process.env,
          TRIVY_USERNAME: opts.registryUsername,
          TRIVY_PASSWORD: opts.registryPassword,
        }
      : undefined;

  return {
    async generateSbom(ref, platform) {
      const stdout = await run(
        [
          'image',
          '--quiet',
          '--format',
          'cyclonedx',
          '--image-src',
          'remote',
          '--platform',
          platform,
          // No vuln matching happens here, so the vuln DB is skipped. Not the Java DB: the jar
          // analyzer needs it to identify jars, and with a fresh cache dir per call
          // `--skip-java-db-update` fails on any image with jars.
          '--skip-db-update',
          '--timeout',
          `${timeoutSeconds}s`,
          ref,
        ],
        pullEnv,
      );
      // Fail fast on exit 0 with empty/non-JSON/non-CycloneDX output rather than caching a bad
      // SBOM (a cached SBOM is reused for every later scan of the digest).
      const parsed = parseJsonOutput(stdout) as { bomFormat?: unknown } | null;
      if (parsed === null || typeof parsed !== 'object' || parsed.bomFormat !== 'CycloneDX') {
        throw new ScanError('PARSE_ERROR', 'Trivy output is not a CycloneDX SBOM', {
          transient: false,
          detail: stdout.slice(0, MAX_DETAIL_CHARS),
        });
      }
      return stdout;
    },

    async scanSbom(sbomJson) {
      const dir = await mkdtemp(join(tmpdir(), SBOM_DIR_PREFIX));
      try {
        const file = join(dir, 'sbom.cdx.json');
        await writeFile(file, sbomJson);
        const stdout = await run([
          'sbom',
          '--quiet',
          '--server',
          serverUrl,
          '--format',
          'json',
          '--scanners',
          'vuln',
          '--timeout',
          `${timeoutSeconds}s`,
          file,
        ]);
        return parseJsonOutput(stdout);
      } finally {
        // Cleanup failure must never mask the original error.
        await rm(dir, { recursive: true, force: true }).catch(() => {});
      }
    },

    async dbVersion() {
      try {
        const res = await fetchFn(`${serverUrl}/version`, {
          signal: AbortSignal.timeout(VERSION_REQUEST_TIMEOUT_MS),
        });
        if (!res.ok) return null;
        const body = (await res.json()) as {
          VulnerabilityDB?: { Version?: number; UpdatedAt?: string };
        };
        const db = body.VulnerabilityDB;
        if (db?.Version === undefined || db.UpdatedAt === undefined) return null;
        return `${db.Version}@${db.UpdatedAt}`;
      } catch {
        return null;
      }
    },
  };
}
