import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { ScanError, classifyTrivyFailure } from './errors.js';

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
  /**
   * TEST ONLY. Overrides the `execFile` kill timeout in milliseconds so tests can
   * exercise the timeout path without waiting `timeoutSeconds * 1000 + 10_000` ms.
   * Never set this in production code.
   */
  timeoutMsOverride?: number;
}

interface ExecFailure {
  stdout?: string;
  stderr?: string;
  code?: number | string | null;
  killed?: boolean;
  message?: string;
}

export function createTrivyClient(opts: TrivyClientOptions): TrivyClient {
  const { binary, serverUrl, timeoutSeconds } = opts;
  const fetchFn = opts.fetchFn ?? fetch;
  const execTimeoutMs = opts.timeoutMsOverride ?? timeoutSeconds * 1000 + EXEC_TIMEOUT_GRACE_MS;

  async function run(args: string[]): Promise<string> {
    try {
      const { stdout } = await execFileAsync(binary, args, {
        timeout: execTimeoutMs,
        maxBuffer: MAX_BUFFER_BYTES,
        encoding: 'utf8',
      });
      return stdout;
    } catch (e) {
      const err = e as ExecFailure;
      throw classifyTrivyFailure({
        // Spawn errors (e.g. ENOENT) have no stderr; fall back to the message.
        stderr: err.stderr || err.message || '',
        exitCode: typeof err.code === 'number' ? err.code : null,
        timedOut: err.killed === true,
      });
    }
  }

  return {
    generateSbom(ref, platform) {
      return run([
        'image',
        '--quiet',
        '--format',
        'cyclonedx',
        '--image-src',
        'remote',
        '--platform',
        platform,
        '--timeout',
        `${timeoutSeconds}s`,
        ref,
      ]);
    },

    async scanSbom(sbomJson) {
      const dir = await mkdtemp(join(tmpdir(), 'echo-sbom-'));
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
        try {
          return JSON.parse(stdout) as unknown;
        } catch {
          throw new ScanError('PARSE_ERROR', 'Trivy produced output that is not valid JSON', {
            transient: false,
            detail: stdout.slice(0, 4096),
          });
        }
      } finally {
        await rm(dir, { recursive: true, force: true });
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
