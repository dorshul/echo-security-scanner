export type ScanErrorCode =
  | 'IMAGE_NOT_FOUND'
  | 'UNAUTHORIZED'
  | 'INVALID_REFERENCE'
  | 'PARSE_ERROR'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'NETWORK'
  | 'REGISTRY_ERROR'
  | 'TRIVY_SERVER_UNAVAILABLE'
  | 'WORKER_LOST'
  | 'IMAGE_INACTIVE'
  | 'UNKNOWN';

/**
 * A scan failure with a stable code. `transient` tells the job runner whether a
 * retry can help (true) or the failure is permanent (false).
 */
export class ScanError extends Error {
  readonly code: ScanErrorCode;
  readonly transient: boolean;
  readonly detail?: string;

  constructor(code: ScanErrorCode, message: string, opts: { transient: boolean; detail?: string }) {
    super(message);
    this.name = 'ScanError';
    this.code = code;
    this.transient = opts.transient;
    if (opts.detail !== undefined) this.detail = opts.detail;
  }
}

/** Max characters of raw tool output (stderr, stdout, validation text) kept in `ScanError.detail`. */
export const MAX_DETAIL_CHARS = 4096;

/** Wraps any thrown value as a ScanError; unknown failures are `UNKNOWN` and transient. */
export function toScanError(e: unknown): ScanError {
  if (e instanceof ScanError) return e;
  const message = e instanceof Error ? e.message : String(e);
  return new ScanError('UNKNOWN', message, { transient: true });
}

// Patterns are matched against real Trivy v0.77.0 stderr (see test/fixtures/trivy-stderr).
// Each is kept specific: bare "not found" or "429" would also match unrelated text
// (file paths, digests, port numbers).
const RATE_LIMITED = /TOOMANYREQUESTS|too many requests|rate limit|HTTP status: 429/i;
// Deliberately NOT "unable to find the specified image": Trivy wraps every image-source
// failure (5xx, timeouts, DNS) in that sentence, so it would make transient errors permanent.
const NOT_FOUND = /MANIFEST_UNKNOWN|manifest unknown|NAME_UNKNOWN|repository [^\s]+ not found/i;
// DENIED is the registry error code; matched case-sensitively with its colon so that
// "permission denied" (a local file error) is not mistaken for a registry refusal.
const UNAUTHORIZED = /UNAUTHORIZED|\bDENIED:|authentication required|HTTP status: 40[13]/;
const INVALID_REFERENCE =
  /could not parse reference|failed to parse the image name|invalid reference format/i;
const DEADLINE = /context deadline exceeded/i;
// Every request to `trivy server` goes through a twirp RPC path, so "twirp" in stderr
// identifies the server as the failing party, even if the underlying cause is
// "connection refused" (which on its own would look like a registry NETWORK failure).
const SERVER_UNAVAILABLE = /twirp error|\/twirp\//i;
// Defensive: the HTTP-status patterns are not from captured samples; if they miss, the
// failure falls through to NETWORK/UNKNOWN, which are also transient (safe fallback).
const REGISTRY_ERROR = /HTTP status: 5\d\d|BAD_GATEWAY|SERVICE_UNAVAILABLE/i;
const NETWORK =
  /connection refused|connection reset|no such host|i\/o timeout|TLS handshake|network is unreachable|unexpected EOF/i;

/**
 * Maps a failed Trivy invocation to a ScanError. Order matters: rate limiting is
 * checked before unauthorized (registries can send 429 with auth hints), and the
 * trivy-server check precedes the generic network check because a server outage
 * also reads "connection refused".
 */
export function classifyTrivyFailure(input: {
  stderr: string;
  exitCode: number | null;
  timedOut: boolean;
}): ScanError {
  const { stderr, exitCode, timedOut } = input;
  const detail = stderr.slice(0, MAX_DETAIL_CHARS);
  const fail = (code: ScanErrorCode, message: string, transient: boolean) =>
    new ScanError(code, message, { transient, detail });

  if (timedOut) return fail('TIMEOUT', 'Trivy timed out', true);
  if (RATE_LIMITED.test(stderr)) return fail('RATE_LIMITED', 'Registry rate limit reached', true);
  if (NOT_FOUND.test(stderr)) return fail('IMAGE_NOT_FOUND', 'Image or tag not found', false);
  if (UNAUTHORIZED.test(stderr)) return fail('UNAUTHORIZED', 'Registry denied access', false);
  if (INVALID_REFERENCE.test(stderr))
    return fail('INVALID_REFERENCE', 'Invalid image reference', false);
  if (DEADLINE.test(stderr)) return fail('TIMEOUT', 'Trivy deadline exceeded', true);
  if (SERVER_UNAVAILABLE.test(stderr))
    return fail('TRIVY_SERVER_UNAVAILABLE', 'Trivy server unavailable', true);
  if (REGISTRY_ERROR.test(stderr))
    return fail('REGISTRY_ERROR', 'Registry returned a server error', true);
  if (NETWORK.test(stderr)) return fail('NETWORK', 'Network error while scanning', true);
  return fail('UNKNOWN', `Trivy failed (exit code ${exitCode ?? 'none'})`, true);
}
