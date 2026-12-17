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
