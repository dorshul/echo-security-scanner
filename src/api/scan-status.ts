import type { ScanStatus } from '../db/database.js';

/**
 * What an image's scan status can be over the API. `images.last_scan_status` is only ever written
 * as `succeeded` or `failed` (a scan in progress is only visible on `scan_runs`), so `running` is
 * not advertised.
 */
export const IMAGE_SCAN_STATUSES = ['never_scanned', 'succeeded', 'failed'] as const;
export type ImageScanStatus = (typeof IMAGE_SCAN_STATUSES)[number];

export interface ScanStatusView {
  status: ImageScanStatus;
  last_scan_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  stale: boolean;
}

export interface ScanStatusSource {
  last_scan_status: ScanStatus | null;
  last_scan_at: Date | null;
  last_success_at: Date | null;
  last_scan_error: string | null;
}

/** The staleness threshold: a result older than two scan intervals is not trustworthy. */
export function staleThresholdMs(intervalMinutes: number): number {
  return 2 * intervalMinutes * 60_000;
}

/**
 * stale = never succeeded, or the last success is older than 2 x interval. Exposed with the
 * status so an image that is never scanned or keeps failing cannot look clean.
 */
export function toScanStatus(
  image: ScanStatusSource,
  now: Date,
  intervalMinutes: number,
): ScanStatusView {
  const stale =
    image.last_success_at === null ||
    now.getTime() - image.last_success_at.getTime() > staleThresholdMs(intervalMinutes);

  return {
    status:
      image.last_scan_status === 'succeeded' || image.last_scan_status === 'failed'
        ? image.last_scan_status
        : 'never_scanned',
    last_scan_at: image.last_scan_at?.toISOString() ?? null,
    last_success_at: image.last_success_at?.toISOString() ?? null,
    last_error: image.last_scan_error,
    stale,
  };
}
