import { describe, expect, it } from 'vitest';
import { toScanStatus } from '../../src/api/scan-status.js';
import { paginationQuery, scanStatusSchema, severityQuery } from '../../src/api/schemas.js';

const now = new Date('2026-12-17T12:00:00.000Z');
const minutesAgo = (m: number) => new Date(now.getTime() - m * 60_000);

const base = {
  last_scan_status: null,
  last_scan_at: null,
  last_success_at: null,
  last_scan_error: null,
} as const;

describe('toScanStatus', () => {
  it('reports a never-scanned image as never_scanned and stale', () => {
    expect(toScanStatus(base, now, 15)).toEqual({
      status: 'never_scanned',
      last_scan_at: null,
      last_success_at: null,
      last_error: null,
      stale: true,
    });
  });

  it('is not stale when the last success is within 2 intervals', () => {
    const status = toScanStatus(
      {
        ...base,
        last_scan_status: 'succeeded',
        last_scan_at: minutesAgo(20),
        last_success_at: minutesAgo(20),
      },
      now,
      15,
    );
    expect(status.status).toBe('succeeded');
    expect(status.stale).toBe(false);
    expect(status.last_success_at).toBe(minutesAgo(20).toISOString());
  });

  it('is stale when the last success is older than 2 intervals', () => {
    const status = toScanStatus(
      { ...base, last_scan_status: 'succeeded', last_success_at: minutesAgo(31) },
      now,
      15,
    );
    expect(status.stale).toBe(true);
  });

  it('is not stale exactly at 2 intervals (stale means older than)', () => {
    const status = toScanStatus(
      { ...base, last_scan_status: 'succeeded', last_success_at: minutesAgo(30) },
      now,
      15,
    );
    expect(status.stale).toBe(false);
  });

  it('keeps a failed image stale-aware and exposes the error', () => {
    const status = toScanStatus(
      {
        last_scan_status: 'failed',
        last_scan_at: minutesAgo(5),
        last_success_at: minutesAgo(60),
        last_scan_error: 'registry unreachable',
      },
      now,
      15,
    );
    expect(status).toMatchObject({
      status: 'failed',
      last_error: 'registry unreachable',
      stale: true,
    });
  });
});

describe('scanStatusSchema', () => {
  it('advertises only the statuses an image can actually report', () => {
    // images.last_scan_status is only ever written as succeeded or failed.
    expect(scanStatusSchema.shape.status.options).toEqual(['never_scanned', 'succeeded', 'failed']);
  });
});

describe('paginationQuery', () => {
  it('applies defaults', () => {
    expect(paginationQuery.parse({})).toEqual({ limit: 50, offset: 0 });
  });

  it('coerces strings from the query string', () => {
    expect(paginationQuery.parse({ limit: '10', offset: '5' })).toEqual({ limit: 10, offset: 5 });
  });

  it.each([{ limit: '0' }, { limit: '501' }, { limit: 'abc' }, { offset: '-1' }])(
    'rejects %o',
    (query) => {
      expect(paginationQuery.safeParse(query).success).toBe(false);
    },
  );
});

describe('severityQuery', () => {
  it('parses a messy list', () => {
    expect(severityQuery.parse('high, Critical')).toEqual(['HIGH', 'CRITICAL']);
  });

  it('is optional', () => {
    expect(severityQuery.parse(undefined)).toBeUndefined();
  });

  it('names the bad value in the error', () => {
    const result = severityQuery.safeParse('SEVERE');
    expect(result.success).toBe(false);
    expect(JSON.stringify(result.error?.issues)).toContain('SEVERE');
  });

  it('rejects an empty value', () => {
    expect(severityQuery.safeParse('').success).toBe(false);
  });
});
