import { describe, expect, it } from 'vitest';
import {
  InvalidSeverityError,
  SEVERITIES,
  parseSeverityFilter,
  severityRank,
} from '../../src/shared/severity.js';

describe('severity', () => {
  it('orders severities from UNKNOWN to CRITICAL', () => {
    expect(SEVERITIES.map(severityRank)).toEqual([0, 1, 2, 3, 4]);
    expect(severityRank('CRITICAL')).toBeGreaterThan(severityRank('HIGH'));
  });

  it('returns undefined when no filter is given', () => {
    expect(parseSeverityFilter(undefined)).toBeUndefined();
  });

  it('accepts messy input: whitespace and any case', () => {
    expect(parseSeverityFilter('high, Critical')).toEqual(['HIGH', 'CRITICAL']);
  });

  it('dedupes repeated values', () => {
    expect(parseSeverityFilter('LOW,low')).toEqual(['LOW']);
  });

  it('rejects an empty filter', () => {
    expect(() => parseSeverityFilter('')).toThrow(InvalidSeverityError);
    expect(() => parseSeverityFilter(' , ')).toThrow(InvalidSeverityError);
  });

  it('rejects unknown values and names them in the message', () => {
    expect(() => parseSeverityFilter('SEVERE')).toThrow(/SEVERE/);
    expect(() => parseSeverityFilter('HIGH,SEVERE')).toThrow(InvalidSeverityError);
  });
});
