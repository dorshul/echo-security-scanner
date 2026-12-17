import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { hashFindings } from '../../src/scanner/findings-hash.js';
import { parseTrivyReport } from '../../src/scanner/trivy-report.js';
import type { Finding } from '../../src/scanner/types.js';

const f = parseTrivyReport(
  JSON.parse(
    readFileSync(new URL('../fixtures/trivy/node-14-alpine.trimmed.json', import.meta.url), 'utf8'),
  ),
);

const base: Finding = {
  vulnerabilityId: 'CVE-2024-0001',
  packageName: 'libfoo',
  installedVersion: '1.0',
  fixedVersion: null,
  severity: 'HIGH',
  severitySource: null,
  target: 'os-pkgs/alpine',
  packagePath: '',
  title: null,
  primaryUrl: null,
};

describe('hashFindings', () => {
  it('is order-independent', () => {
    expect(hashFindings(f)).toBe(hashFindings([...f].reverse()));
  });

  it('changes when a finding is removed', () => {
    expect(hashFindings(f)).not.toBe(hashFindings(f.slice(1)));
  });

  it('returns a sha256 hex digest, even for no findings', () => {
    expect(hashFindings([])).toMatch(/^[0-9a-f]{64}$/);
    expect(hashFindings(f)).toMatch(/^[0-9a-f]{64}$/);
  });

  it('is stable for equal input', () => {
    expect(hashFindings([base])).toBe(hashFindings([{ ...base }]));
  });

  it('changes when any serialized field changes', () => {
    const h = hashFindings([base]);
    const variants: Partial<Finding>[] = [
      { vulnerabilityId: 'CVE-2024-0002' },
      { packageName: 'libbar' },
      { installedVersion: '1.1' },
      { fixedVersion: '1.2' },
      { severity: 'LOW' },
      { severitySource: 'nvd' },
      { target: 'lang-pkgs/node-pkg' },
      { packagePath: 'usr/lib' },
      { title: 'x' },
      { primaryUrl: 'https://x' },
    ];
    for (const v of variants) {
      expect(hashFindings([{ ...base, ...v }])).not.toBe(h);
    }
  });

  it('distinguishes null from an empty string', () => {
    expect(hashFindings([{ ...base, title: null }])).not.toBe(
      hashFindings([{ ...base, title: '' }]),
    );
  });

  it('does not confuse field boundaries', () => {
    const a = hashFindings([{ ...base, packageName: 'ab', installedVersion: 'c' }]);
    const b = hashFindings([{ ...base, packageName: 'a', installedVersion: 'bc' }]);
    expect(a).not.toBe(b);
  });
});
