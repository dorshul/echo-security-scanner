import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parseTrivyReport } from '../../src/scanner/trivy-report.js';
import { ScanError } from '../../src/scanner/errors.js';
import { SEVERITIES } from '../../src/shared/severity.js';

function load(name: string): unknown {
  return JSON.parse(readFileSync(new URL(`../fixtures/trivy/${name}`, import.meta.url), 'utf8'));
}

function vuln(over: Record<string, unknown> = {}) {
  return {
    VulnerabilityID: 'CVE-2024-0001',
    PkgName: 'libfoo',
    InstalledVersion: '1.0',
    Severity: 'HIGH',
    ...over,
  };
}

function report(vulns: unknown[], over: Record<string, unknown> = {}) {
  return {
    Results: [{ Target: 't', Class: 'os-pkgs', Type: 'alpine', Vulnerabilities: vulns, ...over }],
  };
}

describe('parseTrivyReport', () => {
  it('parses the real node:14-alpine report and normalizes targets', () => {
    const f = parseTrivyReport(load('node-14-alpine.trimmed.json'));
    expect(f.length).toBeGreaterThan(0);
    expect(new Set(f.map((x) => x.target))).toEqual(
      new Set(['os-pkgs/alpine', 'lang-pkgs/node-pkg']),
    );
    expect(f.every((x) => !x.target.includes('.json'))).toBe(true);
  });

  it('maps a missing FixedVersion to null, never to empty string or undefined', () => {
    const f = parseTrivyReport(load('node-14-alpine.trimmed.json'));
    expect(f.some((x) => x.fixedVersion === null)).toBe(true);
    expect(f.some((x) => x.fixedVersion === '' || x.fixedVersion === undefined)).toBe(false);
    expect(f.some((x) => typeof x.fixedVersion === 'string' && x.fixedVersion.length > 0)).toBe(
      true,
    );
  });

  it('never stores the temp SBOM path from the real alpine report', () => {
    const f = parseTrivyReport(load('alpine-3.12.sbom-report.json'));
    expect(f.length).toBeGreaterThan(0);
    expect(f.every((x) => x.target === 'os-pkgs/alpine')).toBe(true);
  });

  describe('real Debian-based report (nginx:1.19, debian 10)', () => {
    const f = parseTrivyReport(load('nginx-1.19.trimmed.json'));

    it('normalizes every target to os-pkgs/debian', () => {
      expect(f.length).toBeGreaterThan(0);
      expect(f.every((x) => x.target === 'os-pkgs/debian')).toBe(true);
    });

    it('keeps the Debian severity source and valid severities', () => {
      expect(f.some((x) => x.severitySource === 'debian')).toBe(true);
      expect(f.every((x) => SEVERITIES.includes(x.severity))).toBe(true);
    });

    it('keeps one finding per package when a CVE affects two packages', () => {
      const pair = f.filter((x) => x.vulnerabilityId === 'CVE-2022-32221');
      expect(pair.map((x) => x.packageName).sort()).toEqual(['curl', 'libcurl4']);
    });

    it('maps unfixed vulnerabilities to null', () => {
      expect(f.some((x) => x.fixedVersion === null)).toBe(true);
      expect(f.some((x) => x.fixedVersion === '')).toBe(false);
    });
  });

  it('treats a report with no Results as zero findings', () => {
    expect(parseTrivyReport(load('no-results.json'))).toEqual([]);
  });

  it('treats Vulnerabilities: null as zero findings', () => {
    expect(parseTrivyReport(load('null-vulns.json'))).toEqual([]);
  });

  it('treats a missing Vulnerabilities key as zero findings', () => {
    expect(
      parseTrivyReport({ Results: [{ Target: 't', Class: 'os-pkgs', Type: 'alpine' }] }),
    ).toEqual([]);
  });

  it('dedupes on the unique key, keeping the first occurrence, and uppercases the id', () => {
    const f = parseTrivyReport(load('duplicates.json'));
    expect(f).toHaveLength(1);
    expect(f[0]?.vulnerabilityId).toBe('CVE-2024-0001');
  });

  it('keeps findings that differ in packagePath or target', () => {
    const f = parseTrivyReport({
      Results: [
        {
          Target: 'a',
          Class: 'lang-pkgs',
          Type: 'node-pkg',
          Vulnerabilities: [vuln({ PkgPath: 'a/x' }), vuln({ PkgPath: 'b/x' })],
        },
        { Target: 'b', Class: 'os-pkgs', Type: 'alpine', Vulnerabilities: [vuln()] },
      ],
    });
    expect(f).toHaveLength(3);
  });

  it('fills optional fields with null / empty defaults', () => {
    const [f] = parseTrivyReport(report([vuln()]));
    expect(f).toEqual({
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
    });
  });

  it('maps all optional fields when present', () => {
    const [f] = parseTrivyReport(
      report([
        vuln({
          FixedVersion: '1.1',
          SeveritySource: 'nvd',
          Title: 'Bad bug',
          PrimaryURL: 'https://avd.aquasec.com/nvd/cve-2024-0001',
          PkgPath: 'usr/lib/foo',
          PkgID: 'libfoo@1.0',
          Status: 'fixed',
        }),
      ]),
    );
    expect(f).toMatchObject({
      fixedVersion: '1.1',
      severitySource: 'nvd',
      title: 'Bad bug',
      primaryUrl: 'https://avd.aquasec.com/nvd/cve-2024-0001',
      packagePath: 'usr/lib/foo',
    });
  });

  it('treats an empty-string FixedVersion as no fix (null)', () => {
    const [f] = parseTrivyReport(report([vuln({ FixedVersion: '' })]));
    expect(f?.fixedVersion).toBeNull();
  });

  it('throws a permanent PARSE_ERROR on missing required fields', () => {
    expect(() => parseTrivyReport({ Results: [{ Vulnerabilities: [{ PkgName: 'x' }] }] })).toThrow(
      expect.objectContaining({ code: 'PARSE_ERROR', transient: false }),
    );
  });

  it('throws PARSE_ERROR on an unknown severity', () => {
    expect(() => parseTrivyReport(report([vuln({ Severity: 'SEVERE' })]))).toThrow(
      expect.objectContaining({ code: 'PARSE_ERROR', transient: false }),
    );
  });

  it('throws a ScanError PARSE_ERROR on non-object input', () => {
    for (const bad of [null, 'x', 42, []]) {
      let caught: unknown;
      try {
        parseTrivyReport(bad);
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(ScanError);
      expect(caught).toMatchObject({ code: 'PARSE_ERROR', transient: false });
    }
  });
});
