import { z } from 'zod';
import { SEVERITIES } from '../shared/severity.js';
import { MAX_DETAIL_CHARS, ScanError } from './errors.js';
import type { Finding } from './types.js';
import { normalizeVulnerabilityId } from '../shared/vulnerability-id.js';

// Only the fields we use. Trivy's Go structs use `omitempty`, so the optional
// ones are often absent (and `Results` / `Vulnerabilities` may be missing or
// null when nothing was found). Unknown keys are ignored.
const optionalString = z.string().nullish();

const vulnerabilitySchema = z.object({
  VulnerabilityID: z.string().min(1),
  PkgName: z.string().min(1),
  InstalledVersion: z.string(),
  Severity: z.enum(SEVERITIES),
  PkgPath: optionalString,
  PkgID: optionalString,
  FixedVersion: optionalString,
  SeveritySource: optionalString,
  Title: optionalString,
  PrimaryURL: optionalString,
  Status: optionalString,
});

const resultSchema = z.object({
  Target: z.string().optional(),
  Class: z.string().min(1),
  Type: z.string().min(1),
  Vulnerabilities: z.array(vulnerabilitySchema).nullish(),
});

const reportSchema = z.object({
  Results: z.array(resultSchema).nullish(),
});

/**
 * Parses the JSON from `trivy sbom --format json --scanners vuln` into
 * normalized, deduplicated findings. A report with no results is a success
 * with zero findings. Anything that does not match the schema is a permanent
 * PARSE_ERROR (retrying the same scan would give the same bad output).
 */
export function parseTrivyReport(json: unknown): Finding[] {
  const parsed = reportSchema.safeParse(json);
  if (!parsed.success) {
    throw new ScanError('PARSE_ERROR', 'Trivy report did not match the expected schema', {
      transient: false,
      detail: z.prettifyError(parsed.error).slice(0, MAX_DETAIL_CHARS),
    });
  }

  const seen = new Set<string>();
  const findings: Finding[] = [];

  for (const result of parsed.data.Results ?? []) {
    // Never the raw Target: in SBOM mode it embeds the temp SBOM file path.
    const target = `${result.Class}/${result.Type}`;
    for (const v of result.Vulnerabilities ?? []) {
      const finding: Finding = {
        vulnerabilityId: normalizeVulnerabilityId(v.VulnerabilityID),
        packageName: v.PkgName,
        installedVersion: v.InstalledVersion,
        fixedVersion: v.FixedVersion ? v.FixedVersion : null,
        severity: v.Severity,
        severitySource: v.SeveritySource ?? null,
        target,
        packagePath: v.PkgPath ?? '',
        title: v.Title ?? null,
        primaryUrl: v.PrimaryURL ?? null,
      };
      const key = findingKey(finding);
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(finding);
    }
  }

  return findings;
}

/** The identity of a finding, matching the unique key in the findings table. */
export function findingKey(f: Finding): string {
  return JSON.stringify([
    f.vulnerabilityId,
    f.packageName,
    f.installedVersion,
    f.target,
    f.packagePath,
  ]);
}
