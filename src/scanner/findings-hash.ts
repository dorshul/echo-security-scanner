import { createHash } from 'node:crypto';
import { findingKey } from './trivy-report.js';
import type { Finding } from './types.js';

/**
 * sha256 over all Finding fields, with findings sorted by their unique key so
 * the result does not depend on Trivy's output order. Used to detect whether a
 * scan changed anything. Fields are serialized as a JSON array, so null vs ''
 * and field boundaries stay unambiguous.
 */
export function hashFindings(findings: Finding[]): string {
  const rows = findings
    .map((f) => ({ key: findingKey(f), f }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
    .map(({ f }) => [
      f.vulnerabilityId,
      f.packageName,
      f.installedVersion,
      f.fixedVersion,
      f.severity,
      f.severitySource,
      f.target,
      f.packagePath,
      f.title,
      f.primaryUrl,
    ]);
  return createHash('sha256').update(JSON.stringify(rows)).digest('hex');
}
