import type { Severity } from '../shared/severity.js';

export interface Finding {
  vulnerabilityId: string;
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
  severity: Severity;
  severitySource: string | null;
  /** `${Class}/${Type}` of the Trivy result, e.g. `os-pkgs/alpine`. */
  target: string;
  packagePath: string;
  title: string | null;
  primaryUrl: string | null;
}

export interface ScanTarget {
  imageId: number;
  name: string;
  tag: string;
}
