export const SEVERITIES = ['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;

export type Severity = (typeof SEVERITIES)[number];

export class InvalidSeverityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidSeverityError';
  }
}

/** Position in the severity order: UNKNOWN = 0 ... CRITICAL = 4. */
export function severityRank(severity: Severity): number {
  return SEVERITIES.indexOf(severity);
}

function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

/**
 * Parses a `?severity=` query value such as "high, Critical".
 * Returns undefined when the parameter is absent. A present-but-empty value or
 * any unknown level throws, so a typo can never silently widen the result set.
 */
export function parseSeverityFilter(raw: string | undefined): Severity[] | undefined {
  if (raw === undefined) return undefined;

  const parts = raw
    .split(',')
    .map((part) => part.trim().toUpperCase())
    .filter((part) => part.length > 0);

  if (parts.length === 0) {
    throw new InvalidSeverityError(`severity must not be empty; allowed: ${SEVERITIES.join(', ')}`);
  }

  const invalid = parts.filter((part) => !isSeverity(part));
  if (invalid.length > 0) {
    throw new InvalidSeverityError(
      `invalid severity: ${invalid.join(', ')}; allowed: ${SEVERITIES.join(', ')}`,
    );
  }

  return [...new Set(parts as Severity[])];
}
