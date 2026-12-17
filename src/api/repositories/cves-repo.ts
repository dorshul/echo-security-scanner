import { sql, type Kysely } from 'kysely';
import type { Database, ScanStatus, Severity } from '../../db/database.js';

export interface CveSummaryRow {
  cve_id: string;
  title: string | null;
  primary_url: string | null;
  severities: Severity[];
  max_severity: Severity;
  affected_images_count: number;
  affected_packages: string[];
}

/** `AND f.severity IN (...)` for the filter, or nothing when there is no filter. */
function severityCondition(severities: Severity[] | undefined) {
  return severities && severities.length > 0
    ? sql`AND f.severity IN (${sql.join(severities)})`
    : sql``;
}

/** Number of CVEs `listCveSummaries` would list for the same filter. */
export async function countCves(
  db: Kysely<Database>,
  severities: Severity[] | undefined,
): Promise<number> {
  const { rows } = await sql<{ total: number }>`
    SELECT count(*)::int AS total
    FROM vulnerabilities v
    WHERE EXISTS (
      SELECT 1 FROM findings f JOIN images i ON i.id = f.image_id
      WHERE f.vulnerability_id = v.id AND i.active ${severityCondition(severities)}
    )
  `.execute(db);
  return rows[0]!.total;
}

/**
 * CVEs with at least one finding on an active image that matches the severity filter. Matching
 * only decides WHICH CVEs are listed (the EXISTS); the summary columns are aggregated over all of
 * the CVE's active findings, so a `?severity=HIGH` listing still shows that the same CVE is LOW
 * elsewhere. Sorting relies on `severity` being a Postgres enum, so max() and ORDER BY follow
 * UNKNOWN < LOW < MEDIUM < HIGH < CRITICAL rather than alphabetical order.
 */
export async function listCveSummaries(
  db: Kysely<Database>,
  severities: Severity[] | undefined,
  page: { limit: number; offset: number },
): Promise<CveSummaryRow[]> {
  const { rows } = await sql<CveSummaryRow>`
    SELECT v.id AS cve_id, v.title, v.primary_url,
           s.severities, s.max_severity, s.affected_images_count, s.affected_packages
    FROM vulnerabilities v
    JOIN LATERAL (
      SELECT array_agg(DISTINCT f.severity ORDER BY f.severity DESC)::text[] AS severities,
             max(f.severity) AS max_severity,
             count(DISTINCT f.image_id)::int AS affected_images_count,
             array_agg(DISTINCT f.package_name ORDER BY f.package_name) AS affected_packages
      FROM findings f JOIN images i ON i.id = f.image_id
      WHERE f.vulnerability_id = v.id AND i.active
    ) s ON true
    WHERE EXISTS (
      SELECT 1 FROM findings f JOIN images i ON i.id = f.image_id
      WHERE f.vulnerability_id = v.id AND i.active ${severityCondition(severities)}
    )
    ORDER BY s.max_severity DESC, s.affected_images_count DESC, v.id
    LIMIT ${page.limit} OFFSET ${page.offset}
  `.execute(db);
  return rows;
}

export interface CveHeader {
  id: string;
  title: string | null;
}

/** The CVE, only if it has at least one finding on an active image. */
export function findActiveCve(db: Kysely<Database>, id: string): Promise<CveHeader | undefined> {
  return db
    .selectFrom('vulnerabilities as v')
    .where('v.id', '=', id)
    .where((eb) =>
      eb.exists(
        eb
          .selectFrom('findings as f')
          .innerJoin('images as i', 'i.id', 'f.image_id')
          .whereRef('f.vulnerability_id', '=', 'v.id')
          .where('i.active', '=', true)
          .select(sql`1`.as('one')),
      ),
    )
    .select(['v.id', 'v.title'])
    .executeTakeFirst();
}

export interface CveImageRow {
  image_id: number;
  name: string;
  tag: string;
  last_scan_status: ScanStatus | null;
  last_scan_at: Date | null;
  last_success_at: Date | null;
  last_scan_error: string | null;
  package_name: string;
  installed_version: string;
  fixed_version: string | null;
  severity: Severity;
  severity_source: string | null;
  target: string;
}

/** One query for every affected image and package; the route folds rows into images. */
export function listCveImageFindings(db: Kysely<Database>, id: string): Promise<CveImageRow[]> {
  return db
    .selectFrom('findings as f')
    .innerJoin('images as i', 'i.id', 'f.image_id')
    .where('f.vulnerability_id', '=', id)
    .where('i.active', '=', true)
    .select([
      'i.id as image_id',
      'i.name',
      'i.tag',
      'i.last_scan_status',
      'i.last_scan_at',
      'i.last_success_at',
      'i.last_scan_error',
      'f.package_name',
      'f.installed_version',
      'f.fixed_version',
      'f.severity',
      'f.severity_source',
      'f.target',
    ])
    .orderBy('i.name')
    .orderBy('i.tag')
    .orderBy('i.id')
    .orderBy('f.package_name')
    .orderBy('f.installed_version')
    .orderBy('f.target')
    .orderBy('f.package_path')
    .orderBy('f.id')
    .execute();
}
