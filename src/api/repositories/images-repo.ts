import { sql, type Kysely } from 'kysely';
import type { Database, ScanStatus, Severity } from '../../db/database.js';

export interface ImageSummaryRow {
  name: string;
  tag: string;
  current_digest: string | null;
  last_scan_status: ScanStatus | null;
  last_scan_at: Date | null;
  last_success_at: Date | null;
  last_scan_error: string | null;
  cves_total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  findings_total: number;
}

export async function countActiveImages(db: Kysely<Database>): Promise<number> {
  const row = await db
    .selectFrom('images')
    .where('active', '=', true)
    .select(sql<number>`count(*)`.as('total'))
    .executeTakeFirstOrThrow();
  return Number(row.total);
}

/**
 * Active images with distinct-CVE counts per severity. The inner query collapses findings to one
 * row per (image, CVE) at its highest severity, so a CVE that hits two packages, or has two
 * severities, is counted once. LEFT JOIN keeps images without findings (zero counts).
 */
export async function listImageSummaries(
  db: Kysely<Database>,
  page: { limit: number; offset: number },
): Promise<ImageSummaryRow[]> {
  const { rows } = await sql<ImageSummaryRow>`
    SELECT i.name, i.tag, i.current_digest, i.last_scan_status, i.last_scan_at,
           i.last_success_at, i.last_scan_error,
           COALESCE(c.cves_total, 0)::int AS cves_total,
           COALESCE(c.critical, 0)::int AS critical,
           COALESCE(c.high, 0)::int AS high,
           COALESCE(c.medium, 0)::int AS medium,
           COALESCE(c.low, 0)::int AS low,
           COALESCE(c.unknown, 0)::int AS unknown,
           COALESCE(c.findings_total, 0)::int AS findings_total
    FROM images i
    LEFT JOIN (
      SELECT image_id,
             count(*) AS cves_total,
             count(*) FILTER (WHERE max_severity = 'CRITICAL') AS critical,
             count(*) FILTER (WHERE max_severity = 'HIGH') AS high,
             count(*) FILTER (WHERE max_severity = 'MEDIUM') AS medium,
             count(*) FILTER (WHERE max_severity = 'LOW') AS low,
             count(*) FILTER (WHERE max_severity = 'UNKNOWN') AS unknown,
             sum(finding_count) AS findings_total
      FROM (
        SELECT image_id, vulnerability_id, max(severity) AS max_severity, count(*) AS finding_count
        FROM findings
        GROUP BY image_id, vulnerability_id
      ) per_cve
      GROUP BY image_id
    ) c ON c.image_id = i.id
    WHERE i.active
    ORDER BY i.name, i.tag, i.id
    LIMIT ${page.limit} OFFSET ${page.offset}
  `.execute(db);
  return rows;
}

export interface ImageRef {
  id: number;
  name: string;
  tag: string;
  last_scan_status: ScanStatus | null;
  last_scan_at: Date | null;
  last_success_at: Date | null;
  last_scan_error: string | null;
}

/** An inactive image is treated as unknown. */
export function findActiveImage(
  db: Kysely<Database>,
  name: string,
  tag: string,
): Promise<ImageRef | undefined> {
  return db
    .selectFrom('images')
    .where('name', '=', name)
    .where('tag', '=', tag)
    .where('active', '=', true)
    .select([
      'id',
      'name',
      'tag',
      'last_scan_status',
      'last_scan_at',
      'last_success_at',
      'last_scan_error',
    ])
    .executeTakeFirst();
}

export interface ImageCveRow {
  vulnerability_id: string;
  max_severity: Severity;
  title: string | null;
}

export interface ImageFindingRow {
  vulnerability_id: string;
  severity: Severity;
  severity_source: string | null;
  package_name: string;
  installed_version: string;
  fixed_version: string | null;
  target: string;
}

/**
 * The image's CVEs that have at least one finding matching `severities` (any match; no filter
 * means all). One row per CVE, so it counts CVEs the same way `/api/images` does.
 */
function matchingCves(db: Kysely<Database>, imageId: number, severities: Severity[] | undefined) {
  let query = db
    .selectFrom('findings as f')
    .where('f.image_id', '=', imageId)
    .groupBy('f.vulnerability_id');
  if (severities && severities.length > 0) {
    query = query.having(sql<boolean>`bool_or(f.severity IN (${sql.join(severities)}))`);
  }
  return query;
}

export async function countImageCves(
  db: Kysely<Database>,
  imageId: number,
  severities: Severity[] | undefined,
): Promise<number> {
  const row = await db
    .selectFrom(matchingCves(db, imageId, severities).select('f.vulnerability_id').as('m'))
    .select(sql<number>`count(*)`.as('total'))
    .executeTakeFirstOrThrow();
  return Number(row.total);
}

/** One page of the image's CVEs, ordered by their highest severity in the image desc, then id. */
export function listImageCves(
  db: Kysely<Database>,
  imageId: number,
  severities: Severity[] | undefined,
  page: { limit: number; offset: number },
): Promise<ImageCveRow[]> {
  return matchingCves(db, imageId, severities)
    .innerJoin('vulnerabilities as v', 'v.id', 'f.vulnerability_id')
    .groupBy('v.title')
    .select(['f.vulnerability_id', 'v.title', sql<Severity>`max(f.severity)`.as('max_severity')])
    .orderBy(sql`max(f.severity)`, 'desc')
    .orderBy('f.vulnerability_id')
    .limit(page.limit)
    .offset(page.offset)
    .execute();
}

/**
 * Every finding of the given CVEs in the image, matching or not, so the filter never hides
 * another package's rating (same rule as `/api/cves`).
 */
export function listImageCveFindings(
  db: Kysely<Database>,
  imageId: number,
  cveIds: string[],
): Promise<ImageFindingRow[]> {
  if (cveIds.length === 0) return Promise.resolve([]);
  return db
    .selectFrom('findings as f')
    .where('f.image_id', '=', imageId)
    .where('f.vulnerability_id', 'in', cveIds)
    .select([
      'f.vulnerability_id',
      'f.severity',
      'f.severity_source',
      'f.package_name',
      'f.installed_version',
      'f.fixed_version',
      'f.target',
    ])
    .orderBy('f.severity', 'desc')
    .orderBy('f.package_name')
    .orderBy('f.installed_version')
    .orderBy('f.target')
    .orderBy('f.package_path')
    .orderBy('f.id')
    .execute();
}
