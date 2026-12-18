import type { Kysely } from 'kysely';
import type { Database } from '../db/database.js';
import type { ScanError } from './errors.js';
import { hashFindings } from './findings-hash.js';
import { findingKey } from './trivy-report.js';
import type { Finding } from './types.js';

export interface ScanOutcome {
  findings: Finding[];
  digest: string;
  sbomGenerated: boolean;
  digestCheckError: string | null;
  trivyDbVersion: string | null;
}

/** The scan run being closed, and the image it belongs to. */
export interface RunRef {
  runId: number;
  imageId: number;
}

const CHUNK_SIZE = 1000;
const MAX_ERROR_CHARS = 4096;

function chunks<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

/** `message` plus the raw `detail` (e.g. Trivy stderr), truncated to 4096 characters. */
function errorMessage(error: ScanError): string {
  const full = error.detail ? `${error.message}\n${error.detail}` : error.message;
  return full.slice(0, MAX_ERROR_CHARS);
}

/**
 * One CVE row per id for a multi-row upsert: Postgres raises "ON CONFLICT DO UPDATE command cannot
 * affect row a second time" if the same id appears twice in one statement. Where findings for the
 * same CVE disagree, the first non-null title / URL wins (deterministic for a given input order).
 */
function uniqueVulnerabilities(findings: Finding[]) {
  const byId = new Map<string, { id: string; title: string | null; primaryUrl: string | null }>();
  for (const f of findings) {
    const existing = byId.get(f.vulnerabilityId);
    if (!existing) {
      byId.set(f.vulnerabilityId, {
        id: f.vulnerabilityId,
        title: f.title,
        primaryUrl: f.primaryUrl,
      });
    } else {
      existing.title ??= f.title;
      existing.primaryUrl ??= f.primaryUrl;
    }
  }
  // Sorted so concurrent scans upsert shared CVEs in the same order (no lock-order deadlocks).
  return [...byId.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/**
 * Persists a successful scan atomically: (1) upsert CVEs; (2) compare the findings hash with the
 * image's current one; (3) replace the image's findings only when it changed; (4) close the run
 * and update the image's summary columns. Readers never see a half-written image.
 */
export async function persistScanSuccess(
  db: Kysely<Database>,
  run: RunRef,
  outcome: ScanOutcome,
  now: Date,
): Promise<{ changed: boolean }> {
  // Defensive dedupe on the DB unique key (first wins): one duplicate must never fail a scan.
  const seen = new Set<string>();
  const findings = outcome.findings.filter((f) => {
    const key = findingKey(f);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return db.transaction().execute(async (trx) => {
    // Lock the image row: if two writers ever met on one image, they would serialize here
    // instead of interleaving their delete+insert.
    const image = await trx
      .selectFrom('images')
      .select('current_findings_hash')
      .where('id', '=', run.imageId)
      .forUpdate()
      .executeTakeFirstOrThrow();

    // Step 1: CVE metadata. Title/URL refresh keeps an existing value if this scan has none.
    for (const batch of chunks(uniqueVulnerabilities(findings), CHUNK_SIZE)) {
      await trx
        .insertInto('vulnerabilities')
        .values(
          batch.map((v) => ({
            id: v.id,
            title: v.title,
            primary_url: v.primaryUrl,
            first_seen_at: now,
            last_seen_at: now,
          })),
        )
        .onConflict((oc) =>
          oc.column('id').doUpdateSet((eb) => ({
            title: eb.fn.coalesce(eb.ref('excluded.title'), eb.ref('vulnerabilities.title')),
            primary_url: eb.fn.coalesce(
              eb.ref('excluded.primary_url'),
              eb.ref('vulnerabilities.primary_url'),
            ),
            last_seen_at: eb.ref('excluded.last_seen_at'),
          })),
        )
        .execute();
    }

    // Step 2: change detection. Always hashes, so an empty list has a stable hash too.
    const hash = hashFindings(findings);
    const changed = hash !== image.current_findings_hash;

    // Step 3: replace findings (also for [] after findings existed: a fixed image becomes clean).
    if (changed) {
      await trx.deleteFrom('findings').where('image_id', '=', run.imageId).execute();
      for (const batch of chunks(findings, CHUNK_SIZE)) {
        await trx
          .insertInto('findings')
          .values(
            batch.map((f) => ({
              image_id: run.imageId,
              vulnerability_id: f.vulnerabilityId,
              package_name: f.packageName,
              installed_version: f.installedVersion,
              fixed_version: f.fixedVersion,
              severity: f.severity,
              severity_source: f.severitySource,
              target: f.target,
              package_path: f.packagePath,
              scan_run_id: run.runId,
            })),
          )
          .execute();
      }
    }

    // Step 4: close the run and update the image summary.
    await trx
      .updateTable('scan_runs')
      .set({
        status: 'succeeded',
        finished_at: now,
        error_code: null,
        error_message: null,
        findings_count: findings.length,
        image_digest: outcome.digest,
        sbom_generated: outcome.sbomGenerated,
        digest_check_error: outcome.digestCheckError,
        trivy_db_version: outcome.trivyDbVersion,
        changed,
      })
      .where('id', '=', run.runId)
      .execute();
    await trx
      .updateTable('images')
      .set({
        current_digest: outcome.digest,
        current_findings_hash: hash,
        last_scan_at: now,
        last_scan_status: 'succeeded',
        last_scan_error: null,
        last_success_at: now,
      })
      .where('id', '=', run.imageId)
      .execute();

    return { changed };
  });
}

/**
 * Records a final failure (retries, if any, already happened in the cycle). Closes the run and
 * marks the image failed. Never touches findings: "could not check" is not "clean", so the last
 * good findings stay and the API reports them as stale.
 */
export async function persistScanFailure(
  db: Kysely<Database>,
  run: RunRef,
  error: ScanError,
  now: Date,
): Promise<void> {
  const message = errorMessage(error);
  await db.transaction().execute(async (trx) => {
    await trx
      .updateTable('scan_runs')
      .set({ status: 'failed', finished_at: now, error_code: error.code, error_message: message })
      .where('id', '=', run.runId)
      .execute();
    await trx
      .updateTable('images')
      .set({
        last_scan_at: now,
        last_scan_status: 'failed',
        last_scan_error: `${error.code}: ${message}`.slice(0, MAX_ERROR_CHARS),
      })
      .where('id', '=', run.imageId)
      .execute();
  });
}
