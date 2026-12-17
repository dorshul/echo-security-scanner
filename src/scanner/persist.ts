import type { Kysely } from 'kysely';
import type { Database } from '../db/database.js';
import type { ScanError } from './errors.js';
import { hashFindings } from './findings-hash.js';
import { findingKey } from './trivy-report.js';
import type { ScanJob } from './queue.js';
import type { Finding } from './types.js';

export interface ScanOutcome {
  findings: Finding[];
  digest: string;
  sbomGenerated: boolean;
  digestCheckError: string | null;
  trivyDbVersion: string | null;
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
 * Persists a successful scan atomically (spec 6.5). Lock order is `scan_runs` row, then `images`
 * row, the same as `reapStaleJobs`, so the two cannot deadlock.
 *
 * Steps: (0) ownership-guarded run update; (0b) lock the image row and refuse if inactive;
 * (1) upsert CVEs; (2) compare findings hash; (3) replace findings when changed; (4) run + image
 * summary columns.
 *
 * Returns `applied: false` when this worker no longer owns the job (reaped / re-claimed): nothing
 * is written. An inactive image yields `applied: true, changed: false, status: 'failed'` with the
 * run marked failed `IMAGE_INACTIVE`: the worker did own the job, but its results must not be
 * stored. `status` is the run's resulting status (`succeeded` when not applied, as attempted).
 */
export async function persistScanSuccess(
  db: Kysely<Database>,
  job: ScanJob,
  outcome: ScanOutcome,
  now: Date,
): Promise<{ applied: boolean; changed: boolean; status: 'succeeded' | 'failed' }> {
  // Defensive dedupe on the DB unique key (first wins): one duplicate must never fail a scan,
  // even if the caller forgot to dedupe.
  const seen = new Set<string>();
  const findings = outcome.findings.filter((f) => {
    const key = findingKey(f);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return db.transaction().execute(async (trx) => {
    // Step 0: ownership guard. Also takes the scan_runs row lock first (lock order).
    const owned = await trx
      .updateTable('scan_runs')
      .set({ status: 'succeeded', finished_at: now, error_code: null, error_message: null })
      .where('id', '=', job.id)
      .where('status', '=', 'running')
      .where('locked_by', '=', job.workerId)
      .executeTakeFirst();
    if (Number(owned.numUpdatedRows) === 0)
      return { applied: false, changed: false, status: 'succeeded' as const };

    // Step 0b: lock the image row. This serializes with syncImages' `SET active = false`: if sync
    // committed first we see inactive here; if we commit first, sync deletes our findings after.
    const image = await trx
      .selectFrom('images')
      .select(['active', 'current_findings_hash'])
      .where('id', '=', job.imageId)
      .forUpdate()
      .executeTakeFirstOrThrow();

    if (!image.active) {
      await trx
        .updateTable('scan_runs')
        .set({
          status: 'failed',
          error_code: 'IMAGE_INACTIVE',
          error_message:
            'Image was removed from the configuration during the scan; results discarded',
        })
        .where('id', '=', job.id)
        .execute();
      return { applied: true, changed: false, status: 'failed' as const };
    }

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
      await trx.deleteFrom('findings').where('image_id', '=', job.imageId).execute();
      for (const batch of chunks(findings, CHUNK_SIZE)) {
        await trx
          .insertInto('findings')
          .values(
            batch.map((f) => ({
              image_id: job.imageId,
              vulnerability_id: f.vulnerabilityId,
              package_name: f.packageName,
              installed_version: f.installedVersion,
              fixed_version: f.fixedVersion,
              severity: f.severity,
              severity_source: f.severitySource,
              target: f.target,
              package_path: f.packagePath,
              scan_run_id: job.id,
            })),
          )
          .execute();
      }
    }

    // Step 4: summaries.
    await trx
      .updateTable('scan_runs')
      .set({
        findings_count: findings.length,
        image_digest: outcome.digest,
        sbom_generated: outcome.sbomGenerated,
        digest_check_error: outcome.digestCheckError,
        trivy_db_version: outcome.trivyDbVersion,
        changed,
      })
      .where('id', '=', job.id)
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
      .where('id', '=', job.imageId)
      .execute();

    return { applied: true, changed, status: 'succeeded' as const };
  });
}

/**
 * Records a failed attempt. Transient errors with attempts left go back to `pending` with a
 * jittered backoff (the last backoff value is reused for later attempts); everything else is
 * `failed` and updates the image's `last_scan_*`. Never touches findings: "could not check" is not
 * "clean". Ownership-guarded like the success path, so a late worker writes nothing.
 */
export async function persistScanFailure(
  db: Kysely<Database>,
  job: ScanJob,
  error: ScanError,
  now: Date,
  opts: { backoffMs: number[]; random?: () => number },
): Promise<{ applied: boolean; status: 'pending' | 'failed' }> {
  const random = opts.random ?? Math.random;
  const message = errorMessage(error);
  const willRetry = error.transient && job.attempt < job.maxAttempts;

  return db.transaction().execute(async (trx) => {
    // Step 0: ownership-guarded update (takes the scan_runs lock first).
    let status: 'pending' | 'failed';
    if (willRetry) {
      const base = opts.backoffMs[Math.min(job.attempt - 1, opts.backoffMs.length - 1)] ?? 0;
      const runAfter = new Date(now.getTime() + base * (0.8 + 0.4 * random()));
      const res = await trx
        .updateTable('scan_runs')
        .set({
          status: 'pending',
          locked_by: null,
          locked_at: null,
          run_after: runAfter,
          error_code: error.code,
          error_message: message,
        })
        .where('id', '=', job.id)
        .where('status', '=', 'running')
        .where('locked_by', '=', job.workerId)
        .executeTakeFirst();
      if (Number(res.numUpdatedRows) === 0) return { applied: false, status: 'pending' as const };
      status = 'pending';
    } else {
      const res = await trx
        .updateTable('scan_runs')
        .set({ status: 'failed', finished_at: now, error_code: error.code, error_message: message })
        .where('id', '=', job.id)
        .where('status', '=', 'running')
        .where('locked_by', '=', job.workerId)
        .executeTakeFirst();
      if (Number(res.numUpdatedRows) === 0) return { applied: false, status: 'failed' as const };
      status = 'failed';
    }

    // Then lock the image (scan_runs -> images, the reaper's order) and check it is still active.
    const image = await trx
      .selectFrom('images')
      .select('active')
      .where('id', '=', job.imageId)
      .forUpdate()
      .executeTakeFirstOrThrow();

    if (!image.active) {
      // Claiming skips inactive images, so a requeued job would never run and would occupy the
      // image's active-job slot forever. Fail it instead; the image's last_scan_* stays untouched.
      await trx
        .updateTable('scan_runs')
        .set({
          status: 'failed',
          finished_at: now,
          locked_by: null,
          locked_at: null,
          error_code: 'IMAGE_INACTIVE',
          error_message:
            `Image was removed from the configuration; scan abandoned after: ${message}`.slice(
              0,
              MAX_ERROR_CHARS,
            ),
        })
        .where('id', '=', job.id)
        .execute();
      return { applied: true, status: 'failed' as const };
    }

    if (status === 'failed') {
      await trx
        .updateTable('images')
        .set({
          last_scan_at: now,
          last_scan_status: 'failed',
          last_scan_error: `${error.code}: ${message}`.slice(0, MAX_ERROR_CHARS),
        })
        .where('id', '=', job.imageId)
        .execute();
    }
    return { applied: true, status };
  });
}
