import type { Kysely } from 'kysely';
import type { Logger } from 'pino';
import type { Database } from '../db/database.js';
import { formatImageRef } from '../shared/image-ref.js';
import { toScanError } from './errors.js';
import type { ScanOutcome } from './persist.js';
import type { ScanJob } from './queue.js';
import type { DigestResolver } from './registry.js';
import { getSbom, saveSbom } from './sbom-store.js';
import type { TrivyClient } from './trivy-client.js';
import { parseTrivyReport } from './trivy-report.js';

export interface ScanDeps {
  db: Kysely<Database>;
  resolver: DigestResolver;
  trivy: TrivyClient;
  platform: string;
  logger: Logger;
}

/**
 * Two-stage scan (spec 6.3). Pure orchestration: it reads `images.current_digest` and reads/writes
 * `image_sboms`, but never persists findings or touches run/image status (the worker does that
 * with the returned outcome). Throws `ScanError`.
 */
export async function scanImage(deps: ScanDeps, job: ScanJob): Promise<ScanOutcome> {
  const { db, resolver, trivy, platform } = deps;
  const log = deps.logger.child({ jobId: job.id, image: formatImageRef(job) });

  // Stage 1: current digest (a free manifest HEAD), with graceful degradation.
  let digest: string;
  let sbom: string | null = null;
  let digestCheckError: string | null = null;
  try {
    digest = await resolver.resolveDigest(job);
    log.debug({ digest }, 'resolved digest');
  } catch (e) {
    const err = toScanError(e);
    if (!err.transient) throw err;
    const image = await db
      .selectFrom('images')
      .select('current_digest')
      .where('id', '=', job.imageId)
      .executeTakeFirst();
    const known = image?.current_digest ?? null;
    const cached = known === null ? null : await getSbom(db, known, platform);
    if (known === null || cached === null) throw err;
    log.warn({ err: err.message, digest: known }, 'digest check failed; using cached SBOM');
    digest = known;
    sbom = cached;
    digestCheckError = err.message;
  }

  // Stage 2: SBOM (only downloads layers when the digest has no stored SBOM).
  let sbomGenerated = false;
  sbom ??= await getSbom(db, digest, platform);
  if (sbom === null) {
    // Pull by the digest just checked, not the tag: the tag may have moved since the HEAD, and the
    // SBOM is stored under this digest. For a multi-arch index digest, `--platform` makes Trivy
    // pick the platform manifest.
    const pullRef = `${job.name}@${digest}`;
    sbom = await trivy.generateSbom(pullRef, platform);
    // Stored before the vuln scan so a failure there doesn't waste the expensive step.
    await saveSbom(db, { imageId: job.imageId, digest, platform, sbomJson: sbom });
    sbomGenerated = true;
    // info, not debug: this is the rare, expensive step (a layer pull).
    log.info({ pullRef, platform }, 'generated and stored SBOM');
  }

  // Stage 3: match the SBOM against the current vulnerability DB (every job).
  const findings = parseTrivyReport(await trivy.scanSbom(sbom));
  log.debug({ findings: findings.length }, 'scanned SBOM');

  // Stage 4: DB version is informational; never fails the scan.
  let trivyDbVersion: string | null = null;
  try {
    trivyDbVersion = await trivy.dbVersion();
  } catch (e) {
    log.warn(
      { err: e instanceof Error ? e.message : String(e) },
      'could not read Trivy DB version',
    );
  }

  return { findings, digest, sbomGenerated, digestCheckError, trivyDbVersion };
}
