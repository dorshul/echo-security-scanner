import { sql, type Kysely } from 'kysely';

export async function up(db: Kysely<unknown>): Promise<void> {
  await sql`CREATE TYPE severity AS ENUM ('UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL')`.execute(db);
  await sql`CREATE TYPE scan_status AS ENUM ('running','succeeded','failed')`.execute(db);

  // One row per tracked image (name:tag). The current_* and last_* columns are a denormalized
  // summary of the latest scans so the API can answer without touching scan_runs.
  await sql`
    CREATE TABLE images (
      id                    bigserial PRIMARY KEY,
      name                  text NOT NULL,
      tag                   text NOT NULL,
      active                boolean NOT NULL DEFAULT true,
      current_digest        text,
      current_findings_hash text,
      last_scan_at          timestamptz,
      last_scan_status      scan_status,
      last_scan_error       text,
      last_success_at       timestamptz,
      created_at            timestamptz NOT NULL DEFAULT now(),
      UNIQUE (name, tag)
    )`.execute(db);

  // Catalogue of CVE ids, shared by all images. Ids are stored upper-case.
  await sql`
    CREATE TABLE vulnerabilities (
      id            text PRIMARY KEY,
      title         text,
      primary_url   text,
      first_seen_at timestamptz NOT NULL DEFAULT now(),
      last_seen_at  timestamptz NOT NULL DEFAULT now()
    )`.execute(db);

  // CycloneDX SBOM cached per (digest, platform): a digest is immutable, so the SBOM only has to
  // be generated once and every later scan reuses it. Rows go away with the image.
  await sql`
    CREATE TABLE image_sboms (
      digest      text NOT NULL,
      platform    text NOT NULL,
      image_id    bigint NOT NULL REFERENCES images(id) ON DELETE CASCADE,
      sbom        jsonb NOT NULL,
      created_at  timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (digest, platform)
    )`.execute(db);

  // Current findings only (replaced on each successful scan), not a history.
  //  - target is "<Result.Class>/<Result.Type>", never Trivy's raw Target, because in SBOM mode
  //    the raw Target embeds a temp file path that changes on every scan.
  //  - package_path is '' rather than NULL so it can take part in the UNIQUE constraint
  //    (NULLs are distinct in unique indexes).
  //  - scan_run_id deliberately has no FK: scan_runs are pruned after the retention period, while
  //    findings must outlive them.
  await sql`
    CREATE TABLE findings (
      id                bigserial PRIMARY KEY,
      image_id          bigint NOT NULL REFERENCES images(id) ON DELETE CASCADE,
      vulnerability_id  text   NOT NULL REFERENCES vulnerabilities(id),
      package_name      text   NOT NULL,
      installed_version text   NOT NULL,
      fixed_version     text,
      severity          severity NOT NULL,
      severity_source   text,
      target            text   NOT NULL,
      package_path      text   NOT NULL DEFAULT '',
      scan_run_id       bigint NOT NULL,
      UNIQUE (image_id, vulnerability_id, package_name, installed_version, target, package_path)
    )`.execute(db);
  await sql`CREATE INDEX findings_vuln_idx ON findings (vulnerability_id)`.execute(db);
  await sql`CREATE INDEX findings_image_severity_idx ON findings (image_id, severity)`.execute(db);
  await sql`CREATE INDEX findings_severity_vuln_idx ON findings (severity, vulnerability_id)`.execute(
    db,
  );

  // One row per scan of one image: an audit log, not a queue. The scanner inserts it as
  // 'running' when the scan starts and closes it as succeeded/failed. A row still 'running' at
  // scanner startup belongs to a crashed process and is closed as failed INTERRUPTED; the next
  // cycle rescans the image anyway, since every image is rescanned every interval.
  await sql`
    CREATE TABLE scan_runs (
      id                 bigserial PRIMARY KEY,
      image_id           bigint NOT NULL REFERENCES images(id) ON DELETE CASCADE,
      status             scan_status NOT NULL DEFAULT 'running',
      attempts           int NOT NULL DEFAULT 0,
      started_at         timestamptz NOT NULL DEFAULT now(),
      finished_at        timestamptz,
      error_code         text,
      error_message      text,
      digest_check_error text,
      sbom_generated     boolean,
      image_digest       text,
      trivy_db_version   text,
      findings_count     int,
      changed            boolean
    )`.execute(db);
  await sql`CREATE INDEX scan_runs_image_idx ON scan_runs (image_id, started_at DESC)`.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await sql`DROP TABLE scan_runs`.execute(db);
  await sql`DROP TABLE findings`.execute(db);
  await sql`DROP TABLE image_sboms`.execute(db);
  await sql`DROP TABLE vulnerabilities`.execute(db);
  await sql`DROP TABLE images`.execute(db);
  await sql`DROP TYPE scan_status`.execute(db);
  await sql`DROP TYPE severity`.execute(db);
}
