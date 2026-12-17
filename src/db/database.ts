import { Kysely, PostgresDialect, type ColumnType, type Generated } from 'kysely';
import pg from 'pg';

// Postgres returns bigint (int8) as a string by default. Ids here stay far below 2^53, so parse
// them to JS numbers once, at the driver, and type every bigint column as `number`.
const INT8_OID = 20;
pg.types.setTypeParser(INT8_OID, Number);

export type Severity = 'UNKNOWN' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type ScanStatus = 'pending' | 'running' | 'succeeded' | 'failed';

/** Column that has a DB default: optional on insert, always present on select. */
type Timestamp = ColumnType<Date, Date | undefined, Date>;

export interface ImagesTable {
  id: Generated<number>;
  name: string;
  tag: string;
  active: Generated<boolean>;
  current_digest: string | null;
  current_findings_hash: string | null;
  last_scan_at: Date | null;
  last_scan_status: ScanStatus | null;
  last_scan_error: string | null;
  last_success_at: Date | null;
  created_at: Timestamp;
}

export interface VulnerabilitiesTable {
  id: string;
  title: string | null;
  primary_url: string | null;
  first_seen_at: Timestamp;
  last_seen_at: Timestamp;
}

export interface ImageSbomsTable {
  digest: string;
  platform: string;
  image_id: number;
  sbom: ColumnType<unknown, string, string>; // jsonb: pass JSON.stringify(...) on write
  created_at: Timestamp;
}

export interface FindingsTable {
  id: Generated<number>;
  image_id: number;
  vulnerability_id: string;
  package_name: string;
  installed_version: string;
  fixed_version: string | null;
  severity: Severity;
  severity_source: string | null;
  target: string;
  package_path: Generated<string>;
  scan_run_id: number;
}

export interface ScanRunsTable {
  id: Generated<number>;
  image_id: number;
  scheduled_for: Date;
  status: Generated<ScanStatus>;
  attempt: Generated<number>;
  max_attempts: Generated<number>;
  run_after: Timestamp;
  locked_by: string | null;
  locked_at: Date | null;
  heartbeat_at: Date | null;
  started_at: Date | null;
  finished_at: Date | null;
  error_code: string | null;
  error_message: string | null;
  digest_check_error: string | null;
  sbom_generated: boolean | null;
  image_digest: string | null;
  trivy_db_version: string | null;
  findings_count: number | null;
  changed: boolean | null;
  created_at: Timestamp;
}

export interface Database {
  images: ImagesTable;
  vulnerabilities: VulnerabilitiesTable;
  image_sboms: ImageSbomsTable;
  findings: FindingsTable;
  scan_runs: ScanRunsTable;
}

export interface CreateDbOptions {
  /** Max wait to obtain a connection. pg's own default (0) waits forever on a blackholed host. */
  connectionTimeoutMillis?: number;
  /** Client-side cap per query; unset means unbounded. */
  queryTimeoutMillis?: number;
}

export function createDb(databaseUrl: string, options: CreateDbOptions = {}): Kysely<Database> {
  const pool = new pg.Pool({
    connectionString: databaseUrl,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? 5_000,
    ...(options.queryTimeoutMillis !== undefined && { query_timeout: options.queryTimeoutMillis }),
  });
  return new Kysely<Database>({ dialect: new PostgresDialect({ pool }) });
}
