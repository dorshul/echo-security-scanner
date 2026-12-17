import type { Kysely } from 'kysely';
import type { Database, Severity } from '../../src/db/database.js';

/** The fixed "now" every seeded timestamp is relative to; pass `() => SEED_NOW` to buildApp. */
export const SEED_NOW = new Date('2026-12-17T12:00:00.000Z');
export const SEED_INTERVAL_MINUTES = 15;

const minutesAgo = (m: number): Date => new Date(SEED_NOW.getTime() - m * 60_000);

/**
 * Real-looking CVE ids. Alphabetical order of A-D is C, D, A, B, whereas the expected global order
 * (max severity desc, then affected images desc) is C, A, B, D, so a sort that silently falls back
 * to cve_id cannot pass.
 */
export const CVE = {
  A: 'CVE-2021-3711', // HIGH in nginx (libssl1.1 + openssl), LOW in node (libssl3)
  B: 'CVE-2022-0778', // LOW in nginx, MEDIUM in mongo
  C: 'CVE-2018-1000007', // CRITICAL in nginx (zlib1g), no fix
  D: 'CVE-2020-8265', // MEDIUM in node
  E: 'CVE-2016-2183', // only on the inactive old:1
} as const;

export const IMAGE = {
  nginx: 'nginx:1.19',
  node: 'node:14-alpine',
  redis: 'redis:6.0',
  mongo: 'mongo:4.4',
  old: 'old:1',
} as const;

export const NGINX_DIGEST = 'sha256:' + 'a'.repeat(64);

interface FindingSeed {
  cve: string;
  pkg: string;
  installed: string;
  fixed: string | null;
  severity: Severity;
  source: string;
  target: string;
}

async function addImage(
  db: Kysely<Database>,
  name: string,
  tag: string,
  values: Partial<{
    active: boolean;
    current_digest: string;
    last_scan_status: 'succeeded' | 'failed';
    last_scan_at: Date;
    last_success_at: Date;
    last_scan_error: string;
  }>,
  findings: FindingSeed[],
): Promise<void> {
  const image = await db
    .insertInto('images')
    .values({ name, tag, ...values })
    .returning('id')
    .executeTakeFirstOrThrow();
  if (findings.length === 0) return;
  await db
    .insertInto('findings')
    .values(
      findings.map((f) => ({
        image_id: image.id,
        vulnerability_id: f.cve,
        package_name: f.pkg,
        installed_version: f.installed,
        fixed_version: f.fixed,
        severity: f.severity,
        severity_source: f.source,
        target: f.target,
        scan_run_id: 1,
      })),
    )
    .execute();
}

/** Builds the fixed dataset described in the Task 11 brief. Expects an empty database. */
export async function seedScenario(db: Kysely<Database>): Promise<void> {
  await db
    .insertInto('vulnerabilities')
    .values(
      [
        [
          CVE.A,
          'OpenSSL SM2 decryption buffer overflow',
          'https://avd.aquasec.com/nvd/cve-2021-3711',
        ],
        [CVE.B, 'OpenSSL BN_mod_sqrt() infinite loop', 'https://avd.aquasec.com/nvd/cve-2022-0778'],
        [CVE.C, 'Example critical zlib flaw', 'https://avd.aquasec.com/nvd/cve-2018-1000007'],
        [CVE.D, 'Node.js HTTP/2 denial of service', 'https://avd.aquasec.com/nvd/cve-2020-8265'],
        [CVE.E, 'Sweet32 birthday attack on 64-bit block ciphers', null],
      ].map(([id, title, primary_url]) => ({ id: id!, title, primary_url })),
    )
    .execute();

  const deb = 'os-pkgs/debian';
  await addImage(
    db,
    'nginx',
    '1.19',
    {
      current_digest: NGINX_DIGEST,
      last_scan_status: 'succeeded',
      last_scan_at: minutesAgo(5),
      last_success_at: minutesAgo(5),
    },
    [
      {
        cve: CVE.A,
        pkg: 'libssl1.1',
        installed: '1.1.1d-0',
        fixed: '1.1.1k-1',
        severity: 'HIGH',
        source: 'debian',
        target: deb,
      },
      {
        cve: CVE.A,
        pkg: 'openssl',
        installed: '1.1.1d-0',
        fixed: '1.1.1k-1',
        severity: 'HIGH',
        source: 'debian',
        target: deb,
      },
      {
        cve: CVE.B,
        pkg: 'openssl',
        installed: '1.1.1d-0',
        fixed: '1.1.1n-1',
        severity: 'LOW',
        source: 'debian',
        target: deb,
      },
      {
        cve: CVE.C,
        pkg: 'zlib1g',
        installed: '1:1.2.11',
        fixed: null,
        severity: 'CRITICAL',
        source: 'debian',
        target: deb,
      },
    ],
  );

  const alpine = 'os-pkgs/alpine';
  await addImage(
    db,
    'node',
    '14-alpine',
    {
      last_scan_status: 'succeeded',
      last_scan_at: minutesAgo(10),
      last_success_at: minutesAgo(10),
    },
    [
      {
        cve: CVE.A,
        pkg: 'libssl3',
        installed: '3.0.0-r0',
        fixed: '3.0.1-r0',
        severity: 'LOW',
        source: 'alpine',
        target: alpine,
      },
      {
        cve: CVE.D,
        pkg: 'nodejs',
        installed: '14.15.0',
        fixed: '14.15.4',
        severity: 'MEDIUM',
        source: 'nodejs-security-wg',
        target: 'lang-pkgs/node-pkg',
      },
    ],
  );

  // Tracked but never scanned.
  await addImage(db, 'redis', '6.0', {}, []);

  // Last scan failed 2h ago; the last success was 5h ago, so its findings are stale.
  await addImage(
    db,
    'mongo',
    '4.4',
    {
      last_scan_status: 'failed',
      last_scan_at: minutesAgo(120),
      last_success_at: minutesAgo(300),
      last_scan_error: 'trivy timed out',
    },
    [
      {
        cve: CVE.B,
        pkg: 'openssl',
        installed: '1.1.1f',
        fixed: '1.1.1n',
        severity: 'MEDIUM',
        source: 'ubuntu',
        target: 'os-pkgs/ubuntu',
      },
    ],
  );

  // No longer in config: must never be served.
  await addImage(
    db,
    'old',
    '1',
    {
      active: false,
      last_scan_status: 'succeeded',
      last_scan_at: minutesAgo(5),
      last_success_at: minutesAgo(5),
    },
    [
      {
        cve: CVE.E,
        pkg: 'openssl',
        installed: '1.0.1',
        fixed: null,
        severity: 'HIGH',
        source: 'debian',
        target: deb,
      },
    ],
  );
}
