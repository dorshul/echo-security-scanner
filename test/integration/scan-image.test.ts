import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { Kysely } from 'kysely';
import pino from 'pino';
import type { Database } from '../../src/db/database.js';
import { ScanError } from '../../src/scanner/errors.js';
import { syncImages } from '../../src/scanner/image-sync.js';
import type { ScanJob } from '../../src/scanner/queue.js';
import type { DigestResolver } from '../../src/scanner/registry.js';
import { getSbom, saveSbom } from '../../src/scanner/sbom-store.js';
import { scanImage } from '../../src/scanner/scan-image.js';
import type { TrivyClient } from '../../src/scanner/trivy-client.js';
import { createTestDb } from '../helpers/test-db.js';

let db: Kysely<Database>;
let destroy: () => Promise<void>;
let job: ScanJob;

const P = 'linux/amd64';
const D1 = 'sha256:' + '1'.repeat(64);
const D2 = 'sha256:' + '2'.repeat(64);
const SBOM = JSON.stringify({ bomFormat: 'CycloneDX', components: [] });
const report = JSON.parse(
  readFileSync(new URL('../fixtures/trivy/nginx-1.19.trimmed.json', import.meta.url), 'utf8'),
) as unknown;
const logger = pino({ level: 'silent' });

interface Fakes {
  resolver: DigestResolver;
  trivy: TrivyClient;
  calls: { generate: string[]; scan: string[]; resolve: string[] };
}

function fakes(opts: {
  digest?: string | (() => never);
  scan?: () => Promise<unknown>;
  dbVersion?: () => Promise<string | null>;
}): Fakes {
  const calls = { generate: [] as string[], scan: [] as string[], resolve: [] as string[] };
  return {
    calls,
    resolver: {
      resolveDigest: async (ref) => {
        calls.resolve.push(`${ref.name}:${ref.tag}`);
        const d = opts.digest ?? D1;
        return typeof d === 'function' ? d() : d;
      },
    },
    trivy: {
      generateSbom: async (ref, platform) => {
        calls.generate.push(`${ref} ${platform}`);
        return SBOM;
      },
      scanSbom: async (sbom) => {
        calls.scan.push(sbom);
        return opts.scan ? opts.scan() : report;
      },
      dbVersion: opts.dbVersion ?? (async () => '2@2026-12-17T00:00:00Z'),
    },
  };
}

const run = (f: Fakes) =>
  scanImage({ db, resolver: f.resolver, trivy: f.trivy, platform: P, logger }, job);

const throwing = (e: unknown) => () => {
  throw e;
};

beforeAll(async () => {
  ({ db, destroy } = await createTestDb());
});
afterAll(async () => {
  await destroy();
});
beforeEach(async () => {
  await db.deleteFrom('images').execute();
  await syncImages(db, [{ name: 'nginx', tag: '1.19' }]);
  const img = await db.selectFrom('images').select('id').executeTakeFirstOrThrow();
  job = {
    id: 1,
    imageId: img.id,
    name: 'nginx',
    tag: '1.19',
    attempt: 1,
    maxAttempts: 3,
    workerId: 'w',
  };
});

async function setCurrentDigest(digest: string): Promise<void> {
  await db
    .updateTable('images')
    .set({ current_digest: digest })
    .where('id', '=', job.imageId)
    .execute();
}

describe('scanImage', () => {
  it('first scan generates and stores the SBOM, then scans it', async () => {
    const f = fakes({});
    const out = await run(f);
    // Pulls the exact digest that was checked (not the tag, which may have moved since), for the
    // configured platform; official images keep their short name (no `library/`).
    expect(f.calls.generate).toEqual([`nginx@${D1} ${P}`]);
    expect(f.calls.scan).toEqual([SBOM]);
    expect(out.sbomGenerated).toBe(true);
    expect(out.digest).toBe(D1);
    expect(out.digestCheckError).toBeNull();
    expect(out.trivyDbVersion).toBe('2@2026-12-17T00:00:00Z');
    expect(out.findings.length).toBeGreaterThan(0);
    expect(await getSbom(db, D1, P)).not.toBeNull();
  });

  it('second scan of the same digest reuses the SBOM but still scans', async () => {
    await run(fakes({}));
    const f = fakes({});
    const out = await run(f);
    expect(f.calls.generate).toEqual([]);
    expect(f.calls.scan).toHaveLength(1);
    expect(out.sbomGenerated).toBe(false);
  });

  it('a changed digest generates a new SBOM', async () => {
    await run(fakes({}));
    const f = fakes({ digest: D2 });
    const out = await run(f);
    expect(f.calls.generate).toHaveLength(1);
    expect(out.sbomGenerated).toBe(true);
    expect(out.digest).toBe(D2);
  });

  it('keeps the SBOM when the vulnerability scan fails, so a retry reuses it', async () => {
    const err = new ScanError('TRIVY_SERVER_UNAVAILABLE', 'down', { transient: true });
    await expect(run(fakes({ scan: async () => Promise.reject(err) }))).rejects.toBe(err);
    expect(await getSbom(db, D1, P)).not.toBeNull();
    const f = fakes({});
    const out = await run(f);
    expect(f.calls.generate).toEqual([]);
    expect(out.sbomGenerated).toBe(false);
  });

  it('falls back to the cached SBOM of current_digest on a transient resolver error', async () => {
    await saveSbom(db, { imageId: job.imageId, digest: D1, platform: P, sbomJson: SBOM });
    await setCurrentDigest(D1);
    const f = fakes({
      digest: throwing(new ScanError('NETWORK', 'boom', { transient: true })),
    });
    const out = await run(f);
    expect(out.digest).toBe(D1);
    expect(out.sbomGenerated).toBe(false);
    expect(out.digestCheckError).toBe('boom');
    expect(f.calls.generate).toEqual([]);
    expect(f.calls.scan).toHaveLength(1);
  });

  it('treats a non-ScanError from the resolver as transient UNKNOWN (fallback applies)', async () => {
    await saveSbom(db, { imageId: job.imageId, digest: D1, platform: P, sbomJson: SBOM });
    await setCurrentDigest(D1);
    const out = await run(fakes({ digest: throwing(new TypeError('fetch failed')) }));
    expect(out.digestCheckError).toBe('fetch failed');
  });

  it('rethrows a transient resolver error when no SBOM is cached', async () => {
    const f = fakes({ digest: throwing(new ScanError('NETWORK', 'boom', { transient: true })) });
    await expect(run(f)).rejects.toMatchObject({ code: 'NETWORK', transient: true });
  });

  it('rethrows when current_digest is set but its SBOM is missing', async () => {
    await setCurrentDigest(D1);
    const f = fakes({ digest: throwing(new ScanError('NETWORK', 'boom', { transient: true })) });
    await expect(run(f)).rejects.toMatchObject({ code: 'NETWORK' });
  });

  it('rethrows a permanent resolver error even when a cache exists', async () => {
    await saveSbom(db, { imageId: job.imageId, digest: D1, platform: P, sbomJson: SBOM });
    await setCurrentDigest(D1);
    const f = fakes({
      digest: throwing(new ScanError('IMAGE_NOT_FOUND', 'gone', { transient: false })),
    });
    await expect(run(f)).rejects.toMatchObject({ code: 'IMAGE_NOT_FOUND', transient: false });
    expect(f.calls.scan).toEqual([]);
  });

  it('a null DB version is not an error', async () => {
    const out = await run(fakes({ dbVersion: async () => null }));
    expect(out.trivyDbVersion).toBeNull();
  });

  it('a throwing dbVersion does not fail the scan', async () => {
    const out = await run(fakes({ dbVersion: async () => Promise.reject(new Error('x')) }));
    expect(out.trivyDbVersion).toBeNull();
    expect(out.findings.length).toBeGreaterThan(0);
  });

  it('propagates SBOM generation errors', async () => {
    const f = fakes({});
    f.trivy.generateSbom = async () => {
      throw new ScanError('TIMEOUT', 't', { transient: true });
    };
    await expect(run(f)).rejects.toMatchObject({ code: 'TIMEOUT' });
  });
});
