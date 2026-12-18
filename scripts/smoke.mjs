// End-to-end smoke test against a running stack: `npm run smoke` (SMOKE_BASE_URL to override).
// Plain Node fetch, no dependencies. Exits non-zero with a clear message on any failure.
const BASE = (process.env.SMOKE_BASE_URL ?? 'http://localhost:3000').replace(/\/$/, '');
const TIMEOUT_MS = 20 * 60_000;
const EXPECTED_IMAGES = 10;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class SmokeError extends Error {}
function assert(cond, msg) {
  if (!cond) throw new SmokeError(msg);
}

async function getJson(path) {
  const res = await fetch(`${BASE}${path}`);
  assert(res.status === 200, `GET ${path} returned ${res.status}, expected 200`);
  return res.json();
}

async function waitForHealth(deadline) {
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${BASE}/health`);
      if (res.status === 200) return;
      console.log(`waiting for API: /health returned ${res.status}`);
    } catch (err) {
      console.log(`waiting for API: ${err.cause?.code ?? err.message}`);
    }
    await sleep(3000);
  }
  throw new SmokeError(`API at ${BASE} did not become healthy in time`);
}

async function waitForScans(deadline) {
  let last = '';
  let stuckPolls = 0;
  while (Date.now() < deadline) {
    const { data } = await getJson('/api/images');
    const succeeded = data.filter((i) => i.scan.status === 'succeeded').length;
    const counts = {};
    for (const i of data) counts[i.scan.status] = (counts[i.scan.status] ?? 0) + 1;
    const line = `${succeeded}/${EXPECTED_IMAGES} succeeded (${JSON.stringify(counts)})`;
    if (line !== last) console.log(`[${new Date().toISOString()}] scans: ${line}`);
    last = line;
    if (data.length === EXPECTED_IMAGES && succeeded === EXPECTED_IMAGES) return;
    // Fail fast on a final failure instead of waiting out the timeout. Retries happen inside the
    // scanner before anything is written, so `failed` here is already final for this cycle. Once
    // every image has a result and one of them failed, the first cycle is over and has failed.
    const failed = data.filter((i) => i.scan.status === 'failed');
    const settledFailure =
      failed.length > 0 && !data.some((i) => i.scan.status === 'never_scanned');
    stuckPolls = settledFailure ? stuckPolls + 1 : 0;
    if (stuckPolls >= 2) {
      const detail = failed.map((i) => `${i.image}: ${i.scan.last_error}`).join('; ');
      throw new SmokeError(`scan failed after its retries (${line}): ${detail}`);
    }
    await sleep(10_000);
  }
  throw new SmokeError(
    `not all ${EXPECTED_IMAGES} images reached "succeeded" within 20 minutes: ${last}`,
  );
}

async function main() {
  const deadline = Date.now() + TIMEOUT_MS;
  console.log(`smoke test against ${BASE}`);
  await waitForHealth(deadline);
  await waitForScans(deadline);

  const images = await getJson('/api/images');
  assert(
    images.data.length === EXPECTED_IMAGES,
    `/api/images has ${images.data.length} items, expected ${EXPECTED_IMAGES}`,
  );
  for (const i of images.data) {
    const bs = i.cves?.by_severity;
    assert(
      bs && Object.values(bs).length > 0 && Object.values(bs).every((n) => typeof n === 'number'),
      `${i.image}: by_severity is not all numeric: ${JSON.stringify(bs)}`,
    );
  }
  console.log('ok  /api/images: 10 items, numeric by_severity');

  const crit = await getJson('/api/images/nginx/1.19/cves?severity=CRITICAL');
  assert(crit.data.length >= 1, 'nginx:1.19 has no CRITICAL findings');
  assert(
    crit.data.every((r) => r.packages.some((p) => p.severity === 'CRITICAL')),
    'nginx:1.19 severity=CRITICAL returned a CVE with no CRITICAL package',
  );
  console.log(
    `ok  nginx:1.19 CRITICAL: ${crit.pagination.total} CVEs, each with a CRITICAL package`,
  );

  // The per-image endpoint and the image list must count the same CVEs.
  const all = await getJson('/api/images/nginx/1.19/cves?limit=1');
  const nginx = images.data.find((i) => i.image === 'nginx:1.19');
  assert(
    all.pagination.total === nginx.cves.total,
    `nginx:1.19 CVE count differs: ${all.pagination.total} vs /api/images ${nginx.cves.total}`,
  );
  console.log(`ok  nginx:1.19 CVE count matches /api/images (${nginx.cves.total})`);

  const high = await getJson('/api/cves?severity=HIGH');
  assert(high.pagination.total > 0, '/api/cves?severity=HIGH has pagination.total == 0');
  console.log(`ok  /api/cves?severity=HIGH: total ${high.pagination.total}`);

  const cveId = crit.data[0].cve_id;
  const affected = await getJson(`/api/cves/${encodeURIComponent(cveId)}/images`);
  assert(
    affected.data.some((i) => i.image === 'nginx:1.19'),
    `/api/cves/${cveId}/images does not include nginx:1.19`,
  );
  console.log(`ok  ${cveId} affects nginx:1.19 (${affected.data.length} images total)`);

  const health = await getJson('/health');
  assert(health.status === 'ok', `/health status is "${health.status}", expected "ok"`);
  console.log('ok  /health status ok');

  const docs = await getJson('/docs/json');
  const paths = Object.keys(docs.paths ?? {});
  assert(
    paths.length === 5,
    `/docs/json has ${paths.length} paths, expected 5: ${paths.join(', ')}`,
  );
  console.log(`ok  /docs/json: ${paths.length} paths`);

  console.log('SMOKE OK');
}

main().catch((err) => {
  console.error(`SMOKE FAILED: ${err instanceof SmokeError ? err.message : (err.stack ?? err)}`);
  process.exit(1);
});
