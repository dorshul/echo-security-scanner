#!/usr/bin/env bash
# Captures real Trivy SBOM-mode reports into test/fixtures/trivy/.
# Trivy only ever runs inside the digest-pinned container below, with no host
# bind mounts (the DB cache lives in a named Docker volume). Both steps (SBOM
# generation, then SBOM scan) run in ONE container; only stdout leaves it.
set -euo pipefail

TRIVY_IMAGE='aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36'
CACHE_VOLUME='echo-scanner-trivy-cache'
OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/test/fixtures/trivy"

capture() { # <image-ref> <output-file>
  docker run --rm --platform linux/amd64 -v "${CACHE_VOLUME}:/root/.cache" \
    --entrypoint sh "${TRIVY_IMAGE}" -c '
      set -e
      trivy image --quiet --format cyclonedx --image-src remote --platform linux/amd64 -o /tmp/x.cdx.json "$1" >&2
      trivy sbom --quiet --format json --scanners vuln /tmp/x.cdx.json
    ' sh "$1" > "$2"
}

capture alpine:3.12 "${OUT_DIR}/alpine-3.12.sbom-report.json"
capture node:14-alpine "${OUT_DIR}/node-14-alpine.full.json"

# Trim node:14-alpine to the first 15 OS and first 15 Node.js vulnerabilities,
# preferring to keep at least one without a fix so the fixture covers it.
# The Packages inventory is dropped (unused).
node -e '
const fs = require("fs");
const [src, dst] = process.argv.slice(1);
const r = JSON.parse(fs.readFileSync(src, "utf8"));
const pick = (cls) => {
  const vs = r.Results.filter((x) => x.Class === cls).flatMap((x) => x.Vulnerabilities ?? []);
  const first = vs.slice(0, 15);
  if (!first.some((v) => !v.FixedVersion)) {
    const unfixed = vs.slice(15).find((v) => !v.FixedVersion);
    if (unfixed) first[first.length - 1] = unfixed;
  }
  return first;
};
r.Results = r.Results.filter((x) => x.Class === "os-pkgs" || x.Class === "lang-pkgs").map((x) => ({ ...x }));
for (const res of r.Results) {
  const keep = new Set(pick(res.Class).map((v) => v.VulnerabilityID + "|" + v.PkgName));
  delete res.Packages; // not parsed by the scanner; keeps the fixture small
  res.Vulnerabilities = (res.Vulnerabilities ?? []).filter((v) => keep.has(v.VulnerabilityID + "|" + v.PkgName));
}
r.Results = r.Results.filter((x) => x.Vulnerabilities.length > 0);
fs.writeFileSync(dst, JSON.stringify(r, null, 2) + "\n");
' "${OUT_DIR}/node-14-alpine.full.json" "${OUT_DIR}/node-14-alpine.trimmed.json"
rm "${OUT_DIR}/node-14-alpine.full.json"
