# Container Security Scanner

A backend service that scans 10 container images for known vulnerabilities every 15 minutes, keeps the current findings in Postgres, and serves them over a REST API.
The scanning is done by [Trivy](https://trivy.dev), an open-source scanner that lists the known vulnerabilities in a container image's packages.
It is written in Node.js and TypeScript, and runs as two processes (`api` and `scanner`) that share one Postgres database.
The original assignment text is in [`docs/ASSIGNMENT.md`](docs/ASSIGNMENT.md).

**Terms used below**

- **CVE** (Common Vulnerabilities and Exposures): a public id for one known vulnerability, such as `CVE-2021-3711`. Trivy also reports a few ids from other databases (`GHSA-…`, `DLA-…`); this service treats them all as "CVE ids".
- **Digest**: the SHA-256 hash of an image's manifest (`sha256:…`). A tag like `nginx:1.19` can be moved to new content; a digest cannot. Same digest means same bytes.
- **SBOM** (Software Bill of Materials): the list of packages and versions inside an image. Trivy can write it as a CycloneDX JSON document.
- **Trivy client/server**: Trivy can run as a long-lived `trivy server` that holds the vulnerability database. A `trivy … --server <url>` client then sends it a package list and gets back the matching vulnerabilities, so the client never downloads the database itself.

## Key decisions

The simplest version of this service is one process with a timer that runs `trivy image` on each image and saves the output. That would be roughly 1,000 lines. This repo has about 3,100 lines of application code. The extra size comes from five decisions. Each one is listed with the simpler option and what it costs.

1. **Check the digest before scanning, and cache the package list (SBOM) by digest.** Docker Hub limits anonymous pulls per IP: its docs say 100 per 6 hours, while the live response headers said 100 per hour. Running `trivy image` on 10 images every 15 minutes uses 40–80 counted pulls an hour, which breaks the documented limit within hours and is borderline even under the hourly one. A digest check is a manifest `HEAD`, which is not counted, so layers are pulled only when an image actually changes. The vulnerability match still runs every 15 minutes against the current database. Simpler option: scan the tag every time. Cost: a registry client and an SBOM table. Evidence: [Two-stage scan](#two-stage-scan).
2. **A simple scan loop, with one active scanner.** The scanner runs a cycle at startup and then every 15 minutes: it scans the active images 3 at a time and retries temporary errors for each image. A Postgres advisory lock keeps one scanner active; a second instance stands by and takes over if the first one dies. I first built a durable job queue in Postgres (claims with `FOR UPDATE SKIP LOCKED`, heartbeats, a reaper for jobs of dead workers) and then removed it. Every image is rescanned every interval and only current findings are stored, so the next cycle already recovers a lost scan: the schedule is the recovery. The queue was about 500 lines answering a question this service doesn't have yet. It stays in the git history (commit `6cca7aa`), and [How this scales](#how-this-scales) says when it would come back. Simpler option: a timer with no lock. Cost: about 100 lines (the lock with its heartbeat, and closing runs a crashed scan left open).
3. **Store current findings only, and replace them atomically.** Each successful scan swaps the image's findings in one transaction, so the API never needs "latest scan per image" logic and never shows a half-written image. Simpler option: store every scan's full output. Cost: no per-finding history.
4. **A failed scan never looks clean.** Errors are classified as permanent or temporary, temporary ones are retried, the last good findings are kept when a scan fails, and the API marks them `stale`. Simpler option: log the error and move on. Cost: an error table in code and a `scan` status block in every response.
5. **Pin every third-party image by digest.** Trivy itself had a supply-chain compromise in March 2026, and tags can be moved. Cost: digests must be updated by hand on upgrade.

## Where to start reading

About 1,100 lines carry the design. Read them in this order:

| File | Lines | What it does |
|---|---|---|
| `src/scanner/scan-image.ts` | 86 | One scan: check the digest, reuse or build the SBOM, match vulnerabilities |
| `src/scanner/trivy-client.ts` | 208 | Runs the Trivy CLI as a child process and classifies its errors |
| `src/scanner/cycle.ts` | 201 | The scan loop: images 3 at a time, retries with backoff, one cycle per interval |
| `src/scanner/persist.ts` | 207 | Saves a result in one transaction: replaces findings only when they changed |
| `src/db/migrations/0001_initial.ts` | 107 | The five tables and their indexes |
| `src/api/routes/images.ts`, `cves.ts` | 318 | The four endpoints |

The rest is supporting code: config, the registry client, the single-scanner lock, the SQL behind each route. Of the roughly 18,700 lines in the repository, about 5,400 are real Trivy reports used as test input (`test/fixtures/`), about 5,200 are `package-lock.json`, and about 3,600 are tests.

## Quick start

Prerequisites: Docker with Compose v2 (Docker Desktop, OrbStack or Colima). Nothing else is needed on the host. Node 26 is only needed to run the tests or the smoke script.

```sh
docker compose up --build
```

No `.env` file is needed; every variable has a default. The API listens on <http://localhost:3000>, with interactive OpenAPI docs at <http://localhost:3000/docs>.

What to expect on a cold start (empty volumes), measured on this stack:

- `trivy-server` downloads its vulnerability database first, and the scanner waits for it to become healthy before it scans anything. The download first tries `mirror.gcr.io`. In the latest clean-clone run that worked and took about 20 seconds; in an earlier run the mirror failed, Trivy fell back to `ghcr.io`, and the download took about 4 minutes. The error lines from the fallback are harmless.
- The first scan cycle then starts immediately; it generates an SBOM for every image, which takes about 3 minutes. In the latest clean-clone run all 10 images were `succeeded` 3.5 minutes after `docker compose up --build` started. With the slow DB download it took 7–8 minutes.
- Later cycles take about 0.5–1 second per image (about 2.3 seconds for all 10), because the expensive step is cached (see [Two-stage scan](#two-stage-scan)).

Check progress with `curl localhost:3000/health` or `curl localhost:3000/api/images`. To run the end-to-end check against the running stack: `npm run smoke` (or `node scripts/smoke.mjs`, which needs no `npm install`). It prints `SMOKE OK` when all 10 images are scanned and every endpoint answers as expected.

Useful variations:

```sh
SCAN_INTERVAL_MINUTES=5 docker compose up -d      # faster cycles for a demo
docker compose down -v                            # stop and delete all data, including the Trivy DB
```

## Architecture

```
                         docker compose
 ┌─────────────────────────────────────────────────────────────────┐
 │                                                                 │
 │  HTTP :3000 ──▶ api (Fastify) ──── reads ────▶ postgres         │
 │                                                   ▲             │
 │                                     runs, results │             │
 │                                                   │             │
 │                 scanner (1 active) ───────────────┘             │
 │                   │   │                                         │
 │                   │   └── trivy CLI (child process) ──▶ trivy-server
 │                   │                                    (vuln DB)│
 │                   │                                             │
 │  migrate (one-shot: runs migrations, then exits)                │
 └───────────────────┼─────────────────────────────────────────────┘
                     │
                     └── digest HEAD every scan; layers only when the digest changes
                         ──▶ Docker Hub
```

- **One codebase, one Docker image, two commands**: `node dist/api/main.js` and `node dist/scanner/main.js`. They share nothing except Postgres. A scanner crash can't take the API down.
- **Scheduling is one loop in one process.** The scanner runs a cycle at startup, then one every `SCAN_INTERVAL_MINUTES`, measured from the start of one cycle to the start of the next. A cycle that runs longer than the interval is followed by the next one straight away, never overlapped by it.
- **One active scanner, enforced by Postgres.** At startup the scanner takes a session-level advisory lock (`pg_try_advisory_lock`) on its own connection. If the process dies, the connection closes and Postgres releases the lock. A second scanner started by mistake waits on standby and tries again every 30 seconds. The lock connection uses TCP keepalive and a heartbeat every 15 seconds, so a connection the network drops silently is noticed; when the lock is lost, the scanner exits at once without draining, because a standby may take over. In the rare window before a silent drop is noticed, two scanners could overlap; saves are serialized on the image row, so findings stay consistent, but some work would be repeated.
- **No Docker socket is mounted anywhere.** Trivy reads images straight from the registry (`--image-src remote`). Mounting the socket would give a container root-equivalent access to the host.
- **Scans use `linux/amd64`** (config `SCAN_PLATFORM`) on every host, including Apple Silicon, because different platform variants of a tag can contain different packages.

### Two-stage scan

A Trivy image scan does two different things:

1. **Analysis**: download the image layers and list the installed packages. The result depends only on the image content, that is, on the digest.
2. **Matching**: compare that package list with the vulnerability database. This is fast and runs against whatever the database currently says.

Most of these 10 tags have not changed in years, but the vulnerability database is refreshed about once a day. So re-running analysis every 15 minutes repeats the same work, and it costs Docker Hub pulls: every `trivy image` run makes at least one manifest GET, which counts against the anonymous limit of 100 pulls per window per IP. 10 images × 4 cycles per hour would use 40–80 pulls per hour.

So every scan does this:

1. **Resolve the current digest** with a manifest `HEAD` request to Docker Hub (anonymous token, or authenticated when `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` are set; cached for under 300s). A `HEAD` does not count as a pull.
2. **If there is no stored SBOM for that digest**, run `trivy image --format cyclonedx` once on `name@<that digest>` (not the tag, which could move in between) and store the SBOM in Postgres. This is the only step that downloads layers. It runs on the first scan and when a tag moves to a new digest.
3. **Always** run `trivy sbom --server http://trivy-server:4954` on the stored SBOM. This is a real vulnerability scan against the current database, every 15 minutes, for every image.
4. Record the Trivy DB version reported by the server.

If the `HEAD` fails with a transient error but an SBOM exists for the last known digest, the scan continues with that SBOM and records `digest_check_error` on the run. The scan still happens, against possibly outdated contents.

**Evidence that scanning an SBOM finds the same vulnerabilities as scanning the image.** Before committing to this design, both routes were run with Trivy 0.77.0 in an isolated container and compared row by row on (CVE, package, installed version, path), plus fixed version, severity and severity source:

| Image | Direct `trivy image`: findings / unique CVEs | SBOM route: findings / unique CVEs | Differences |
|---|---|---|---|
| `nginx:1.19` (Debian 10.9) | 423 / 278 | 423 / 278 | 0 |
| `node:14-alpine` (Alpine 3.17.3, plus Node.js packages) | 130 / 90 | 130 / 90 | 0 |
| `python:3.8-slim` (Debian 12.7, plus Python packages) | 688 / 380 | 688 / 380 | 0 |

`trivy sbom --server` against the `trivy-server` container gave the same 423 rows for nginx. One difference had to be handled: in SBOM mode Trivy's `Target` field contains the temporary SBOM file path. So findings store a normalized target, `Class/Type` (for example `os-pkgs/debian`, `lang-pkgs/node-pkg`).

**Measured on the running stack:**

- First cycle: all 10 runs had `sbom_generated = true`.
- Second cycle: every scan logged `"sbomGenerated": false` and took 0.5–1 second; the whole cycle took 2.3 seconds.
- The `ratelimit-remaining` header from Docker Hub stayed at `97` across both cycles, for every `HEAD`. The digest checks don't consume the pull quota. (The 3 pulls already used probably came from earlier activity on the same IP.)
- With a second scanner started next to the first, the second logged `another scanner is running; standing by until it stops` and scanned nothing. After `docker stop` on the first, the standby took the lock within 30 seconds and ran a full cycle.
- `docker compose stop scanner` while two SBOMs were being generated took 27 seconds: both in-flight scans finished and were saved, and the process exited inside its 45-second grace period.

## API reference

All responses are JSON. The examples below are real responses from the stack, with long arrays trimmed (marked `…`).

Common rules:

- **Pagination**: list endpoints take `limit` (default 50, min 1, max 500) and `offset` (default 0) and return `"pagination": { "limit", "offset", "total" }`.
- **Severity filter**: `severity` is case-insensitive and comma-separated, from `CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN`. Spaces are trimmed, so `?severity=high,%20Critical` works. An empty or unknown value returns 400.
- **Severity is per finding.** Trivy prefers the distribution's own rating, so one CVE can be LOW in a Debian-based image and HIGH in an Alpine-based one. Filters match findings, and `severity_source` tells you who rated it (`debian`, `nvd`, `alpine`, …).
- **Image names containing `/`** must be URL-encoded in the path: `/api/images/bitnami%2Fnginx/latest/cves`.
- **Only active images are served** (the ones in `config/images.json`).
- **Every image reference carries a `scan` block** with `status` (`never_scanned`, `succeeded`, `failed`: the outcome of the last finished scan; a scan in progress is not shown here), the last scan and success times, the last error, and `stale`. `stale` is true when the image never succeeded or its last success is older than 2 scan intervals (30 minutes by default). An image that was never scanned, or whose scans keep failing, therefore can't look clean.
- **Errors** look like `{ "error": { "code", "message" } }` with `VALIDATION_ERROR` (400), `NOT_FOUND` (404), `INTERNAL_ERROR` (500), and `REQUEST_REJECTED` for other 4xx that Fastify raises before a handler runs (413, 415). Stack traces are never sent.

OpenAPI docs: <http://localhost:3000/docs> (UI) and `/docs/json` (spec).

### `GET /api/images`

All tracked images with scan status and CVE counts. `cves.total` and `cves.by_severity` count **distinct CVEs** (a CVE rated twice in one image counts once, under its highest severity). `cves.findings_total` counts package-level findings, since one CVE can affect several packages.

```sh
curl 'http://localhost:3000/api/images?limit=2'
```

```json
{
  "data": [
    {
      "image": "alpine:3.12",
      "name": "alpine",
      "tag": "3.12",
      "digest": "sha256:c75ac27b49326926b803b9ed43bf088bc220d22556de1bc5f72d742c91398f69",
      "scan": {
        "status": "succeeded",
        "last_scan_at": "2026-12-17T20:45:12.727Z",
        "last_success_at": "2026-12-17T20:45:12.727Z",
        "last_error": null,
        "stale": false
      },
      "cves": {
        "total": 1,
        "by_severity": { "CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0 },
        "findings_total": 1
      }
    },
    {
      "image": "httpd:2.4",
      "name": "httpd",
      "tag": "2.4",
      "digest": "sha256:9cf7522cf82993ba13c53f0a81ff3b4fff5ae2a7e50daaa95421fbf13f8ec82f",
      "scan": {
        "status": "succeeded",
        "last_scan_at": "2026-12-17T20:45:12.759Z",
        "last_success_at": "2026-12-17T20:45:12.759Z",
        "last_error": null,
        "stale": false
      },
      "cves": {
        "total": 214,
        "by_severity": { "CRITICAL": 1, "HIGH": 28, "MEDIUM": 73, "LOW": 91, "UNKNOWN": 21 },
        "findings_total": 356
      }
    }
  ],
  "pagination": { "limit": 2, "offset": 0, "total": 10 }
}
```

### `GET /api/images/:image_name/:tag/cves`

The CVEs of one image, one row per CVE, with the affected packages nested. Ordered by the CVE's highest severity in the image, then CVE id. `pagination.total` counts CVEs, so without a filter it matches `cves.total` for the same image in `GET /api/images` (nginx:1.19: 278 CVEs across 423 package findings). Returns 404 if the image isn't tracked. A tracked image that has never been scanned returns 200 with empty `data`, and its `scan.status` explains why.

`severity` keeps a CVE if at least one of its findings in the image has a listed severity. `packages` still lists all of that CVE's findings, so the filter never hides another package's rating (the same rule as `GET /api/cves`). This is not always the same as `by_severity` in `GET /api/images`, which counts each CVE once under its highest severity: a CVE that is HIGH on one package and LOW on another counts as HIGH there, but is also returned for `?severity=low` here. In the current data no CVE has two severities within one image, so the numbers agree.

```sh
curl 'http://localhost:3000/api/images/nginx/1.19/cves?severity=high,critical&limit=2'
```

```json
{
  "image": "nginx:1.19",
  "scan": {
    "status": "succeeded",
    "last_scan_at": "2026-12-18T09:18:21.242Z",
    "last_success_at": "2026-12-18T09:18:21.242Z",
    "last_error": null,
    "stale": false
  },
  "data": [
    {
      "cve_id": "CVE-2018-25009",
      "max_severity": "CRITICAL",
      "title": "libwebp: out-of-bounds read in WebPMuxCreateInternal",
      "packages": [
        {
          "name": "libwebp6",
          "installed_version": "0.6.1-2",
          "fixed_version": "0.6.1-2+deb10u1",
          "severity": "CRITICAL",
          "severity_source": "nvd",
          "target": "os-pkgs/debian"
        }
      ]
    },
    "…"
  ],
  "pagination": { "limit": 2, "offset": 0, "total": 126 }
}
```

A CVE that affects several packages lists each of them, for example `CVE-2021-31535` in nginx:1.19 under both `libx11-6` and `libx11-data`.

`fixed_version: null` means no fix is available.

```sh
curl 'http://localhost:3000/api/images/nginx/9.99/cves'
# 404 {"error":{"code":"NOT_FOUND","message":"Image nginx:9.99 is not tracked"}}
```

### `GET /api/cves`

Unique CVEs that have at least one finding matching `severity`, in any image. The filter only selects which CVEs are returned. The summary fields (`severities`, `max_severity`, `affected_images_count`, `affected_packages`) always describe **all** of the CVE's current findings, so filtering for HIGH never hides that the same CVE is LOW elsewhere. Ordered by `max_severity` (highest first), then affected images (most first), then CVE id.

```sh
curl 'http://localhost:3000/api/cves?severity=HIGH,CRITICAL&limit=2'
```

```json
{
  "data": [
    {
      "cve_id": "CVE-2023-45853",
      "title": "zlib: integer overflow and resultant heap-based buffer overflow in zipOpenNewFileInZip4_6",
      "primary_url": "https://avd.aquasec.com/nvd/cve-2023-45853",
      "severities": ["CRITICAL"],
      "max_severity": "CRITICAL",
      "affected_images_count": 4,
      "affected_packages": ["zlib1g"]
    },
    "…"
  ],
  "pagination": { "limit": 2, "offset": 0, "total": 440 }
}
```

```sh
curl 'http://localhost:3000/api/cves?severity=SEVERE'
# 400 {"error":{"code":"VALIDATION_ERROR","message":"severity: invalid severity: SEVERE; allowed: UNKNOWN, LOW, MEDIUM, HIGH, CRITICAL"}}
```

### `GET /api/cves/:cve_id/images`

All images currently affected by one CVE, one entry per image with its affected packages nested. The id is case-insensitive: it is normalized to one canonical spelling (uppercase, except a GHSA id's body, which GitHub writes in lowercase, e.g. `GHSA-537c-gmf6-5ccf`). Returns 404 if no active image has the CVE.

```sh
curl 'http://localhost:3000/api/cves/cve-2018-25009/images'
```

```json
{
  "cve_id": "CVE-2018-25009",
  "title": "libwebp: out-of-bounds read in WebPMuxCreateInternal",
  "data": [
    {
      "image": "nginx:1.19",
      "name": "nginx",
      "tag": "1.19",
      "scan": {
        "status": "succeeded",
        "last_scan_at": "2026-12-17T20:45:12.217Z",
        "last_success_at": "2026-12-17T20:45:12.217Z",
        "last_error": null,
        "stale": false
      },
      "packages": [
        {
          "name": "libwebp6",
          "installed_version": "0.6.1-2",
          "fixed_version": "0.6.1-2+deb10u1",
          "severity": "CRITICAL",
          "severity_source": "nvd",
          "target": "os-pkgs/debian"
        }
      ]
    }
  ]
}
```

### `GET /health`

Returns 200 while the database is reachable and 503 (`{"status":"down","checks":{"database":"error"}}`) when it isn't. The body says `degraded` (still 200) when no scan has succeeded within 2 intervals or any image's last scan failed. Only a database outage is a hard failure: the API is still useful when scanning breaks, so an orchestrator shouldn't restart it for a scanner problem.

```sh
curl 'http://localhost:3000/health'
```

```json
{
  "status": "ok",
  "checks": {
    "database": "ok",
    "scanner": {
      "last_success_at": "2026-12-17T20:52:49.717Z",
      "images_ok": 10,
      "images_failing": 0
    }
  }
}
```

## Data model

Five tables (migration in `src/db/migrations/0001_initial.ts`):

| Table | One row per | Purpose |
|---|---|---|
| `images` | tracked `name:tag` | Config sync target (`active = false` when removed from config), plus denormalized `current_digest`, `current_findings_hash` and `last_scan_*` / `last_success_at` columns |
| `vulnerabilities` | CVE id | CVE-level metadata only: title, URL, first/last seen |
| `findings` | image × CVE × package (× target, path) | Current state only: installed and fixed version, severity, severity source, target |
| `scan_runs` | scan of one image | The audit log: status (`running`, `succeeded`, `failed`), attempts, error code and message, digest, `sbom_generated`, Trivy DB version, finding count, `changed` |
| `image_sboms` | (digest, platform) | Cached CycloneDX SBOM as `jsonb`; only the current digest's SBOM is kept per image |

Severity is a Postgres enum ordered `UNKNOWN < LOW < MEDIUM < HIGH < CRITICAL`, so `max()` and `ORDER BY` work on it directly.

Why this shape:

- **Relational, because the core is many-to-many.** CVEs relate to images through package findings, and the API queries both directions (CVE → images, image → CVEs) plus aggregates per image. Postgres does that with indexed joins, `GROUP BY` and `FILTER`. A document per scan would make writes trivial and the CVE → images query expensive. Postgres also gives the advisory lock that keeps one scanner active, enums that sort by severity, `FILTER` and `DISTINCT ON`, and one server that both containers share while the API reads during a write. SQLite would need a shared volume between containers and has none of those.
- **Severity lives on `findings`, not on `vulnerabilities`,** because it differs per image (per distribution), as described above.
- **`findings` holds current state only.** Each successful scan replaces the image's findings in one transaction, so readers never see a half-written image and queries never need "latest scan per image" logic. Growth is bounded by the number of distinct findings, not by time. If the sorted findings hash is unchanged, nothing is rewritten and the run records `changed = false`.
- **`scan_runs` is a log, not a queue.** A row is opened as `running` when a scan starts and closed as `succeeded` or `failed`. Nothing reads it to decide what to scan next: the cycle simply scans every active image. That keeps it append-mostly and easy to reason about.
- **`image_sboms` is keyed by content (digest), not by tag**, so the cache can never serve another image's package list. It lives in Postgres as `jsonb` rather than on a volume, so there is one storage system and the cache is transactional with the rest. It is a few MB in total.
- **`images` keeps denormalized last-scan columns** so `GET /api/images` doesn't scan `scan_runs`. The cost is that the scanner must update them in the same transaction as the run.
- **No per-finding history.** The endpoints all ask "what is vulnerable now". History of individual findings ("when did CVE X first appear in image Y") is out of scope; scan runs are kept for 7 days.
- **`findings.scan_run_id` has no foreign key**, because old runs are pruned while the findings they produced must stay.

## Failure handling

Each failed Trivy call or registry request is classified from its HTTP status, exit code and stderr (patterns taken from real Trivy 0.77.0 output):

| Class | Codes | Handling |
|---|---|---|
| Permanent | `IMAGE_NOT_FOUND` (missing tag: registry 404 / `MANIFEST_UNKNOWN`; missing repository: Docker Hub answers 401), `UNAUTHORIZED` (403, or rejected credentials), `INVALID_REFERENCE`, `PARSE_ERROR` | Fail the scan immediately, no retry |
| Transient | `TIMEOUT` (Trivy, or a Docker Hub request over 15 seconds), `NETWORK`, `REGISTRY_ERROR` (5xx), `RATE_LIMITED` (429), `TRIVY_SERVER_UNAVAILABLE` | Retry with backoff, then fail |
| Unknown | `UNKNOWN` | Treated as transient; raw stderr kept (truncated to 4096 chars) |
| Stopped | `INTERRUPTED` | The scanner stopped or crashed mid-scan. The run is closed as failed; the image's status and findings are left alone, and the next cycle rescans it |

- **Retries**: at most 3 attempts per image per cycle (`SCAN_MAX_ATTEMPTS`), within the same run. The image waits 30 seconds, then 2 minutes, each with ±20% jitter, while the other images keep scanning. The run's `attempts` is updated as each try starts; the outcome (status, `error_code`, `error_message`) is written once, at the end, on the run and the image.
- **Timeouts**: every Trivy call is a child process (`execFile` with an argument array, never a shell string) with a hard timeout (`SCAN_TIMEOUT_SECONDS`, 600 by default, plus 10 seconds before the process is killed). Docker Hub requests time out after 15 seconds.
- **Database connection loss**: if Postgres ends an idle pooled connection (restart, failover), both processes log it and reconnect on the next query instead of crashing. While the database is down, the API's `/health` returns 503.
- **A crashed scanner loses nothing that matters.** Findings are only ever replaced in one transaction, so a crash mid-scan leaves the previous findings intact. The next cycle rescans the image. At the start of every cycle, runs still `running` (left by a crashed process, or by a scan whose result could not be saved) are closed as `failed` with `INTERRUPTED`, so the log stays truthful.
- **Failed scans never delete findings.** "We couldn't check" doesn't mean "no vulnerabilities", so the last known findings stay and are marked `stale` once they are older than 2 intervals. A successful scan with zero findings does replace them, so a fixed image becomes clean.
- **Graceful shutdown**: on SIGTERM the scanner starts no new image, cuts retry waits short (those runs are closed as `INTERRUPTED`), and waits up to 30 seconds for scans in flight. Then it kills any Trivy process still running, releases the lock and exits. Compose gives it 45 seconds (`stop_grace_period`).
- **Startup**: the scanner takes the single-scanner lock, removes leftover Trivy temp dirs, syncs `config/images.json` into `images`, and waits up to 10 minutes for `trivy-server` to be healthy before it starts scanning.
- **Retention**: after each cycle, finished runs older than `SCAN_RUN_RETENTION_DAYS` are deleted, always keeping each image's latest succeeded and latest failed run.
- **Removing an image from the config** marks it inactive at the next scanner start, deletes its findings and resets its current scan state (digest, findings hash, `last_scan_*`); its scan runs and cached SBOMs stay. If it is added back, it reads `never_scanned` until its next scan, which re-inserts the findings even when they are unchanged.

## Configuration

All variables are validated at startup with Zod; a bad value stops the process with a clear message. Under `docker compose`, every variable can be set from the shell or a `.env` file except `DATABASE_URL` and `TRIVY_SERVER_URL` (fixed to the compose services, values below) and `TRIVY_BINARY` and `IMAGES_CONFIG_PATH` (paths inside the image).

| Variable | Default | Used by | Notes |
|---|---|---|---|
| `DATABASE_URL` | (required) | both | compose: `postgres://scanner:scanner@postgres:5432/scanner` |
| `TRIVY_SERVER_URL` | (required) | scanner (validated in both) | An http(s) URL. compose: `http://trivy-server:4954` |
| `PORT` | `3000` | api | 1–65535 |
| `LOG_LEVEL` | `info` | both | Pino level (`fatal`, `error`, `warn`, `info`, `debug`, `trace`, `silent`); `debug` shows the registry `ratelimit-remaining` header |
| `SCAN_INTERVAL_MINUTES` | `15` | both | The api uses it for `stale` |
| `SCAN_CONCURRENCY` | `3` | scanner | Images scanned at the same time |
| `SCAN_TIMEOUT_SECONDS` | `600` | scanner | Per Trivy call |
| `SCAN_MAX_ATTEMPTS` | `3` | scanner | Tries per image per cycle, including the first |
| `SCAN_RUN_RETENTION_DAYS` | `7` | scanner | |
| `SCAN_PLATFORM` | `linux/amd64` | scanner | Never taken from the host |
| `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` | unset | scanner | Optional, but set both or neither. Used for the digest check and for Trivy's layer pull (passed as `TRIVY_USERNAME`/`TRIVY_PASSWORD` in its environment, never on the command line); authenticated pulls get a higher limit |
| `TRIVY_BINARY` | `trivy` | scanner | |
| `IMAGES_CONFIG_PATH` | `config/images.json` | scanner | The 10 images, as `{ "name", "tag" }` |

`.env.example` lists them all. To run the processes on the host instead of in containers: `npm ci`; start Postgres and a `trivy server` reachable at `TRIVY_SERVER_URL` (compose publishes no port for it); put the `trivy` 0.77.0 CLI on `PATH` (or set `TRIVY_BINARY`), since the scanner runs it as a child process; then `npm run migrate`, `npm run dev:api` and `npm run dev:scanner`.

## Testing

```sh
npm ci
npm test                       # unit + integration; integration needs Docker
npm test -- --project unit     # unit tests only, no Docker needed
npm run smoke                  # end-to-end, against a running `docker compose up`
npm run lint && npm run typecheck && npm run format:check
```

- **Unit tests** cover Trivy report parsing against real captured Trivy output (Debian-based and Alpine-based images, plus an empty report), failure classification against real Trivy stderr, digest lookup with a mocked `fetch`, the findings hash, severity parsing and config. Trivy is never run and the network is never touched: the Trivy client is tested against a fake `trivy` script.
- **Integration tests** run against a real Postgres 18 started by testcontainers, with a fresh database per test file. They cover the scan cycle (bounded concurrency, retries and backoff, one failing image not stopping the others, shutdown mid-cycle), the start-to-start interval, the single-scanner lock (standby, takeover, a lost lock connection reported once), surviving a server-ended database connection, closing interrupted runs and pruning, atomic replace-on-success and the unchanged-hash short cut, the SBOM cache, and every endpoint through `fastify.inject` on a seeded dataset (filters, validation errors, 404s, pagination, never-scanned and failing images).
- With OrbStack, if testcontainers doesn't find Docker, set `DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock`.

## Trade-offs and known limitations

- **One SBOM per digest, refreshed only when the digest changes.** If a newer Trivy version detects packages better, existing SBOMs are not regenerated. Upgrading Trivy would need `image_sboms` cleared by hand; that is not automated.
- **The digest is the multi-arch index digest.** It changes when any architecture is rebuilt, which at worst triggers an unneeded SBOM refresh.
- **The API's config validation also requires `TRIVY_SERVER_URL`**, which only the scanner uses. Both processes share one config schema and compose passes it to both. A schema per process would be cleaner.
- **One scanner, so one machine's worth of scanning.** Scans run 3 at a time in one process. For 10 images a cycle takes seconds once SBOMs are cached, far under the 15-minute interval. For thousands of images this is the first thing to change; see [How this scales](#how-this-scales).
- **A scan that hangs stalls its slot until the Trivy timeout** (`SCAN_TIMEOUT_SECONDS`, 10 minutes). The other slots keep going, and a cycle that runs long only delays the next one; it never overlaps it.
- **Pages and counts are not read in one transaction.** List endpoints run the page query and the `count` query separately, so a scan finishing between them can make `total` briefly disagree with the page.
- **Trivy's local cache is per call.** Each Trivy invocation gets its own throwaway `--cache-dir`, because concurrent calls sharing one cache directory failed on its single-writer lock. So Trivy's own layer cache is not reused between calls. That costs little here, because the expensive result (the SBOM) is cached by digest in Postgres and the vulnerability DB lives in `trivy-server`. One real cost: Trivy's jar analyzer needs its Java DB, so for images that contain jars each new digest re-downloads the Java DB into the throwaway directory. Repeat cycles don't, since they reuse the stored SBOM. A shared read-only Java DB volume would remove that download.
- **Config sync runs at scanner startup only.** Editing `config/images.json` needs a scanner restart (and an image rebuild, since the file is copied into the image).
- **`trivy-server` runs as root**, the upstream image's default. It holds no secrets and publishes no host port; only the scanner reaches it on the compose network.
- **Shutdown waits 30 seconds for running scans.** A Trivy process still running after that is killed; its run is closed as `INTERRUPTED` by the next cycle and the image is rescanned.
- **Not done**: authentication, private registries, per-finding history, a UI.

## How this scales

At 10 images and a few thousand findings this is tiny. For many more images:

- **More scanners**: first raise `SCAN_CONCURRENCY`. When one process is not enough, scans need a queue so several scanners can share the work: a Postgres queue (`FOR UPDATE SKIP LOCKED`, which this repo had at commit `6cca7aa`, or a library such as pg-boss or Graphile Worker), then a broker (RabbitMQ, SQS) or a workflow engine (Temporal) for multi-step scans. The queue also gives per-job retries that survive a restart.
- **Change detection**: replace digest polling with registry webhooks (push events), so scans are triggered by actual changes.
- **Matching**: `trivy-server` is stateless apart from its DB and can run as several replicas behind a load balancer.
- **Storage**: partition `findings` by image, or move aggregates to an analytical store such as ClickHouse, keeping Postgres for current-state lookups. SBOMs would move to object storage.
- **Scheduling**: re-match all stored SBOMs when the vulnerability DB updates (about once a day), instead of on a fixed 15-minute timer, since results only change when the digest or the DB changes.

## Supply-chain notes

Trivy itself was compromised in March 2026 (advisory GHSA-69fq-xp46-6x23): malicious binaries for one release, malicious Docker Hub images for two more, and force-pushed tags on its GitHub Action. Tags are mutable, so a tag alone proves nothing about content. In this repo:

- Every third-party image in `Dockerfile` and `docker-compose.yml` (`node`, `postgres`, `aquasec/trivy`) is pinned as `name:tag@sha256:…`. The tag is kept for readability; the digest is what Docker uses.
- The Trivy binary in the app image is copied from the same digest-pinned `aquasec/trivy:0.77.0` image that runs `trivy-server`, not downloaded by URL. Client and server are the same version.
- `package-lock.json` is committed and the image builds with `npm ci`. The runtime image has production dependencies only and runs as the non-root `node` user.
- No container mounts the Docker socket.

## AI usage

How AI tools were used, where they helped and where they went wrong: [`AI_USAGE.md`](AI_USAGE.md).
