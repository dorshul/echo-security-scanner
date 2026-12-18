# Container Security Scanner

A Node.js and TypeScript service that scans [10 container images](config/images.json) with Trivy every 15 minutes. A Fastify API serves the latest findings from PostgreSQL.

## Quick start

You'll need Git, read access to the fork, and a running Docker engine with Compose v2. Make sure port `3000` is free and you have internet access for the build, image pulls and vulnerability database updates.

Docker handles Node.js, PostgreSQL, Trivy and database migrations. No local `npm install` or `.env` file is needed.

```sh
git clone https://github.com/dorshul/echo-security-scanner.git
cd echo-security-scanner
docker compose up --build
```

Leave Compose running. Once the API starts, open [Swagger UI](http://localhost:3000/docs) or use `curl` in a second terminal.

```sh
curl http://localhost:3000/health
curl http://localhost:3000/api/images
```

The API can report `ok` while scans are still running. Allow [several minutes](#local-performance) for the first cycle. In [the image list](http://localhost:3000/api/images), check that all ten entries show `scan.status` as `succeeded`. If progress stalls, run `docker compose logs --tail=50 trivy-server scanner` from the repository directory.

Press Ctrl+C to stop. `docker compose down` removes the containers and keeps the database and cache. Adding `-v` deletes both volumes.

## API

All endpoints use GET and return JSON. See the [OpenAPI spec](http://localhost:3000/docs/json) for response schemas.

| Endpoint | Returns |
|---|---|
| `/api/images` | Active images, scan status and counts by severity |
| `/api/images/:image_name/:tag/cves` | Unique vulnerabilities in one image and the packages affected |
| `/api/cves` | Unique vulnerabilities across active images, with severity and affected image counts |
| `/api/cves/:cve_id/images` | Images and package versions affected by one vulnerability |
| `/health` | Database connectivity and scanner health |

```sh
curl 'http://localhost:3000/api/images?limit=10&offset=0'
curl 'http://localhost:3000/api/images/nginx/1.19/cves?severity=HIGH,CRITICAL'
curl 'http://localhost:3000/api/cves?severity=HIGH&limit=5'
curl 'http://localhost:3000/api/cves/CVE-2018-25009/images'
curl 'http://localhost:3000/health'
```

- **Counts.** A vulnerability affecting two packages in one image contributes one to `cves.total` and two to `cves.findings_total`. The severity breakdown uses the highest rating for that vulnerability in the image. CVE fields also include other advisory IDs reported by Trivy, such as GHSA IDs.
- **Filtering.** Both CVE lists accept comma-separated, case-insensitive severity levels (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`). One matching finding qualifies a CVE. The response still describes all its affected packages within the query scope.
- **Pagination.** Image and CVE lists accept `limit` (default 50, maximum 500) and `offset` (default 0). Invalid filters return 400. Unknown images and vulnerability IDs return 404 on detail routes.
- **Health.** A database outage returns 503. Otherwise the API returns 200 with `degraded` if any image's latest scan failed or no image succeeded in the last two intervals. During startup, `ok` can appear before all scans finish.

## Architecture

```mermaid
flowchart LR
    Client -->|HTTP port 3000| API[Fastify API]
    API -->|Reads| DB[(PostgreSQL)]
    Migrate[One-time migration] -->|Creates schema| DB
    Scanner[Scanner with Trivy CLI] -->|Stores results and SBOMs| DB
    Scanner -->|Checks digests and pulls layers| Hub[Docker Hub]
    Scanner -->|Matches packages| Trivy[Trivy server]
```

The API and scanner run as separate processes so the API can serve saved results while scans run. The Trivy server maintains the vulnerability database.

## How a scan works

The [scanner](src/scanner/cycle.ts) starts immediately once dependencies are ready and processes three images at a time. A PostgreSQL advisory lock keeps one scanner active. Cycles start 15 minutes apart unless a cycle takes longer, in which case the next starts as soon as it finishes.

1. [Resolve the tag](src/scanner/registry.ts) to a digest through Docker Hub. A tag can change between scans.
2. [Generate a software bill of materials](src/scanner/scan-image.ts) (SBOM) by pulling the image by digest. Reuse the package inventory when the digest and platform match a cached entry.
3. Match the inventory against Trivy's current database every cycle. An unchanged image can acquire newly disclosed vulnerabilities. In a comparison on nginx, node and python, direct image scans and SBOM scans produced identical findings with Trivy 0.77.0.
4. [Save the result](src/scanner/persist.ts) in one transaction. Skip rewriting findings when their hash is unchanged.

Temporary failures get up to three attempts per image. A failed scan preserves the previous findings and records the error. `stale` becomes true when an image has never succeeded or its last success is older than two intervals.

## Local performance

| Local run, all 10 images | Elapsed time |
|---|---|
| From `docker compose up --build` with empty volumes to all scans complete | 3.5 minutes |
| Next scan cycle with all 10 SBOMs cached | 2.3 seconds |

The first run includes startup, the vulnerability database download and package discovery. A slower database download extended one cold start to 7–8 minutes.

## Data model

PostgreSQL supports both directions of the many-to-many lookup between images and vulnerabilities through indexed joins. Transactions let the scanner replace an image's findings and update its status together. See the [schema and indexes](src/db/migrations/0001_initial.ts).

| Table | What it stores and why |
|---|---|
| `images` | One row per name and tag, with the last scan status for quick API reads. |
| `vulnerabilities` | Shared advisory metadata keyed by vulnerability ID. |
| `findings` | Current occurrences by image, vulnerability, package, installed version, target and path. Severity and fix details live here because they can vary across distributions and packages. |
| `scan_runs` | Attempts, timing, outcome and errors for each image scan. Runs are retained for seven days by default. |
| `image_sboms` | CycloneDX inventories keyed by digest and platform to avoid repeated downloads. |

Keeping only current findings simplifies queries and limits storage. The run log cannot reconstruct which packages were vulnerable on a past date.

## Limitations

- If a digest lookup fails temporarily, the scanner can rescan the last known inventory. The run records `digest_check_error`, but the API can show success even if the tag has changed.
- Upgrading Trivy may require clearing cached inventories to pick up improvements in package detection.
- A scan can commit between separate API queries, so a page, its total and its package details can briefly disagree.

## Scaling

One scanner handles ten images comfortably. The original durable queue was removed because every cycle revisits all active images.

If cycles approach 15 minutes, measure time spent pulling layers and matching packages before raising `SCAN_CONCURRENCY`. If one host reaches capacity, distribute jobs across workers using a shared queue and keep the SBOM cache shared.

## Supply-chain security

- The [Dockerfile](Dockerfile) and [Compose file](docker-compose.yml) pin Node.js, PostgreSQL and Trivy by digest. The Trivy CLI comes from the same image as the server.
- The API and scanner run as the unprivileged `node` user. Trivy pulls images directly from the registry, so no container needs the host Docker socket.

## Where to start reading

| File | What it shows |
|---|---|
| [`src/scanner/cycle.ts`](src/scanner/cycle.ts) | The scan loop: concurrency, retries, shutdown |
| [`src/scanner/scan-image.ts`](src/scanner/scan-image.ts) | One scan: digest check, cached SBOM, vulnerability match |
| [`src/scanner/persist.ts`](src/scanner/persist.ts) | Atomic replace of an image's findings |
| [`src/db/migrations/0001_initial.ts`](src/db/migrations/0001_initial.ts) | The schema and indexes |
| [`src/api/routes/`](src/api/routes) | The five endpoints |

## Configuration and tests

See [.env.example](.env.example) for settings. For a shorter demo cycle, run `SCAN_INTERVAL_MINUTES=5 docker compose up --build`. Rebuild after editing `config/images.json`.

Use Node.js 26 for local checks. Integration tests start a separate PostgreSQL container.

```sh
npm ci
npm test
npm run lint && npm run typecheck && npm run format:check
npm run smoke  # requires the running Compose stack
```

See the [assignment](docs/ASSIGNMENT.md) and [AI usage disclosure](AI_USAGE.md).
