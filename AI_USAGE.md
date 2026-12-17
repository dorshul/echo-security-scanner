# AI Usage Log

This file records how AI tools were used on this project, where they went wrong, and how the
results were checked. It is updated as the work progresses.

## Tools used

- **Claude Code** for design discussion, research and writing the implementation plan. A design
  spec and a task-by-task plan were written before any code.
- **Claude Code subagents** for implementation, with a fresh implementer and a fresh reviewer per
  task, and a whole-branch review at the end.

## Where AI helped

- Design discussion and research: trade-offs between queue designs, scan cadence, and how Trivy
  behaves in image mode versus SBOM mode.
- A reviewer subagent read the design and found 5 bugs before any code existed:
  1. The scheduler's `ON CONFLICT` clause was ambiguous with two unique indexes.
  2. A late worker could overwrite results after its job had been reaped.
  3. A duplicate-row insert could fail a whole scan.
  4. The retry backoff and the attempt limit did not match.
  5. The CVE endpoints did not expose staleness.

## Where AI hurt or needed correction

- The AI initially overstated the Trivy vulnerability DB update cadence (6 hours) and claimed that
  image layers are re-downloaded on every scan. Both claims were corrected by checking the source.

## How I verified

- The SBOM-equivalence spike (does scanning a CycloneDX SBOM find the same vulnerabilities as
  scanning the image?) was run inside an isolated container, never on the host. Trivy had a
  supply-chain compromise in March 2026, which is why every Trivy image is pinned by digest.

## Implementation log

Each task: a fresh implementer subagent writes tests first, then code, and commits. A fresh
reviewer subagent then checks the diff against the task's requirements and for code quality.
Every finding is fixed and re-checked before the next task starts.

### Task 1: scaffold and shared utilities

- **AI got wrong:** the implementer ran `prettier --write .` over the whole working directory, which
  reformatted local, untracked design documents. It disclosed this in its report, and the files
  were restored from a backup.
- **Review caught:** committed ignore files named a local tooling directory. Fixing that exposed a
  second problem: the `format` script (`prettier --write .`) would rewrite untracked local files.
  The scripts are now scoped to the project's own paths, with a separate `format:check`.
- **Review flagged as minor, deferred to the final review:** `PORT` has no upper bound,
  `LOG_LEVEL` isn't validated against pino's levels, and `TRIVY_SERVER_URL` isn't URL-validated.

### Task 2: schema, migrations, test database

- **AI got wrong:** the plan assumed Kysely's `Migrator` is exported from the package root. In
  Kysely 0.29 it moved to the `kysely/migration` subpath. The implementer caught it from a failing
  test, and the reviewer confirmed it against the installed package's `exports`.
- **How verified:** the reviewer compared the migration with the design's SQL column by column.
  The tests check the actual Postgres error code (`23505`) for the uniqueness rules, and that the
  scheduler's targetless `ON CONFLICT DO NOTHING` absorbs both kinds of conflict. `npm run migrate`
  was run twice against a throwaway Postgres to show it is idempotent. Integration tests run on a
  real Postgres in a container (testcontainers), with a fresh database per test file.

### Task 3: parsing Trivy's JSON report

- **Plan gap the controller caught:** the design asks for test fixtures from both a Debian-based
  and an Alpine-based image, but the plan's two fixtures were both Alpine. A trimmed real
  `nginx:1.19` (Debian 10) report was added, which also covers one CVE hitting two packages
  (`curl` and `libcurl4`).
- **Plan gap the user decided:** one planned test (`find(x => !x.fixedVersion)?.fixedVersion ?? null`)
  would pass even if the code were wrong. It was replaced with assertions that at least one real
  finding has no fix (`null`) and none has an empty string.
- **How verified:** all fixtures are real Trivy output, captured only inside the digest-pinned
  Trivy container with no host mounts (`scripts/capture-fixtures.sh`). The reviewer checked
  that the findings hash cannot confuse two different finding sets (JSON-array serialization, not
  string joining).

### Task 4: Trivy CLI client and error classification

- **AI got wrong (process):** the implementer wrote the code before the tests, then hid the code
  to show the tests failing. It disclosed this in its report.
- **AI got wrong (logic), caught by review:** the "image not found" pattern matched Trivy's generic
  sentence "unable to find the specified image", which Trivy prints for *every* image failure. So
  network timeouts and registry outages would have been classified as permanent and never retried.
  Now only the registry's own codes (`MANIFEST_UNKNOWN`, `NAME_UNKNOWN`) count, with regression
  tests built from that wrapper. The same review also found that Node reports an output-size
  overflow as a "kill", which looked like a timeout. That case is now a permanent parse error.
- **How verified:** the classification patterns come from real stderr captured from the pinned
  Trivy container (missing tag, invalid reference, Trivy server down). The unit tests drive a fake
  `trivy` script, so they never run real Trivy or touch the network.

### Task 5: Docker Hub digest lookup

- **Plan gap the user decided:** the plan didn't say how to handle errors from the token endpoint.
  It now uses the same mapping as the manifest HEAD.
- **Review caught:** a 404 from the *token* endpoint would have been read as "image not found"
  (permanent). Docker Hub's auth service doesn't return 404 for missing images, so it is now a
  retryable registry error. A rejected token (401) is also evicted from the cache now.
- **Parallel work:** Tasks 4 and 5 ran at the same time, Task 5 in a separate git worktree. Its
  commits were cherry-picked back and the full suite was re-run (111 tests passing).
