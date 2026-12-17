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
