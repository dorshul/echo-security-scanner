# AI Usage Log

This file records how AI tools were used on this project, where they went wrong, and how the
results were checked. It is updated as the work progresses.

Everything before [After the build: simplifying](#after-the-build-simplifying) describes the
project as it was first built, with a durable Postgres job queue (scheduler, workers, heartbeats,
a reaper, several scanner replicas). That queue was removed afterwards; those entries are kept as
history, and their wording (jobs, workers, the reaper) refers to it.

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

Tasks 2, 6, 7, 9 and 13 and the final review describe the job queue as it was built (see the note
at the top).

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
  sentence "unable to find the specified image", which Trivy prints for _every_ image failure. So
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
- **Review caught:** a 404 from the _token_ endpoint would have been read as "image not found"
  (permanent). Docker Hub's auth service doesn't return 404 for missing images, so it is now a
  retryable registry error. A rejected token (401) is also evicted from the cache now.
- **Parallel work:** Tasks 4 and 5 ran at the same time, Task 5 in a separate git worktree. Its
  commits were cherry-picked back and the full suite was re-run (111 tests passing).

### Task 6: scheduler and Postgres job queue

- **Spec gap the review found, the user decided:** if an image is removed from the config while its
  scan is queued or running, the worker could still write findings for it. The user chose a guard
  in two places. The claim query skips jobs of inactive images, with the filter _inside_ the
  `SKIP LOCKED` subquery. The reviewer showed that putting it on the outer `UPDATE` would starve the
  whole queue, and a test now covers that. Saving results also locks the image row and refuses to
  write for an inactive image (Task 7).
- **Review caught weak tests:** one prune assertion couldn't fail, because rows were backdated
  before one of them was inserted. The two-replica scheduling test didn't check the returned counts.
  Both were fixed.
- **Plan inconsistency:** the plan's prune example contradicted its own rule. The design's rule
  ("keep each image's latest succeeded and latest failed run") was followed, with tests for both
  cases.

### Task 7: saving results atomically

- **AI got wrong (process):** the implementer again wrote code before tests (it said so).
- **How verified:** tests check actual database state, not just return values. They cover a late
  worker whose job was reaped (writes nothing), a clean scan after findings existed (old findings
  deleted), duplicate findings (deduplicated, never failing the scan), and an image removed
  mid-scan (`IMAGE_INACTIVE`, nothing written). A stronger-model reviewer checked lock ordering
  (`scan_runs` then `images`, the same as the reaper) so concurrent paths can't deadlock.

### Task 8: the two-stage scan

- Tests were written first this time. The review found nothing beyond small doc points, which were
  checked against the code (the SBOM insert is idempotent, and SBOM rows cascade on delete).

### Task 9: the worker loop and graceful shutdown

- **Deviation the implementer made and reported:** the plan used one lock owner per process
  (`host-pid`). The implementer made it one per claim (`host-pid#seq`). With a per-process owner, a
  job that is reaped and then re-claimed by the same process would let the first run's late result
  pass the ownership check and overwrite the second run. A stronger-model reviewer confirmed that
  this was a real race and that the change fixes it. A test now reproduces it: reap, re-claim by
  the same worker, and check that the first result is refused.
- **Review caught, fixed in a hardening round (tests first):** a shutdown signal during the startup
  wait for `trivy-server` could still start the worker afterwards, and a hanging health request
  could not be aborted. A job claimed while shutdown was starting would sit until the reaper took
  it; it is now handed back at once, without using up an attempt. The idle sleep now ends
  immediately on shutdown.
- **Clock mix found in review:** the reaper compared the app clock against heartbeats written with
  the database clock. The scheduler tick now reads `now()` from Postgres once and uses it for both
  scheduling and reaping.

### Tasks 10–12: the REST API

- **Ran in parallel** with the scanner tasks, in a separate git worktree, then cherry-picked back.
  The full suite was re-run after the merge.
- **Review caught:** the Postgres pool had no connection timeout, so `/health` would hang instead of
  returning 503 when the database stalls. Fixed, with a test that uses a TCP server which accepts
  connections and never answers. The error handler also rewrote every client error (413, 415) to
  400; it now keeps the real status.
- **AI got wrong:** `node-postgres` returns a Postgres enum array as a raw string, which caused 500s
  until the array was cast to `text[]` (after sorting in enum order).
- **How verified:** a fixed seed dataset covers a CVE that is HIGH in one image and LOW in another,
  one CVE on two packages, a never-scanned image, a failing image with stale data, and an inactive
  image. The CVE ids were chosen so that a silent fallback to alphabetical ordering would fail the
  tests. Reviewers recomputed the expected counts by hand.

### Task 13: containers, compose, end-to-end smoke

- **Unit tests could not have caught these; the real run did.** (1) Compose passed no
  `TRIVY_SERVER_URL` to the `api`, which crashed in a restart loop because config requires it in
  every process. (2) With `SCAN_CONCURRENCY=3`, parallel `trivy image` runs shared one cache dir
  and failed with "cache may be in use by another process" (Trivy's cache is a single-writer
  file). Fixed by giving each Trivy call its own throwaway `--cache-dir`, with a unit test.
- **How verified:** `docker compose up`, `npm run smoke`, a 3-replica scale-up checked against
  `scan_runs` for duplicate slots, and the registry rate-limit header read from debug logs across
  two cycles. Digests were re-resolved with `docker buildx imagetools inspect`.

### Task 13, details from the real run and the hardening round

- **The two bugs in numbers.** On the first real run with `SCAN_CONCURRENCY=3`, 5 of the 10 images
  failed: Trivy keeps its local cache in a BoltDB file that only one process can open for writing,
  and the three parallel `trivy image` calls timed out waiting for its lock. Unit tests use a fake
  `trivy`, so they could not have shown this. The `api` crash loop was the same kind of gap: the
  config schema is shared by both processes, and only a real `docker compose up` showed that
  compose didn't give the `api` a variable the schema requires.
- **Review asked for a guard, added with a test first:** with a per-call cache directory, nothing
  stopped `trivy image` from downloading its own copy of the vulnerability DB into each throwaway
  directory. SBOM generation got `--skip-db-update --skip-java-db-update`, and this was checked on
  the live stack by forcing one SBOM to be regenerated (23.5s, no DB download).
- **That guard was half wrong, and the check missed it.** `--skip-java-db-update` broke every image
  that contains jars: Trivy's jar analyzer needs the Java DB, and with a fresh cache directory per
  call Trivy refuses to start without it ("cannot be specified on the first run"). The Task 13 check
  missed it because the only re-test regenerated `mysql:8.0`, which has no jars, while every other
  image's SBOM was already cached. The clean-clone verification in Task 14 caught it (`nginx:1.19`
  failed all 3 attempts). The Java flag was removed and `--skip-db-update` kept, since the jar
  analyzer legitimately needs the Java DB and the vulnerability DB is not needed at all.
- **Also from that round:** leftover Trivy temp directories are cleaned up at scanner startup, the
  smoke test fails fast when a scan has failed with no retry pending, and graceful stop was
  measured under load (13s, the in-flight scan finished and was saved).

### Task 14: README and clean-clone check

- The README's examples are real responses from the running stack, and its timings come from the
  Task 13 runs and a fresh clean-clone run. The clean clone was built and smoke-tested in a scratch
  directory, as a separate Compose project, to check that the repo works without any local state.
  After the simplification the stack was rebuilt from empty volumes, smoke-tested again, and the
  README's timings (cached cycle, graceful stop) were re-measured on the new code.
  The first clean-clone run failed on the Java DB flag described under Task 13; it passed after the
  fix.

### Final review: whole-branch fixes

The whole-branch review caught bugs that sat between tasks, which no per-task review could see:

- **A re-added image looked clean.** Task 6's config sync deleted a removed image's findings but kept
  its findings hash; Task 7's "unchanged hash, skip the rewrite" short cut then never re-inserted
  them after the image was added back, so it read as succeeded with 0 CVEs. Sync now also resets the
  image's current scan state.
- **Docker Hub credentials never reached the layer pull.** Task 5 used them for the digest check
  only, Task 9's scanner wiring never gave them to the Trivy client, and Task 14's README described
  them as raising the pull limit, so `trivy image` kept pulling anonymously. They now go to `generateSbom` only, as
  `TRIVY_USERNAME`/`TRIVY_PASSWORD` in the child's environment, never in argv.
- Smaller items: SBOMs are pulled by the checked digest instead of the tag, `scan.status` no longer
  advertises values it never returns, config validation covers ranges, formats and the heartbeat /
  reaper ratio, the worker logs the real outcome for an image removed mid-scan, `/api/cves/:id/images`
  packages carry `target`, and a few README corrections.

Verified test first: each fix started with a failing test (the re-add sequence against real
Postgres, the fake `trivy` reporting which credentials it received and that the token is absent from
argv, one test per new config rule), then the full suite, typecheck, lint, format check and build.
On the running stack, one image's SBOM was deleted to force a fresh pull: the job succeeded with
`sbomGenerated: true`, logged the pull ref as `nginx@sha256:…`, and produced the same 423 findings
as before.

### After the build: simplifying

Reading the finished branch end to end, two things stood out.

- **The job queue was more than the task needs.** The plan, written with AI, had a durable Postgres
  queue (claims, heartbeats, a reaper, a per-claim ownership guard) so several scanners could run
  at once. Every image is rescanned every 15 minutes and only current findings are stored, so the
  next cycle already recovers a lost scan. I replaced the queue with one loop, retries per image, and
  a Postgres advisory lock that keeps one scanner active (in `src/`, about 780 lines deleted and
  490 written, including rewrites; net about 290 fewer). The AI
  proposed the queue confidently as "what production needs", and its own reviews kept finding edge
  cases in it (late writers, reaped jobs re-claimed by the same process, two clocks). That
  was the signal: the complexity was producing its own bugs. The queue stays in the history at
  commit `6cca7aa`.
- **Two endpoints disagreed about the same image.** `/api/images` said nginx had 278 CVEs while
  `/api/images/nginx/1.19/cves` reported a total of 423, because one counted CVEs and the other
  package-level findings. Every task-level test passed; the mismatch only showed when the two
  outputs were read side by side on real data. The per-image endpoint now returns one row per CVE
  with its packages nested, and the smoke test checks that the two counts agree.

### A second independent review

After the simplification, four fresh reviewer subagents (API, scanner, docs, comments) checked the
branch against the original assignment. None found a critical issue; the findings I confirmed and
fixed, each test first:

- **An idle database connection ended by Postgres crashed the process.** pg-pool emits `'error'`
  for it, and nothing listened. Reproduced with `pg_terminate_backend`; now logged, and the next
  query reconnects.
- **The scanner lock could be lost silently.** Its connection had no keepalive or heartbeat, and
  on a reported loss the scanner drained for 30 seconds while a standby could take over. It now
  heartbeats, reports a loss once, and exits at once.
- **Docker Hub requests had no timeout**, and a missing repository (which Docker Hub answers with
  401, checked live) was reported as `UNAUTHORIZED` instead of `IMAGE_NOT_FOUND`.
- Smaller: Trivy children survived the shutdown deadline, a run whose result could not be saved
  stayed `running` until the next restart, a malformed URL returned Fastify's own error body, and
  GHSA ids were uppercased against their canonical form.
- About ten documentation gaps: a truncated log line quoted in the README, compose not forwarding
  every variable the README listed, `INTERRUPTED` missing from the failure table, an unpinned
  Dockerfile syntax line against the "every image pinned" claim, missing host-run prerequisites, a
  weak argument against SQLite, and queue-era wording here.

The lesson was the same as before: reviews by a fresh context find what the author's context has
stopped seeing.

## Workflow summary

- One fresh implementer subagent per task, given only that task's brief and the relevant parts of
  the design. Each task ended with a commit.
- One fresh reviewer subagent per task, checking the diff against the brief and for code quality.
  Concurrency-heavy tasks (the original queue, saving results, the compose run) got a stronger
  model as reviewer. Findings were fixed in a follow-up round and re-reviewed before the next task.
- Independent tasks ran in parallel in separate git worktrees and were cherry-picked back, with the
  full test suite re-run after each merge.
- A whole-branch review at the end.

## Recurring AI failure modes

- **Code before tests.** In Tasks 4 and 7 the implementer wrote code first, despite instructions to
  write tests first. Both times it said so in its report, which is how it was caught.
- **Touching files outside the task.** In Task 1 an implementer ran `prettier --write .` and
  reformatted untracked local design files. They were restored from a backup, and the `format`
  scripts were scoped to the project's own paths.
- **Gaps in the plan or design.** When a brief was ambiguous or wrong (token-endpoint errors,
  removing an image mid-scan, a test that could not fail), the subagents were told to stop and
  report rather than improvise, and the decision went to me. Several of the entries above are those
  decisions.
- **Confident but wrong claims about third-party tools** (the Trivy DB update cadence, layer
  re-downloads, Kysely's exports, how `node-postgres` returns enum arrays). Each was caught by
  checking the source, the installed package or a failing test, not by trusting the claim.
