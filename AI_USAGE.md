# AI usage

Claude Code and its subagents handled much of the work, including design research, planning, implementation, automated tests and documentation. For each task, a separate Claude Code reviewer subagent checked the implementation against the task brief and reviewed code quality. Reviewers rechecked fixes, and Claude Code also reviewed the full branch.

Codex later helped inspect the running service, explain the database and API, review the implementation against the assignment and shorten the documentation, including this disclosure.

## Where AI helped

- AI-assisted experiments compared direct Trivy scans with scans of cached package inventories. The results matched on three sample images, supporting the decision to cache inventories and repeat vulnerability matching every cycle.
- Review agents identified cases where duplicate findings could cause a scan to fail and where API consumers lacked information about stale results.

## Where AI added work

- The initial design included a durable PostgreSQL job queue, worker heartbeats and recovery logic. That added complexity for ten images. The final implementation uses a periodic loop with one active scanner.
- Early AI explanations overstated how often Trivy refreshes its database and downloads image layers. Checking Trivy's source corrected those assumptions.

## Verification

Codex ran the automated suite (259 tests), type checking, linting and formatting checks. The smoke test against the local Compose stack confirmed successful scans for all ten images and exercised all five required endpoints. These were tool-run checks. A full personal code review was still pending when this disclosure was drafted.
