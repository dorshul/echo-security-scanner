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
