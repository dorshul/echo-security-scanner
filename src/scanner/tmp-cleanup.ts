import { readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CACHE_DIR_PREFIX, SBOM_DIR_PREFIX } from './trivy-client.js';

/**
 * Best-effort removal of temp dirs a hard-killed scanner left behind (the Trivy client removes
 * its own in `finally`, which a SIGKILL skips). With `restart: unless-stopped` the container's
 * writable layer survives, so they would otherwise pile up. Run once at startup, before any
 * scan starts. Returns how many were removed; never throws.
 */
export async function cleanupStaleTrivyTmp(dir: string = tmpdir()): Promise<number> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return 0;
  }
  let removed = 0;
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    if (!e.name.startsWith(CACHE_DIR_PREFIX) && !e.name.startsWith(SBOM_DIR_PREFIX)) continue;
    try {
      await rm(join(dir, e.name), { recursive: true, force: true });
      removed++;
    } catch {
      // best effort
    }
  }
  return removed;
}
