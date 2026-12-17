import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { cleanupStaleTrivyTmp } from '../../src/scanner/tmp-cleanup.js';

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'tmp-cleanup-test-'));
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

describe('cleanupStaleTrivyTmp', () => {
  it('removes leftover trivy cache and sbom dirs (with contents) and returns the count', async () => {
    mkdirSync(join(root, 'echo-trivy-cache-abc'));
    writeFileSync(join(root, 'echo-trivy-cache-abc', 'fanal.db'), 'x');
    mkdirSync(join(root, 'echo-sbom-xyz'));
    expect(await cleanupStaleTrivyTmp(root)).toBe(2);
    expect(existsSync(join(root, 'echo-trivy-cache-abc'))).toBe(false);
    expect(existsSync(join(root, 'echo-sbom-xyz'))).toBe(false);
  });

  it('leaves unrelated entries alone', async () => {
    mkdirSync(join(root, 'other-dir'));
    writeFileSync(join(root, 'echo-trivy-cache-file'), 'a file, not a dir');
    expect(await cleanupStaleTrivyTmp(root)).toBe(0);
    expect(existsSync(join(root, 'other-dir'))).toBe(true);
    expect(existsSync(join(root, 'echo-trivy-cache-file'))).toBe(true);
  });

  it('never throws when the directory does not exist', async () => {
    expect(await cleanupStaleTrivyTmp(join(root, 'missing'))).toBe(0);
  });
});
