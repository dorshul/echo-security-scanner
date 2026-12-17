import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ConfigError, loadConfig, loadImageList } from '../../src/shared/config.js';

const required = { DATABASE_URL: 'postgres://x', TRIVY_SERVER_URL: 'http://t:4954' };

function tempJson(content: unknown): string {
  const path = join(mkdtempSync(join(tmpdir(), 'cfg-')), 'images.json');
  writeFileSync(path, JSON.stringify(content));
  return path;
}

describe('loadConfig', () => {
  it('applies the documented defaults', () => {
    expect(loadConfig(required)).toMatchObject({
      port: 3000,
      scanIntervalMinutes: 15,
      scanConcurrency: 3,
      scanTimeoutSeconds: 600,
      scanMaxAttempts: 3,
      scanRunRetentionDays: 7,
      scanPlatform: 'linux/amd64',
      trivyBinary: 'trivy',
      imagesConfigPath: 'config/images.json',
      schedulerTickMs: 30_000,
      heartbeatIntervalMs: 30_000,
      staleAfterMs: 120_000,
      pollIntervalMs: 2_000,
    });
  });

  it('reads overrides from the environment', () => {
    const c = loadConfig({
      ...required,
      PORT: '8080',
      SCAN_CONCURRENCY: '5',
      STALE_AFTER_MS: '60000',
    });
    expect(c).toMatchObject({ port: 8080, scanConcurrency: 5, staleAfterMs: 60_000 });
  });

  it('treats empty optional credentials as unset', () => {
    const c = loadConfig({ ...required, DOCKERHUB_USERNAME: '', DOCKERHUB_TOKEN: '' });
    expect(c.dockerhubUsername).toBeUndefined();
    expect(c.dockerhubToken).toBeUndefined();
  });

  it('reports every missing required variable', () => {
    expect(() => loadConfig({})).toThrow(/DATABASE_URL[\s\S]*TRIVY_SERVER_URL/);
    expect(() => loadConfig({})).toThrow(ConfigError);
  });

  it('rejects non-positive numbers and names the variable', () => {
    expect(() => loadConfig({ ...required, SCAN_CONCURRENCY: '0' })).toThrow(/SCAN_CONCURRENCY/);
    expect(() => loadConfig({ ...required, PORT: 'abc' })).toThrow(/PORT/);
  });

  it('lists all invalid variables at once', () => {
    expect(() => loadConfig({ ...required, SCAN_CONCURRENCY: '0', PORT: '-1' })).toThrow(
      /PORT[\s\S]*SCAN_CONCURRENCY|SCAN_CONCURRENCY[\s\S]*PORT/,
    );
  });
});

describe('loadImageList', () => {
  it('loads the 10 shipped images in README order', () => {
    const images = loadImageList('config/images.json');
    expect(images).toHaveLength(10);
    expect(images[0]).toEqual({ name: 'nginx', tag: '1.19' });
    expect(images[9]).toEqual({ name: 'httpd', tag: '2.4' });
  });

  it('rejects duplicates', () => {
    const path = tempJson([
      { name: 'nginx', tag: '1.19' },
      { name: 'nginx', tag: '1.19' },
    ]);
    expect(() => loadImageList(path)).toThrow(/duplicate/i);
  });

  it('rejects malformed entries', () => {
    expect(() => loadImageList(tempJson([{ name: 'nginx' }]))).toThrow(ConfigError);
    expect(() => loadImageList(tempJson({ name: 'nginx', tag: '1' }))).toThrow(ConfigError);
  });
});
