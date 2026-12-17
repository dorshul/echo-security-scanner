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
      STALE_AFTER_MS: '90000',
    });
    expect(c).toMatchObject({ port: 8080, scanConcurrency: 5, staleAfterMs: 90_000 });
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

  it('accepts the Docker Hub credentials as a pair', () => {
    const c = loadConfig({ ...required, DOCKERHUB_USERNAME: 'u', DOCKERHUB_TOKEN: 't' });
    expect(c).toMatchObject({ dockerhubUsername: 'u', dockerhubToken: 't' });
  });

  it('rejects only one of DOCKERHUB_USERNAME / DOCKERHUB_TOKEN', () => {
    expect(() => loadConfig({ ...required, DOCKERHUB_USERNAME: 'u' })).toThrow(ConfigError);
    expect(() => loadConfig({ ...required, DOCKERHUB_USERNAME: 'u' })).toThrow(
      /DOCKERHUB_USERNAME and DOCKERHUB_TOKEN must be set together/,
    );
    expect(() => loadConfig({ ...required, DOCKERHUB_TOKEN: 't', DOCKERHUB_USERNAME: '' })).toThrow(
      /DOCKERHUB_USERNAME and DOCKERHUB_TOKEN must be set together/,
    );
  });

  it('rejects a PORT above 65535', () => {
    expect(loadConfig({ ...required, PORT: '65535' }).port).toBe(65535);
    expect(() => loadConfig({ ...required, PORT: '65536' })).toThrow(/PORT/);
  });

  it('accepts only pino log levels', () => {
    for (const level of ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']) {
      expect(loadConfig({ ...required, LOG_LEVEL: level }).logLevel).toBe(level);
    }
    expect(() => loadConfig({ ...required, LOG_LEVEL: 'verbose' })).toThrow(/LOG_LEVEL/);
  });

  it('requires TRIVY_SERVER_URL to be an http(s) URL', () => {
    expect(loadConfig({ ...required, TRIVY_SERVER_URL: 'https://t:4954' }).trivyServerUrl).toBe(
      'https://t:4954',
    );
    expect(() => loadConfig({ ...required, TRIVY_SERVER_URL: 'trivy:4954' })).toThrow(
      /TRIVY_SERVER_URL/,
    );
    expect(() => loadConfig({ ...required, TRIVY_SERVER_URL: 'ftp://t:4954' })).toThrow(
      /TRIVY_SERVER_URL/,
    );
  });

  it('requires two heartbeats to fit inside STALE_AFTER_MS', () => {
    expect(() =>
      loadConfig({ ...required, HEARTBEAT_INTERVAL_MS: '60000', STALE_AFTER_MS: '120000' }),
    ).toThrow(/HEARTBEAT_INTERVAL_MS \* 2 must be less than STALE_AFTER_MS/);
    expect(
      loadConfig({ ...required, HEARTBEAT_INTERVAL_MS: '59999', STALE_AFTER_MS: '120000' })
        .heartbeatIntervalMs,
    ).toBe(59_999);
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
