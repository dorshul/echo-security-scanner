import { readFileSync } from 'node:fs';
import { z } from 'zod';
import type { ImageRef } from './image-ref.js';

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

export interface Config {
  databaseUrl: string;
  port: number;
  scanIntervalMinutes: number;
  scanConcurrency: number;
  scanTimeoutSeconds: number;
  scanMaxAttempts: number;
  scanRunRetentionDays: number;
  trivyServerUrl: string;
  trivyBinary: string;
  scanPlatform: string;
  imagesConfigPath: string;
  logLevel: string;
  dockerhubUsername?: string;
  dockerhubToken?: string;
  schedulerTickMs: number;
  heartbeatIntervalMs: number;
  staleAfterMs: number;
  pollIntervalMs: number;
}

const positiveInt = (fallback: number) => z.coerce.number().int().positive().default(fallback);
const nonEmpty = (fallback?: string) => {
  const base = z.string().min(1);
  return fallback === undefined ? base : base.default(fallback);
};
// Empty strings (e.g. `DOCKERHUB_TOKEN=` in .env) count as unset.
const optionalString = z.preprocess(
  (v) => (v === '' ? undefined : v),
  z.string().min(1).optional(),
);

/** pino's levels, plus `silent`. */
export const LOG_LEVELS = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'] as const;

const envSchema = z
  .object({
    DATABASE_URL: nonEmpty(),
    TRIVY_SERVER_URL: z.url({
      protocol: /^https?$/,
      error: 'must be an http(s) URL, e.g. http://trivy-server:4954',
    }),
    PORT: z.coerce.number().int().positive().max(65535).default(3000),
    SCAN_INTERVAL_MINUTES: positiveInt(15),
    SCAN_CONCURRENCY: positiveInt(3),
    SCAN_TIMEOUT_SECONDS: positiveInt(600),
    SCAN_MAX_ATTEMPTS: positiveInt(3),
    SCAN_RUN_RETENTION_DAYS: positiveInt(7),
    SCAN_PLATFORM: nonEmpty('linux/amd64'),
    TRIVY_BINARY: nonEmpty('trivy'),
    IMAGES_CONFIG_PATH: nonEmpty('config/images.json'),
    LOG_LEVEL: z.enum(LOG_LEVELS).default('info'),
    DOCKERHUB_USERNAME: optionalString,
    DOCKERHUB_TOKEN: optionalString,
    SCHEDULER_TICK_MS: positiveInt(30_000),
    HEARTBEAT_INTERVAL_MS: positiveInt(30_000),
    STALE_AFTER_MS: positiveInt(120_000),
    POLL_INTERVAL_MS: positiveInt(2_000),
  })
  .superRefine((e, ctx) => {
    // A live job must be able to miss one heartbeat without being reaped.
    if (e.HEARTBEAT_INTERVAL_MS * 2 >= e.STALE_AFTER_MS) {
      ctx.addIssue({
        code: 'custom',
        path: ['HEARTBEAT_INTERVAL_MS'],
        message:
          `HEARTBEAT_INTERVAL_MS * 2 must be less than STALE_AFTER_MS (got ` +
          `${e.HEARTBEAT_INTERVAL_MS} and ${e.STALE_AFTER_MS}), or live jobs get reaped`,
      });
    }
    // The same credentials authenticate the digest check and Trivy's layer pull; one without the
    // other would silently fall back to anonymous pulls.
    if ((e.DOCKERHUB_USERNAME === undefined) !== (e.DOCKERHUB_TOKEN === undefined)) {
      ctx.addIssue({
        code: 'custom',
        path: ['DOCKERHUB_USERNAME'],
        message: 'DOCKERHUB_USERNAME and DOCKERHUB_TOKEN must be set together (or both left unset)',
      });
    }
  });

function describeIssues(error: z.ZodError): string {
  return error.issues.map((i) => `  - ${i.path.join('.') || '(root)'}: ${i.message}`).join('\n');
}

export function loadConfig(env: Record<string, string | undefined>): Config {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    throw new ConfigError(`Invalid configuration:\n${describeIssues(parsed.error)}`);
  }
  const e = parsed.data;
  const config: Config = {
    databaseUrl: e.DATABASE_URL,
    port: e.PORT,
    scanIntervalMinutes: e.SCAN_INTERVAL_MINUTES,
    scanConcurrency: e.SCAN_CONCURRENCY,
    scanTimeoutSeconds: e.SCAN_TIMEOUT_SECONDS,
    scanMaxAttempts: e.SCAN_MAX_ATTEMPTS,
    scanRunRetentionDays: e.SCAN_RUN_RETENTION_DAYS,
    trivyServerUrl: e.TRIVY_SERVER_URL,
    trivyBinary: e.TRIVY_BINARY,
    scanPlatform: e.SCAN_PLATFORM,
    imagesConfigPath: e.IMAGES_CONFIG_PATH,
    logLevel: e.LOG_LEVEL,
    schedulerTickMs: e.SCHEDULER_TICK_MS,
    heartbeatIntervalMs: e.HEARTBEAT_INTERVAL_MS,
    staleAfterMs: e.STALE_AFTER_MS,
    pollIntervalMs: e.POLL_INTERVAL_MS,
  };
  if (e.DOCKERHUB_USERNAME !== undefined) config.dockerhubUsername = e.DOCKERHUB_USERNAME;
  if (e.DOCKERHUB_TOKEN !== undefined) config.dockerhubToken = e.DOCKERHUB_TOKEN;
  return config;
}

const imageListSchema = z.array(z.object({ name: z.string().min(1), tag: z.string().min(1) }));

export function loadImageList(path: string): ImageRef[] {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (err) {
    throw new ConfigError(`Cannot read image list ${path}: ${(err as Error).message}`);
  }

  const parsed = imageListSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ConfigError(`Invalid image list ${path}:\n${describeIssues(parsed.error)}`);
  }

  const seen = new Set<string>();
  for (const { name, tag } of parsed.data) {
    const key = `${name}:${tag}`;
    if (seen.has(key)) throw new ConfigError(`Invalid image list ${path}: duplicate image ${key}`);
    seen.add(key);
  }
  return parsed.data;
}
