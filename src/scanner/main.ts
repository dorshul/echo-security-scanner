import { hostname } from 'node:os';
import { createDb } from '../db/database.js';
import { loadConfig, loadImageList } from '../shared/config.js';
import { createLogger } from '../shared/logger.js';
import { createDockerHubResolver } from './registry.js';
import { syncImages } from './image-sync.js';
import { runPrune, runSchedulerTick } from './scheduler-loop.js';
import { scanImage } from './scan-image.js';
import { cleanupStaleTrivyTmp } from './tmp-cleanup.js';
import { waitForTrivyServer } from './startup.js';
import { createTrivyClient } from './trivy-client.js';
import { ScanWorker } from './worker.js';

const BACKOFF_MS = [30_000, 120_000];
const TRIVY_WAIT_INTERVAL_MS = 5_000;
const TRIVY_WAIT_TIMEOUT_MS = 10 * 60_000;
const PRUNE_INTERVAL_MS = 60 * 60_000;
const SHUTDOWN_DEADLINE_MS = 30_000;

async function main(): Promise<void> {
  const config = loadConfig(process.env);
  const logger = createLogger(config.logLevel);
  const db = createDb(config.databaseUrl, { connectionTimeoutMillis: 10_000 });

  const timers: NodeJS.Timeout[] = [];
  const startup = new AbortController();
  let worker: ScanWorker | null = null;
  let shuttingDown = false;

  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) {
      logger.warn({ signal }, 'second signal received, exiting immediately');
      process.exit(1);
    }
    shuttingDown = true;
    logger.info({ signal }, 'shutting down');
    startup.abort();
    for (const t of timers) clearInterval(t);
    try {
      await worker?.stop(SHUTDOWN_DEADLINE_MS);
      await db.destroy();
      process.exit(0);
    } catch (err) {
      logger.error({ err }, 'error during shutdown');
      process.exit(1);
    }
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));

  const staleTmp = await cleanupStaleTrivyTmp();
  if (staleTmp > 0) logger.info({ removed: staleTmp }, 'removed stale trivy temp dirs');

  await syncImages(db, loadImageList(config.imagesConfigPath));

  const ready = await waitForTrivyServer(config.trivyServerUrl, {
    intervalMs: TRIVY_WAIT_INTERVAL_MS,
    timeoutMs: TRIVY_WAIT_TIMEOUT_MS,
    logger,
    signal: startup.signal,
  });
  // Shutdown began during the wait: never start the worker or timers after it.
  if (shuttingDown) return;
  if (!ready) {
    logger.fatal(
      { url: config.trivyServerUrl },
      'trivy server did not become healthy within 10 minutes',
    );
    process.exit(1);
  }

  // Overlap-guarded timers: a slow tick never stacks a second one on top of it.
  const every = (ms: number, name: string, fn: () => Promise<unknown>): void => {
    let busy = false;
    const run = async (): Promise<void> => {
      if (busy || shuttingDown) return;
      busy = true;
      try {
        await fn();
      } catch (err) {
        logger.error({ err }, `${name} failed`);
      } finally {
        busy = false;
      }
    };
    void run();
    timers.push(setInterval(() => void run(), ms));
  };
  every(config.schedulerTickMs, 'scheduler tick', () => runSchedulerTick(db, config, logger));
  every(PRUNE_INTERVAL_MS, 'prune', () => runPrune(db, config, logger));

  const resolver = createDockerHubResolver({
    ...(config.dockerhubUsername && config.dockerhubToken
      ? { username: config.dockerhubUsername, token: config.dockerhubToken }
      : {}),
    logger,
  });
  const trivy = createTrivyClient({
    binary: config.trivyBinary,
    serverUrl: config.trivyServerUrl,
    timeoutSeconds: config.scanTimeoutSeconds,
    // Same credentials as the digest check, so the layer pull is not anonymous (rate limits,
    // private repos). Config guarantees both or neither.
    ...(config.dockerhubUsername && config.dockerhubToken
      ? { registryUsername: config.dockerhubUsername, registryPassword: config.dockerhubToken }
      : {}),
  });

  worker = new ScanWorker({
    db,
    workerId: `${hostname()}-${process.pid}`,
    concurrency: config.scanConcurrency,
    pollIntervalMs: config.pollIntervalMs,
    heartbeatIntervalMs: config.heartbeatIntervalMs,
    backoffMs: BACKOFF_MS,
    scan: (job) => scanImage({ db, resolver, trivy, platform: config.scanPlatform, logger }, job),
    logger,
  });
  worker.start();
  logger.info({ concurrency: config.scanConcurrency }, 'scanner started');
}

main().catch((error: unknown) => {
  // Logger may not exist yet (config failure), so write plainly.
  console.error(error);
  process.exit(1);
});
