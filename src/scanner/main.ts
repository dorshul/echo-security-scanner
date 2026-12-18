import { createDb } from '../db/database.js';
import { loadConfig, loadImageList } from '../shared/config.js';
import { createLogger } from '../shared/logger.js';
import { runCycle, runScanLoop } from './cycle.js';
import { syncImages } from './image-sync.js';
import { createDockerHubResolver } from './registry.js';
import { closeInterruptedRuns, pruneScanRuns } from './run-log.js';
import { scanImage } from './scan-image.js';
import { acquireScannerLock, type ScannerLock } from './single-instance.js';
import { waitForTrivyServer } from './startup.js';
import { cleanupStaleTrivyTmp } from './tmp-cleanup.js';
import { createTrivyClient } from './trivy-client.js';

const BACKOFF_MS = [30_000, 120_000];
const LOCK_RETRY_MS = 30_000;
const TRIVY_WAIT_INTERVAL_MS = 5_000;
const TRIVY_WAIT_TIMEOUT_MS = 10 * 60_000;
const SHUTDOWN_DEADLINE_MS = 30_000;

async function main(): Promise<void> {
  const config = loadConfig(process.env);
  const logger = createLogger(config.logLevel);
  const db = createDb(config.databaseUrl, { connectionTimeoutMillis: 10_000 });

  // Aborted on SIGTERM/SIGINT: stops waiting, stops starting new scans, ends retry waits early.
  const stop = new AbortController();
  let lock: ScannerLock | null = null;
  let loop: Promise<void> | null = null;
  let shuttingDown = false;

  const shutdown = async (signal: string, code = 0): Promise<void> => {
    if (shuttingDown) {
      logger.warn({ signal }, 'second signal received, exiting immediately');
      process.exit(1);
    }
    shuttingDown = true;
    logger.info({ signal }, 'shutting down');
    stop.abort();
    // Let scans already running finish (bounded); unfinished runs are closed as INTERRUPTED at the
    // next startup and rescanned by the next cycle.
    let deadline: NodeJS.Timeout | undefined;
    await Promise.race([
      loop ?? Promise.resolve(),
      new Promise<void>((resolve) => (deadline = setTimeout(resolve, SHUTDOWN_DEADLINE_MS))),
    ]);
    clearTimeout(deadline);
    await lock?.release().catch(() => {});
    await db.destroy().catch(() => {});
    process.exit(code);
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));

  lock = await acquireScannerLock({
    databaseUrl: config.databaseUrl,
    retryMs: LOCK_RETRY_MS,
    signal: stop.signal,
    logger,
    onLost: (err) => {
      logger.fatal({ err }, 'lost the scanner lock connection; exiting');
      void shutdown('LOCK_LOST', 1);
    },
  });
  if (!lock) return; // shutdown began while on standby

  const closed = await closeInterruptedRuns(db, new Date());
  if (closed > 0) logger.info({ closed }, 'closed runs left open by a previous scanner process');
  const staleTmp = await cleanupStaleTrivyTmp();
  if (staleTmp > 0) logger.info({ removed: staleTmp }, 'removed stale trivy temp dirs');

  await syncImages(db, loadImageList(config.imagesConfigPath));

  const ready = await waitForTrivyServer(config.trivyServerUrl, {
    intervalMs: TRIVY_WAIT_INTERVAL_MS,
    timeoutMs: TRIVY_WAIT_TIMEOUT_MS,
    logger,
    signal: stop.signal,
  });
  if (shuttingDown) return;
  if (!ready) {
    logger.fatal(
      { url: config.trivyServerUrl },
      'trivy server did not become healthy within 10 minutes',
    );
    await shutdown('TRIVY_UNAVAILABLE', 1);
    return;
  }

  const credentials =
    config.dockerhubUsername && config.dockerhubToken
      ? { username: config.dockerhubUsername, token: config.dockerhubToken }
      : null;
  const resolver = createDockerHubResolver({ ...(credentials ?? {}), logger });
  const trivy = createTrivyClient({
    binary: config.trivyBinary,
    serverUrl: config.trivyServerUrl,
    timeoutSeconds: config.scanTimeoutSeconds,
    // Same credentials as the digest check, so the layer pull is not anonymous either.
    ...(credentials
      ? { registryUsername: credentials.username, registryPassword: credentials.token }
      : {}),
  });

  logger.info(
    { intervalMinutes: config.scanIntervalMinutes, concurrency: config.scanConcurrency },
    'scanner started',
  );
  loop = runScanLoop({
    intervalMs: config.scanIntervalMinutes * 60_000,
    signal: stop.signal,
    logger,
    cycle: async () => {
      const started = Date.now();
      const result = await runCycle({
        db,
        scan: (image) =>
          scanImage({ db, resolver, trivy, platform: config.scanPlatform, logger }, image),
        concurrency: config.scanConcurrency,
        maxAttempts: config.scanMaxAttempts,
        backoffMs: BACKOFF_MS,
        logger,
        signal: stop.signal,
      });
      logger.info({ ...result, durationMs: Date.now() - started }, 'scan cycle finished');
      const pruned = await pruneScanRuns(db, new Date(), config.scanRunRetentionDays);
      if (pruned > 0) logger.info({ pruned }, 'pruned old scan runs');
    },
  });
}

main().catch((error: unknown) => {
  // Logger may not exist yet (config failure), so write plainly.
  console.error(error);
  process.exit(1);
});
