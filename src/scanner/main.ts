import { createDb } from '../db/database.js';
import { loadConfig, loadImageList } from '../shared/config.js';
import { createLogger } from '../shared/logger.js';
import { runCycle, runScanLoop } from './cycle.js';
import { syncImages } from './image-sync.js';
import { createDockerHubResolver } from './registry.js';
import { pruneScanRuns } from './run-log.js';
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
  const db = createDb(config.databaseUrl, {
    connectionTimeoutMillis: 10_000,
    onIdleError: (err) =>
      logger.warn({ err }, 'database connection lost; the next query reconnects'),
  });

  // `stop` (on shutdown): no new scans, retry and startup waits end early. `kill` (when the
  // shutdown deadline passes, or the lock is lost): running trivy processes are killed too.
  const stop = new AbortController();
  const kill = new AbortController();
  let lock: ScannerLock | null = null;
  let loop: Promise<void> | null = null;
  let shuttingDown = false;

  const exitNow = (code: number): never => {
    kill.abort();
    process.exit(code);
  };

  const shutdown = async (reason: string, code = 0): Promise<void> => {
    if (shuttingDown) {
      logger.warn({ reason }, 'stopping immediately');
      exitNow(1);
    }
    shuttingDown = true;
    logger.info({ reason }, 'shutting down');
    stop.abort();
    // Let scans already running finish (bounded). Runs left unfinished are closed as INTERRUPTED
    // by the next cycle, and the images are rescanned.
    let deadline: NodeJS.Timeout | undefined;
    await Promise.race([
      loop ?? Promise.resolve(),
      new Promise<void>((resolve) => (deadline = setTimeout(resolve, SHUTDOWN_DEADLINE_MS))),
    ]);
    clearTimeout(deadline);
    kill.abort();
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
      // No draining: a standby may already hold the lock, so this process must stop writing.
      logger.fatal({ err }, 'lost the scanner lock connection; exiting');
      exitNow(1);
    },
  });
  if (!lock) return; // shutdown began while on standby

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
    signal: kill.signal,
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
