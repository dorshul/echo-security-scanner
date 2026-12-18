import { createDb } from '../db/database.js';
import { loadConfig } from '../shared/config.js';
import { createLogger } from '../shared/logger.js';
import { buildApp } from './app.js';

async function main(): Promise<void> {
  const config = loadConfig(process.env);
  const logger = createLogger(config.logLevel);
  const db = createDb(config.databaseUrl, {
    queryTimeoutMillis: 10_000,
    onIdleError: (err) =>
      logger.warn({ err }, 'database connection lost; the next query reconnects'),
  });
  const app = await buildApp({ db, config, logger });

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'shutting down');
    try {
      await app.close();
      await db.destroy();
      process.exit(0);
    } catch (error) {
      logger.error({ err: error }, 'error during shutdown');
      process.exit(1);
    }
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));

  await app.listen({ host: '0.0.0.0', port: config.port });
}

main().catch((error: unknown) => {
  // Logger may not exist yet (config failure), so write plainly.
  console.error(error);
  process.exit(1);
});
