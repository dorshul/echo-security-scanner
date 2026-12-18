import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import Fastify, { type FastifyBaseLogger, type FastifyInstance, type FastifyReply } from 'fastify';
import {
  jsonSchemaTransform,
  serializerCompiler,
  validatorCompiler,
  type FastifyPluginAsyncZod,
  type ZodTypeProvider,
} from 'fastify-type-provider-zod';
import type { Kysely } from 'kysely';
import type { Logger } from 'pino';
import type { Database } from '../db/database.js';
import type { Config } from '../shared/config.js';
import { errorBody, registerErrorHandling } from './errors.js';
import { healthRoutes } from './routes/health.js';
import { cveRoutes } from './routes/cves.js';
import { imageRoutes } from './routes/images.js';

export interface AppDeps {
  db: Kysely<Database>;
  config: Pick<Config, 'scanIntervalMinutes'>;
  /** Pass `false` (or omit) for silence, e.g. in tests. */
  logger?: Logger | false;
  /** Injected so staleness is deterministic in tests. */
  now?: () => Date;
}

export interface AppContext {
  db: Kysely<Database>;
  config: Pick<Config, 'scanIntervalMinutes'>;
  now: () => Date;
}

type RoutePlugin = (ctx: AppContext) => FastifyPluginAsyncZod;

const routePlugins: RoutePlugin[] = [healthRoutes, imageRoutes, cveRoutes];

export async function buildApp(deps: AppDeps): Promise<FastifyInstance> {
  const ctx: AppContext = {
    db: deps.db,
    config: deps.config,
    now: deps.now ?? (() => new Date()),
  };

  // Errors raised by the router before any handler runs (a malformed URL) skip setErrorHandler.
  const frameworkErrors = (error: Error, _req: unknown, reply: FastifyReply): void => {
    void reply.code(400).send(errorBody('VALIDATION_ERROR', error.message));
  };
  const app: FastifyInstance = deps.logger
    ? Fastify({ loggerInstance: deps.logger as FastifyBaseLogger, frameworkErrors })
    : Fastify({ logger: false, frameworkErrors });

  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);

  await app.register(swagger, {
    openapi: {
      info: {
        title: 'Container Security Scanner API',
        description: 'Vulnerabilities found by Trivy in the tracked container images.',
        version: '1.0.0',
      },
    },
    transform: jsonSchemaTransform,
  });
  await app.register(swaggerUi, { routePrefix: '/docs' });

  registerErrorHandling(app);

  const typed = app.withTypeProvider<ZodTypeProvider>();
  for (const plugin of routePlugins) {
    await typed.register(plugin(ctx));
  }

  return app;
}
