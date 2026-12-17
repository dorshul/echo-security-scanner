import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { AppContext } from '../app.js';
import { getScannerHealth } from '../repositories/health-repo.js';
import { staleThresholdMs } from '../scan-status.js';

const okResponse = z.object({
  status: z.enum(['ok', 'degraded']),
  checks: z.object({
    database: z.literal('ok'),
    scanner: z.object({
      last_success_at: z.string().nullable(),
      images_ok: z.number().int(),
      images_failing: z.number().int(),
      pending_jobs: z.number().int(),
    }),
  }),
});

const downResponse = z.object({
  status: z.literal('down'),
  checks: z.object({ database: z.literal('error') }),
});

export function healthRoutes({ db, config, now }: AppContext): FastifyPluginAsyncZod {
  return async (app) => {
    app.get(
      '/health',
      {
        schema: {
          tags: ['health'],
          summary: 'Liveness and scanner health',
          description:
            '200 while the database is reachable (status "degraded" if scanning is unhealthy), 503 otherwise.',
          response: { 200: okResponse, 503: downResponse },
        },
      },
      async (request, reply) => {
        let health;
        try {
          health = await getScannerHealth(db);
        } catch (error) {
          request.log.error({ err: error }, 'health check: database query failed');
          return reply.code(503).send({ status: 'down', checks: { database: 'error' } });
        }

        // Only a database outage is a hard failure: the API stays useful when scanning breaks, so
        // orchestrators should not restart it for a scanner problem.
        const noRecentSuccess =
          health.lastSuccessAt === null ||
          now().getTime() - health.lastSuccessAt.getTime() >
            staleThresholdMs(config.scanIntervalMinutes);
        const degraded = noRecentSuccess || health.imagesFailing > 0;

        return {
          status: degraded ? ('degraded' as const) : ('ok' as const),
          checks: {
            database: 'ok' as const,
            scanner: {
              last_success_at: health.lastSuccessAt?.toISOString() ?? null,
              images_ok: health.imagesOk,
              images_failing: health.imagesFailing,
              pending_jobs: health.pendingJobs,
            },
          },
        };
      },
    );
  };
}
