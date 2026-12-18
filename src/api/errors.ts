import type { FastifyError, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { hasZodFastifySchemaValidationErrors } from 'fastify-type-provider-zod';

/**
 * SERVICE_UNAVAILABLE (503) is part of the model but only /health uses it (as its own
 * `status: 'down'` body); every other route reports a database failure as 500 INTERNAL_ERROR.
 * REQUEST_REJECTED covers 4xx that Fastify raises before our handlers run and that are not a
 * validation problem (413 body too large, 415 unsupported media type, ...), so the real status
 * code is kept without mislabelling it VALIDATION_ERROR.
 */
export type ErrorCode =
  'VALIDATION_ERROR' | 'NOT_FOUND' | 'SERVICE_UNAVAILABLE' | 'INTERNAL_ERROR' | 'REQUEST_REJECTED';

export interface ErrorBody {
  error: { code: ErrorCode; message: string };
}

export class NotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NotFoundError';
  }
}

export function errorBody(code: ErrorCode, message: string): ErrorBody {
  return { error: { code, message } };
}

function validationMessage(error: { validation: { instancePath: string; message?: string }[] }) {
  return error.validation
    .map((issue) => {
      const where = issue.instancePath.replace(/^\//, '').replaceAll('/', '.');
      const what = issue.message ?? 'invalid value';
      return where ? `${where}: ${what}` : what;
    })
    .join('; ');
}

/**
 * Maps every failure to the `{ error: { code, message } }` model. Stack traces are logged
 * server-side and never sent to the client; 5xx messages are generic for the same reason.
 */
export function registerErrorHandling(app: FastifyInstance): void {
  app.setNotFoundHandler((request: FastifyRequest, reply: FastifyReply) => {
    return reply
      .code(404)
      .send(
        errorBody('NOT_FOUND', `Route ${request.method} ${request.url.split('?')[0]} not found`),
      );
  });

  app.setErrorHandler((error: FastifyError | Error, request, reply) => {
    if (hasZodFastifySchemaValidationErrors(error)) {
      return reply.code(400).send(errorBody('VALIDATION_ERROR', validationMessage(error)));
    }

    if (error instanceof NotFoundError) {
      return reply.code(404).send(errorBody('NOT_FOUND', error.message));
    }

    // Client mistakes Fastify detects itself: malformed JSON is a plain 400, the rest keep their code.
    const statusCode = (error as FastifyError).statusCode;
    if (statusCode === 400) {
      return reply.code(400).send(errorBody('VALIDATION_ERROR', error.message));
    }
    if (statusCode !== undefined && statusCode > 400 && statusCode < 500) {
      return reply.code(statusCode).send(errorBody('REQUEST_REJECTED', error.message));
    }

    request.log.error({ err: error }, 'unhandled error');
    return reply.code(500).send(errorBody('INTERNAL_ERROR', 'Internal server error'));
  });
}
