import { z } from 'zod';
import { IMAGE_SCAN_STATUSES } from './scan-status.js';
import { InvalidSeverityError, parseSeverityFilter, type Severity } from '../shared/severity.js';

/** `limit` 1-500 (default 50), `offset` >= 0 (default 0). Query strings arrive as strings. */
export const paginationQuery = z.object({
  limit: z.coerce.number().int().min(1).max(500).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

export const paginationResponse = z.object({
  limit: z.number().int(),
  offset: z.number().int(),
  total: z.number().int(),
});

/**
 * Optional `?severity=high, Critical`: case-insensitive, comma-separated. A bad value is reported
 * as a validation issue that names it, which the error handler turns into 400 VALIDATION_ERROR.
 */
export const severityQuery = z
  .string()
  .transform((raw, ctx): Severity[] => {
    try {
      return parseSeverityFilter(raw) ?? [];
    } catch (error) {
      if (error instanceof InvalidSeverityError) {
        ctx.addIssue({ code: 'custom', message: error.message });
        return z.NEVER;
      }
      throw error;
    }
  })
  .optional();

export const errorResponse = z.object({
  error: z.object({
    code: z.enum([
      'VALIDATION_ERROR',
      'NOT_FOUND',
      'SERVICE_UNAVAILABLE',
      'INTERNAL_ERROR',
      'REQUEST_REJECTED',
    ]),
    message: z.string(),
  }),
});

export const scanStatusSchema = z.object({
  status: z.enum(IMAGE_SCAN_STATUSES),
  last_scan_at: z.string().nullable(),
  last_success_at: z.string().nullable(),
  last_error: z.string().nullable(),
  stale: z.boolean(),
});
