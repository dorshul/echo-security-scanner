import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { AppContext } from '../app.js';
import { NotFoundError } from '../errors.js';
import {
  countActiveImages,
  countImageFindings,
  findActiveImage,
  listImageFindings,
  listImageSummaries,
} from '../repositories/images-repo.js';
import { toScanStatus } from '../scan-status.js';
import {
  errorResponse,
  paginationQuery,
  paginationResponse,
  scanStatusSchema,
  severityQuery,
} from '../schemas.js';

const imageListItem = z.object({
  image: z.string(),
  name: z.string(),
  tag: z.string(),
  digest: z.string().nullable(),
  scan: scanStatusSchema,
  cves: z.object({
    total: z.number().int(),
    by_severity: z.object({
      CRITICAL: z.number().int(),
      HIGH: z.number().int(),
      MEDIUM: z.number().int(),
      LOW: z.number().int(),
      UNKNOWN: z.number().int(),
    }),
    findings_total: z.number().int(),
  }),
});

const imageCvesResponse = z.object({
  image: z.string(),
  scan: scanStatusSchema,
  data: z.array(
    z.object({
      cve_id: z.string(),
      severity: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']),
      severity_source: z.string().nullable(),
      title: z.string().nullable(),
      package: z.object({
        name: z.string(),
        installed_version: z.string(),
        fixed_version: z.string().nullable(),
        target: z.string(),
      }),
    }),
  ),
  pagination: paginationResponse,
});

export function imageRoutes({ db, config, now }: AppContext): FastifyPluginAsyncZod {
  return async (app) => {
    app.get(
      '/api/images',
      {
        schema: {
          tags: ['images'],
          summary: 'List tracked images with CVE counts',
          description:
            'Active images, ordered by name and tag. `cves.total` and `by_severity` count distinct CVEs ' +
            '(a CVE with two severities in one image counts once, under its highest); ' +
            '`findings_total` counts package-level rows. Images never scanned or failing are included, ' +
            'with their scan status.',
          querystring: paginationQuery,
          response: {
            200: z.object({ data: z.array(imageListItem), pagination: paginationResponse }),
            400: errorResponse,
          },
        },
      },
      async (request) => {
        const { limit, offset } = request.query;
        const [rows, total] = await Promise.all([
          listImageSummaries(db, { limit, offset }),
          countActiveImages(db),
        ]);
        const at = now();
        return {
          data: rows.map((r) => ({
            image: `${r.name}:${r.tag}`,
            name: r.name,
            tag: r.tag,
            digest: r.current_digest,
            scan: toScanStatus(r, at, config.scanIntervalMinutes),
            cves: {
              total: r.cves_total,
              by_severity: {
                CRITICAL: r.critical,
                HIGH: r.high,
                MEDIUM: r.medium,
                LOW: r.low,
                UNKNOWN: r.unknown,
              },
              findings_total: r.findings_total,
            },
          })),
          pagination: { limit, offset, total },
        };
      },
    );

    app.get(
      '/api/images/:image_name/:tag/cves',
      {
        schema: {
          tags: ['images'],
          summary: 'Findings of one image',
          description:
            'Filtered by finding severity, ordered by severity desc, CVE id, package. Image names ' +
            'containing `/` must be URL-encoded (`bitnami%2Fnginx`). A tracked image that was never ' +
            'scanned returns 200 with empty `data` and the scan status explaining why.',
          params: z.object({ image_name: z.string().min(1), tag: z.string().min(1) }),
          querystring: paginationQuery.extend({ severity: severityQuery }),
          response: { 200: imageCvesResponse, 400: errorResponse, 404: errorResponse },
        },
      },
      async (request) => {
        const { image_name, tag } = request.params;
        const { severity, limit, offset } = request.query;
        const image = await findActiveImage(db, image_name, tag);
        if (!image) throw new NotFoundError(`Image ${image_name}:${tag} is not tracked`);

        const [rows, total] = await Promise.all([
          listImageFindings(db, image.id, severity, { limit, offset }),
          countImageFindings(db, image.id, severity),
        ]);
        return {
          image: `${image.name}:${image.tag}`,
          scan: toScanStatus(image, now(), config.scanIntervalMinutes),
          data: rows.map((r) => ({
            cve_id: r.vulnerability_id,
            severity: r.severity,
            severity_source: r.severity_source,
            title: r.title,
            package: {
              name: r.package_name,
              installed_version: r.installed_version,
              fixed_version: r.fixed_version,
              target: r.target,
            },
          })),
          pagination: { limit, offset, total },
        };
      },
    );
  };
}
