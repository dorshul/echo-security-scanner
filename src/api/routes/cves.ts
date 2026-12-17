import type { FastifyPluginAsyncZod } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { AppContext } from '../app.js';
import { NotFoundError } from '../errors.js';
import {
  countCves,
  findActiveCve,
  listCveImageFindings,
  listCveSummaries,
} from '../repositories/cves-repo.js';
import { toScanStatus, type ScanStatusView } from '../scan-status.js';
import {
  errorResponse,
  paginationQuery,
  paginationResponse,
  scanStatusSchema,
  severityQuery,
} from '../schemas.js';

const severityEnum = z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']);

const cveListItem = z.object({
  cve_id: z.string(),
  title: z.string().nullable(),
  primary_url: z.string().nullable(),
  severities: z.array(severityEnum),
  max_severity: severityEnum,
  affected_images_count: z.number().int(),
  affected_packages: z.array(z.string()),
});

const cveImagesResponse = z.object({
  cve_id: z.string(),
  title: z.string().nullable(),
  data: z.array(
    z.object({
      image: z.string(),
      name: z.string(),
      tag: z.string(),
      scan: scanStatusSchema,
      packages: z.array(
        z.object({
          name: z.string(),
          installed_version: z.string(),
          fixed_version: z.string().nullable(),
          severity: severityEnum,
          severity_source: z.string().nullable(),
          /** `<Result.Class>/<Result.Type>`, e.g. `os-pkgs/debian`, `lang-pkgs/jar`. */
          target: z.string(),
        }),
      ),
    }),
  ),
});

export function cveRoutes({ db, config, now }: AppContext): FastifyPluginAsyncZod {
  return async (app) => {
    app.get(
      '/api/cves',
      {
        schema: {
          tags: ['cves'],
          summary: 'List CVEs across all tracked images',
          description:
            'CVEs with at least one finding on an active image matching `severity`. The summary ' +
            'fields (`severities`, `max_severity`, `affected_images_count`, `affected_packages`) ' +
            "cover ALL of the CVE's findings, not only the matching ones, so the filter never " +
            'hides other ratings. Ordered by max severity desc, affected images desc, CVE id.',
          querystring: paginationQuery.extend({ severity: severityQuery }),
          response: {
            200: z.object({ data: z.array(cveListItem), pagination: paginationResponse }),
            400: errorResponse,
          },
        },
      },
      async (request) => {
        const { severity, limit, offset } = request.query;
        const [rows, total] = await Promise.all([
          listCveSummaries(db, severity, { limit, offset }),
          countCves(db, severity),
        ]);
        return { data: rows, pagination: { limit, offset, total } };
      },
    );

    app.get(
      '/api/cves/:cve_id/images',
      {
        schema: {
          tags: ['cves'],
          summary: 'Images affected by one CVE',
          description:
            'The CVE id is case-insensitive. Each image appears once with its affected packages. ' +
            'Every image carries its scan status; `stale: true` means the findings may be outdated.',
          params: z.object({ cve_id: z.string().min(1) }),
          response: { 200: cveImagesResponse, 400: errorResponse, 404: errorResponse },
        },
      },
      async (request) => {
        // Ids are stored uppercase (parseTrivyReport uppercases vulnerabilityId, GHSA ids included).
        const cveId = request.params.cve_id.toUpperCase();
        const cve = await findActiveCve(db, cveId);
        if (!cve) throw new NotFoundError(`No active image is affected by ${cveId}`);

        const rows = await listCveImageFindings(db, cveId);
        const at = now();
        // Rows arrive ordered by image, then package, so consecutive rows of one image are adjacent.
        const images = new Map<
          number,
          {
            image: string;
            name: string;
            tag: string;
            scan: ScanStatusView;
            packages: z.infer<typeof cveImagesResponse>['data'][number]['packages'];
          }
        >();
        for (const r of rows) {
          let entry = images.get(r.image_id);
          if (!entry) {
            entry = {
              image: `${r.name}:${r.tag}`,
              name: r.name,
              tag: r.tag,
              scan: toScanStatus(r, at, config.scanIntervalMinutes),
              packages: [],
            };
            images.set(r.image_id, entry);
          }
          entry.packages.push({
            name: r.package_name,
            installed_version: r.installed_version,
            fixed_version: r.fixed_version,
            severity: r.severity,
            severity_source: r.severity_source,
            target: r.target,
          });
        }
        return { cve_id: cve.id, title: cve.title, data: [...images.values()] };
      },
    );
  };
}
