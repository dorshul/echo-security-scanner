import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import type { TestProject } from 'vitest/node';

let container: StartedPostgreSqlContainer | undefined;

// Runs once in the main vitest process. The connection string reaches test workers through
// vitest's provide/inject (see test/helpers/test-db.ts).
export async function setup(project: TestProject): Promise<void> {
  // Pinned by digest because tags are mutable; the project pins third-party images by digest.
  container = await new PostgreSqlContainer(
    'postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5',
  ).start();
  project.provide('pgAdminUrl', container.getConnectionUri());
}

export async function teardown(): Promise<void> {
  await container?.stop();
}

declare module 'vitest' {
  export interface ProvidedContext {
    pgAdminUrl: string;
  }
}
