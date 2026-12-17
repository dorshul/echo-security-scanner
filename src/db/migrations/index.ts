import type { Migration } from 'kysely/migration';
import * as m0001 from './0001_initial.js';

// Migrations are registered in code (not read from disk) so they work the same under tsx, vitest
// and the compiled dist/ output. Keys are applied in alphabetical order.
export const migrations: Record<string, Migration> = {
  '0001_initial': m0001,
};
