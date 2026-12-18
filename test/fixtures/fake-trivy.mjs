#!/usr/bin/env node
// Test double for the trivy binary. Prints what it received as JSON on stdout (argv, the SBOM
// file's content for `trivy sbom`, whether the --cache-dir existed, and whether registry
// credentials arrived via TRIVY_USERNAME / TRIVY_PASSWORD or leaked into argv); for `trivy image`
// the output is tagged as CycloneDX. FAKE_TRIVY_MODE makes it misbehave instead:
// 'fail-notfound' | 'sleep' | 'garbage' | 'big' | 'empty' | 'not-cyclonedx'. If FAKE_TRIVY_LOG is
// set, the last argument (image ref or SBOM file path) is appended to it, one per line.
import { appendFileSync, existsSync, readFileSync } from 'node:fs';

const argv = process.argv.slice(2);
const last = argv[argv.length - 1];
if (process.env.FAKE_TRIVY_LOG) appendFileSync(process.env.FAKE_TRIVY_LOG, `${last}\n`);

const mode = process.env.FAKE_TRIVY_MODE;
if (mode === 'fail-notfound') {
  process.stderr.write(
    'FATAL\trun error: unable to find the specified image "x:y": MANIFEST_UNKNOWN: manifest unknown\n',
  );
  process.exit(1);
} else if (mode === 'sleep') {
  setTimeout(() => {}, 60_000);
} else if (mode === 'big') {
  process.stdout.write('x'.repeat(100_000));
} else if (mode === 'empty') {
  // exit 0 with no output
} else if (mode === 'garbage') {
  process.stdout.write('this is not json');
} else if (mode === 'not-cyclonedx') {
  process.stdout.write(JSON.stringify({ SchemaVersion: 2, Results: [] }));
} else {
  const sbomContent = argv[0] === 'sbom' && existsSync(last) ? readFileSync(last, 'utf8') : null;
  const ci = argv.indexOf('--cache-dir');
  const cacheDirExistedDuring = ci >= 0 && existsSync(argv[ci + 1]);
  const password = process.env.TRIVY_PASSWORD;
  const credentials = {
    username: process.env.TRIVY_USERNAME ?? null,
    passwordSet: password !== undefined,
    passwordInArgv: password !== undefined && argv.some((a) => a.includes(password)),
  };
  process.stdout.write(
    JSON.stringify({
      ...(argv[0] === 'image' ? { bomFormat: 'CycloneDX' } : {}),
      argv,
      sbomContent,
      cacheDirExistedDuring,
      credentials,
    }),
  );
}
