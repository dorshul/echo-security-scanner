#!/usr/bin/env node
// Test double for the trivy binary. Echoes its argv as JSON on stdout, or misbehaves per
// FAKE_TRIVY_MODE: 'fail-notfound' | 'sleep' | 'garbage' | 'big' | 'empty'. If FAKE_TRIVY_LOG is set, the
// last argument (image ref or SBOM file path) is appended to it, one per line.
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
} else {
  const sbomContent = argv[0] === 'sbom' && existsSync(last) ? readFileSync(last, 'utf8') : null;
  const ci = argv.indexOf('--cache-dir');
  const cacheDirExistedDuring = ci >= 0 && existsSync(argv[ci + 1]);
  process.stdout.write(JSON.stringify({ argv, sbomContent, cacheDirExistedDuring }));
}
