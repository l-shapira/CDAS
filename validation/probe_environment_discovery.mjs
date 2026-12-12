// Read-only diagnostic: run Stage 15's compiled manifest parser over tracked paths.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { discoverEnvironment } from '../packages/runner/dist/env-discover.js';

const root = process.argv[2];
if (!root) throw new Error('provide a repository root');
const paths = execFileSync('git', ['-C', root, 'ls-files'], { encoding: 'utf8' }).trim().split(/\r?\n/);
const discovery = discoverEnvironment({
  paths,
  read: path => { try { return readFileSync(`${root}/${path}`, 'utf8'); } catch { return null; } },
});
const unitIds = discovery.units.map(unit => unit.id);
console.log(JSON.stringify({
  hasRootMakefile: paths.includes('Makefile'),
  expectedRootUnit: 'make:Makefile',
  actualUnitIds: unitIds,
  rootMakefileOmitted: paths.includes('Makefile') && !unitIds.includes('make:Makefile'),
  uncovered: discovery.uncovered_sources,
  problems: discovery.problems,
}, null, 2));
