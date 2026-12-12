import test from 'node:test';
import assert from 'node:assert/strict';
import { associateProjects, canonical, capture, plan, projectIdentity } from '@cdas/dede';
import { fixture, planning } from './helpers.mjs';

const lock = { lockfileVersion: 3, packages: { '': {} } };
test('a wholly dependency-free unlocked workspace needs runtime observations, not a fabricated install', async () => {
  const files = { 'package.json': { name: 'workspace', private: true, workspaces: ['packages/*'] }, 'packages/a/package.json': { name: 'a', version: '1.0.0', scripts: { test: 'node --test --test-reporter=tap' } }, 'packages/a/app.js': 'module.exports=42' };
  const profile = await capture(fixture(files));
  assert.equal(profile.requirements.some(r => r.id.startsWith('association:workspace-lock:')), false);
  const proposed = plan(profile, planning);
  const member = proposed.recipes.find(r => r.project === 'packages/a');
  assert.deepEqual(member.unresolved, []);
  assert.deepEqual(member.commands[0].prerequisites, ['packages/a:runtime']);
  assert.equal(proposed.recipes.some(r => r.commands.some(c => c.purpose === 'install')), false);
  for (const changed of [
    { ...files, 'package.json': { ...files['package.json'], dependencies: { missing: '1.0.0' } } },
    { ...files, 'packages/a/package.json': { ...files['packages/a/package.json'], devDependencies: { missing: '1.0.0' } } },
    { ...files, 'packages/a/package-lock.json': lock },
  ]) {
    const blocked = await capture(fixture(changed));
    assert.equal(plan(blocked, planning).recipes.find(r => r.project === 'packages/a').commands.length, 0);
  }
});
function adapter(f, reverse = false, edges = []) {
  const projects = ['native/A.csproj', 'native/B.csproj'].map(path => ({ id: `dotnet:${path}`, root: 'native', manifest: { path, digest: f.inventory.entries.find(e => e.path === path).digest, key: '' }, languages: [], runtime: [], dependencies: [], commands: [], lock: { status: 'absent', reason: 'No lock' }, workspaces: { status: 'absent', reason: 'No workspaces' }, details: { ecosystem: 'dotnet', frameworks: [], entryPoints: [], files: f.inventory.entries.map(e => ({ path: e.path, classification: 'source' })), changedFiles: [], workspaceRoot: null, relationships: [], target: { os: [], cpu: [] }, packageManager: { status: 'available', value: { name: 'nuget', constraint: null } }, lockOrigin: 'absent', services: [] } }));
  return { name: 'native-fixture', version: '1', formats: ['csproj'], async collect() { return { projects: reverse ? projects.reverse() : projects, requirements: [], relationships: edges, limitations: [], handledPaths: [] }; } };
}
test('post-collector association is deterministic, manifest-scoped, and does not assign nested trees to ancestors', async () => {
  const f = fixture({ 'package.json': {}, 'package-lock.json': lock, 'src/app.js': '', 'native/A.csproj': '', 'native/B.csproj': '', 'native/shared.cs': '' });
  const a = await capture({ ...f, collectors: [adapter(f)], changedPaths: ['native/shared.cs'] });
  const b = await capture({ ...f, collectors: [adapter(f, true)], changedPaths: ['native/shared.cs'] });
  assert.equal(canonical(a), canonical(b));
  assert.equal(a.projects[0].details.files.some(f => f.path.startsWith('native/')), false);
  assert.notEqual(projectIdentity(a.projects[1]), projectIdentity(a.projects[2]));
  assert.equal(a.discovery.associations[1].files.find(f => f.path === 'native/shared.cs').status, 'ambiguous');
  assert.deepEqual(a.projects[0].details.changedFiles, []);
  assert.equal(a.coverage.status, 'PARTIAL');
  assert.ok(plan(a, planning).recipes.find(r => r.project === 'dotnet:native/A.csproj').unresolved.some(s => s.includes('requires resolution')));
});
test('workspace locks require declared npm members and lock entries/links; competing locks block actions', async () => {
  const files = { 'package.json': { workspaces: ['packages/*'] }, 'package-lock.json': lock, 'packages/a/package.json': { scripts: { build: 'echo build' } } };
  const absent = await capture(fixture(files));
  assert.equal(absent.projects.find(p => p.id === 'packages/a').lock.status, 'conflicting');
  assert.equal(plan(absent, planning).recipes.find(p => p.project === 'packages/a').commands.length, 0);
  const validLock = { lockfileVersion: 3, packages: { '': { workspaces: ['packages/*'] }, 'packages/a': { name: 'a' }, 'node_modules/a': { link: true, resolved: 'packages/a' } } };
  const valid = await capture(fixture({ ...files, 'package-lock.json': validLock }));
  assert.equal(valid.projects.find(p => p.id === 'packages/a').lock.value.path, 'package-lock.json');
  const competing = await capture(fixture({ ...files, 'package-lock.json': validLock, 'packages/a/package-lock.json': lock }));
  assert.equal(competing.projects.find(p => p.id === 'packages/a').lock.status, 'conflicting');
});
test('required build cycles/missing targets block while local package cycles retain separate semantics', async () => {
  const profile = await capture(fixture({ 'a/package.json': { dependencies: { b: 'file:../b' } }, 'a/package-lock.json': lock, 'b/package.json': { dependencies: { a: 'file:../a' } }, 'b/package-lock.json': lock }));
  assert.equal(profile.discovery.relationships.length, 2);
  assert.ok(!profile.requirements.some(r => r.id.startsWith('relationship:cycle:')));
  const [a, b] = profile.projects;
  const edge = (source, target, id) => ({ id, source, target, kind: 'build', required: true, evidence: [a.manifest], resolution: { status: 'available', value: target } });
  const requirements = [];
  associateProjects(profile.projects, profile.inventory, requirements, [edge(a.id, b.id, 'one'), edge(b.id, a.id, 'two'), edge(a.id, 'missing', 'three')]);
  assert.equal(requirements.filter(r => r.id.startsWith('relationship:cycle:')).length, 2);
  assert.equal(requirements.find(r => r.id === 'relationship:three').disposition, 'blocked');
});

test('solution missing members block contained projects and explicit shared membership retains both owners', async () => {
  const f = fixture({ 'native/A.csproj': '', 'native/B.csproj': '', 'native/shared.cs': '', 'app.sln': 'solution' });
  const result = await adapter(f).collect();
  const ref = { path: 'app.sln', key: '', digest: f.inventory.entries.find(e => e.path === 'app.sln').digest };
  const projects = result.projects.map(p => ({ ...p, details: { ...p.details, components: [{ id: `${p.id}:shared`, name: 'shared', evidence: p.manifest, roles: [], sources: [{ path: 'native/shared.cs', status: 'available', evidence: p.manifest }], prerequisites: [], scopeDecision: 'pending-user-review', inclusionReason: 'Explicit source declaration' }] } }));
  const containers = [{ id: 'solution:app.sln', kind: 'solution', source: ref, members: [{ target: projects[0].manifest.path, resolution: { status: 'available', value: projects[0].id } }, { target: 'Missing.csproj', resolution: { status: 'absent', reason: 'Missing solution member' } }] }];
  const profile = await capture({ ...f, collectors: [{ ...adapter(f), async collect() { return { ...result, projects, containers }; } }], changedPaths: ['native/shared.cs'] });
  assert.ok(profile.discovery.associations.every(a => a.files.find(f => f.path === 'native/shared.cs').status === 'shared'));
  assert.ok(profile.projects.every(p => p.details.changedFiles.includes('native/shared.cs')));
  assert.equal(profile.requirements.find(r => r.id === 'relationship:solution:app.sln:member:1').disposition, 'blocked');
  assert.ok(plan(profile, planning).recipes.find(r => r.project === projects[0].id).unresolved.some(s => s.includes('requires resolution')));
});
test('an adapter cannot erase unsupported manifest coverage by reporting a read without facts', async () => {
  const f = fixture({ 'package.json': {}, 'package-lock.json': lock, 'Cargo.toml': '[package]' });
  const p = await capture({ ...f, collectors: [{ name: 'bad', version: '1', formats: ['toml'], async collect() { return { projects: [], requirements: [], limitations: [], handledPaths: ['Cargo.toml'] }; } }] });
  assert.ok(p.coverage.unresolved.includes('collector:Cargo.toml'));
});
test('bound reads are shared across collectors; mutated byte arrays do not poison later consumers; logging is sanitized', async () => {
  const f = fixture({ 'package.json': {}, 'package-lock.json': lock }); const events = [];
  const collector = name => ({ name, version: '1', formats: [], async collect({ read }) { const result = await read('package.json'); if (result.status === 'available') result.value.fill(0); return { projects: [], requirements: [], limitations: [], handledPaths: [] }; } });
  const p = await capture({ ...f, collectors: [collector('a'), collector('b')], logger: { event(e) { events.push(e); } } });
  assert.equal(f.reads.filter(p => p === 'package.json').length, 1);
  assert.ok(events.some(e => e.operation === 'association'));
  assert.ok(events.every(e => !('answer' in e) && !('sourceText' in e)));
  assert.equal(p.coverage.status, 'COMPLETE');
});
