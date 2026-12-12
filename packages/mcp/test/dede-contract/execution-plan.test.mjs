import test from 'node:test';
import assert from 'node:assert/strict';
import { canonical, capture, createDocument, digest, exportBundle, loadBundle, plan, prepareDispatch, reconcile } from '@cdas/dede';
import { emptyReconcile, fixture, planning, rehash } from './helpers.mjs';

async function combined(includeInstall = true) {
  const f = fixture({ 'web/package.json': { scripts: { build: 'node build.js', test: 'node --test --test-reporter=tap' } }, 'web/package-lock.json': { lockfileVersion: 3, packages: { '': {} } },
    'py/pyproject.toml': '', 'api/App.csproj': '', 'native/CMakeLists.txt': '' });
  const natives = [['py', 'python', 'pyproject.toml', 'pip'], ['api', 'dotnet', 'App.csproj', 'nuget'], ['native', 'cpp', 'CMakeLists.txt', 'cmake']].map(([root, ecosystem, name, manager]) => {
    const id = `${ecosystem}:${root}/${name}`;
    const path = `${root}/${name}`, manifest = { path, digest: f.inventory.entries.find(e => e.path === path).digest, key: '' };
    return { id, root, manifest, languages: [], runtime: [], dependencies: [], lock: { status: 'absent', reason: 'No dependencies in planning fixture' }, workspaces: { status: 'absent', reason: 'No workspace' },
      commands: (includeInstall ? ['install', 'build', 'test'] : ['build', 'test']).map(purpose => ({ id: `${id}:${purpose}`, purpose, cwd: root, kind: 'exec', executable: 'fixture-tool', argv: [purpose],
        prerequisites: [`${id}:runtime`, ...(purpose === 'build' ? [`${id}:install`] : purpose === 'test' ? [`${id}:build`] : [])], evidence: [manifest], parser: { status: 'absent', reason: 'Planning only' } })),
      details: { ecosystem, frameworks: [], entryPoints: [], files: [], changedFiles: [], workspaceRoot: null, relationships: [], target: { os: ['linux'], cpu: ['x64'] },
        packageManager: { status: 'available', value: { name: manager, constraint: null } }, lockOrigin: 'absent', services: [] } };
  });
  const profile = await capture({ ...f, collectors: [{ name: 'planning-fixture', version: '1', formats: ['csproj', 'cmake', 'toml'], async collect() {
    return { projects: natives, requirements: [], limitations: [], handledPaths: natives.map(p => p.manifest.path), relationships: [{ id: 'frontend-assets', source: natives[1].id, target: 'web', kind: 'build', required: true,
      evidence: [natives[1].manifest], resolution: { status: 'available', value: 'web' } }] };
  } }] });
  const inputs = structuredClone(planning);
  inputs.context.limits.value.maxCommands = 30;
  const versions = { node: '22.1.0', npm: '10.9.0', python: '3.13.0', pip: '25.0.0', dotnet: '9.0.0', gcc: '14.2.0', cmake: '3.31.0' };
  inputs.catalog.tools = Object.fromEntries(Object.entries(versions).map(([tool, version]) => [tool, [{ version, testedDefault: true }]]));
  inputs.policy.tools = Object.fromEntries(Object.keys(versions).map(tool => [tool, { allowed: null, denied: [] }]));
  inputs.capabilities.tools = Object.keys(versions);
  inputs.execution = { version: '1.0.0', sourceDigest: profile.sourceDigest, provider: 'fixture-host', projectChoices: {}, requirements: [],
    projects: profile.projects.map(p => ({ project: p.id, libc: 'glibc-2.36', abi: 'linux-x64-v1', isolation: 'review' })),
    profiles: [{ id: 'approved-four-tools', os: 'linux', architecture: 'x64', libc: 'glibc-2.36', abi: 'linux-x64-v1', tools: versions }] };
  const context = { sourceDigest: profile.sourceDigest, rootIdentity: 'fixture', scopeIdentity: 'scope', binding: 'binding', policyIdentity: inputs.policy.identity, policyDigest: digest(inputs.policy),
    requireSignature: false, signaturePolicy: 'signatures', maxBundleBytes: 1000000, maxArtifactBytes: 1000000 };
  const options = { artifacts: { scopeIdentity: 'scope', async read() { return { status: 'absent', reason: 'Absent' }; } } };
  return { profile, inputs, context, options, natives };
}

test('a source-bound host installation satisfies command availability without asserting installation success', async () => {
  const f = await combined(false);
  const project = f.natives[0];
  assert.ok(plan(f.profile, f.inputs).recipes.find(r => r.project === project.id).unresolved.includes('Locked installation command unavailable'));
  const install = { ...project.commands[0], id: `${project.id}:install`, purpose: 'install', argv: ['offline-install'], prerequisites: [`${project.id}:runtime`] };
  f.inputs.context.hostCommands = { sourceDigest: f.profile.sourceDigest, provider: 'fixture-host', projects: [{ project: project.id, commands: [install, ...project.commands] }] };
  const proposed = plan(f.profile, f.inputs);
  assert.ok(!proposed.recipes.find(r => r.project === project.id).unresolved.includes('Locked installation command unavailable'));
  assert.equal(proposed.requirements.find(r => r.id === `${project.id}:dependencies`).disposition, 'unresolved');
});

test('four supported languages plan one declared combination and producer-first action graph without execution claims', async () => {
  const f = await combined(); const events = [];
  const proposed = plan(f.profile, f.inputs, { logger: { event(e) { events.push(e); } } });
  const execution = proposed.execution;
  assert.equal(execution.groups.length, 1);
  assert.equal(execution.groups[0].status, 'planned');
  assert.equal(execution.groups[0].projects.length, 4);
  assert.deepEqual([...new Set(execution.tools.map(t => t.selection.tool))].sort(), ['cmake', 'dotnet', 'gcc', 'node', 'npm', 'pip', 'python']);
  assert.deepEqual(execution.unresolved, []);
  assert.ok(execution.actions.every(a => a.status === 'planned'));
  const api = execution.actions.find(a => a.id === `${f.natives[1].id}:build`);
  assert.ok(api.prerequisites.includes('web:script:build'));
  assert.ok(execution.order.indexOf('web:script:build') < execution.order.indexOf(api.id));
  assert.ok(events.some(e => e.operation === 'execution-group' && e.outcome === 'planned'));
  const result = reconcile(f.profile, proposed, emptyReconcile);
  const exported = await exportBundle(createDocument(f.profile, proposed, result), f.context, f.options);
  assert.match(exported.markdown, /Combined execution plan/);
  assert.match(exported.markdown, /worker observations and authorization remain required/);
  const loaded = await loadBundle(exported.json, f.context, f.options);
  assert.deepEqual(loaded.bundle.document.plan.execution, execution);
  const install = execution.actions.find(a => a.id === 'web:install');
  const args = { context: f.context, authorized: true, currentBinding: 'binding', completedPrerequisites: ['web:runtime'] };
  assert.throws(() => prepareDispatch(loaded.bundle, install.id, args), { code: 'INVALID_INPUT' });
  assert.deepEqual(prepareDispatch(loaded.bundle, install.id, { ...args, completedPrerequisites: [...args.completedPrerequisites, ...install.tools.map(id => `${id}:observed`)] }).argv, ['ci']);
});

test('same-worker artifact relationships order the producer build before consumer build and test', async () => {
  const f = await combined();
  f.profile = structuredClone(f.profile);
  const edge = f.profile.discovery.relationships.find(r => r.id === 'frontend-assets');
  edge.kind = 'artifact';
  const execution = plan(f.profile, f.inputs).execution;
  const producer = execution.actions.find(a => a.id === 'web:script:build');
  const consumerBuild = execution.actions.find(a => a.id === 'dotnet:api/App.csproj:build');
  const consumerTest = execution.actions.find(a => a.id === 'dotnet:api/App.csproj:test');
  assert.ok(consumerBuild.prerequisites.includes(producer.id));
  assert.ok(consumerTest.prerequisites.includes(producer.id));
  assert.ok(execution.order.indexOf(producer.id) < execution.order.indexOf(consumerBuild.id));
  assert.ok(execution.order.indexOf(producer.id) < execution.order.indexOf(consumerTest.id));
  assert.deepEqual(execution.unresolved, []);
});

test('combined input permutations are deterministic and profile, ABI and scoped choices change plan identity', async () => {
  const f = await combined();
  f.inputs.execution.profiles.push({ ...f.inputs.execution.profiles[0], id: 'second-approved' });
  f.inputs.execution.requirements.push({ project: 'web', tool: 'python', role: 'runtime', actions: ['web:script:test', 'web:script:build'], declarations: [], evidence: [f.profile.projects.find(p => p.id === 'web').manifest] });
  const a = plan(f.profile, f.inputs); const reversed = structuredClone(f.inputs);
  reversed.execution.projects.reverse(); reversed.execution.profiles.reverse(); reversed.execution.requirements.reverse(); reversed.execution.requirements[0].actions.reverse();
  assert.equal(canonical(plan(f.profile, reversed)), canonical(a));
  const changed = structuredClone(f.inputs); changed.execution.projects[0].abi = 'unknown';
  const b = plan(f.profile, changed); assert.notEqual(a.environmentId, b.environmentId);
  assert.ok(b.execution.groups.some(g => g.status === 'blocked'));
  assert.ok(b.execution.unresolved.length);
});

test('project choices preserve conflicts and split only against explicit supported profiles; cross-group consumption stays blocked', async () => {
  const f = await combined();
  f.inputs.userChoices.node = '22.1.0';
  f.inputs.execution.projectChoices.web = { node: '24.1.0' };
  f.inputs.catalog.tools.node.push({ version: '24.1.0', testedDefault: false });
  f.inputs.execution.requirements.push({ project: f.natives[1].id, tool: 'node', role: 'runtime', actions: [], declarations: [], evidence: [f.natives[1].manifest] });
  f.inputs.execution.profiles.push({ ...f.inputs.execution.profiles[0], id: 'node24', tools: { ...f.inputs.execution.profiles[0].tools, node: '24.1.0' } });
  const p = plan(f.profile, f.inputs);
  assert.equal(p.recipes.find(r => r.project === 'web').runtime.selected, '24.1.0');
  assert.equal(p.execution.tools.find(t => t.project === f.natives[1].id && t.selection.tool === 'node').selection.selected, '22.1.0');
  assert.equal(p.execution.groups.length, 2);
  assert.ok(p.execution.groups.every(g => g.reasons.some(r => r.startsWith('Split required:'))));
  assert.ok(p.execution.actions.find(a => a.id === `${f.natives[1].id}:build`).reasons.some(r => r.includes('cross-group handoff')));
  const denied = structuredClone(f.inputs); denied.policy.tools.node.denied = ['24.x'];
  const rejected = plan(f.profile, denied).execution.tools.find(t => t.project === 'web' && t.selection.tool === 'node');
  assert.equal(rejected.selection.status, 'policy-rejected'); assert.equal(rejected.selection.selected, null);
});

test('unknown compatibility, unknown tools, explicit isolation and unavailable setup remain accounted for', async () => {
  const f = await combined();
  f.inputs.execution.projects = f.inputs.execution.projects.filter(p => p.project !== 'web');
  let p = plan(f.profile, f.inputs);
  assert.ok(p.execution.unresolved.some(r => r.includes('compatibility')));
  f.inputs.execution.projects.push({ project: 'web', libc: 'glibc-2.36', abi: 'linux-x64-v1', isolation: 'separate-review-worker' });
  p = plan(f.profile, f.inputs); assert.equal(p.execution.groups.length, 2);
  assert.ok(p.execution.groups.every(g => g.reasons.some(r => r.includes('isolation'))));
  f.inputs.execution.requirements.push({ project: 'web', tool: 'unknown-generator', role: 'build-system', actions: ['web:script:build'], declarations: [], evidence: [f.profile.projects.find(p => p.id === 'web').manifest] });
  p = plan(f.profile, f.inputs);
  assert.ok(p.execution.tools.some(t => t.selection.tool === 'unknown-generator' && t.selection.status === 'unresolved'));
  assert.equal(p.execution.actions.find(a => a.id === 'web:script:build').status, 'blocked');
});

test('cold load rejects altered later group/action/tool semantics even after envelope rehash', async () => {
  const f = await combined(); const p = plan(f.profile, f.inputs);
  const exported = await exportBundle(createDocument(f.profile, p, reconcile(f.profile, p, emptyReconcile)), f.context, f.options);
  for (const mutate of [p => p.execution.actions.at(-1).tools = [], p => p.execution.groups[0].projects.pop(), p => p.execution.tools.at(-1).selection.selected = '1.0.0', p => delete p.execution]) {
    const forged = JSON.parse(exported.json); mutate(forged.document.plan);
    const { environmentId, ...configuration } = forged.document.plan;
    forged.document.plan.environmentId = digest(configuration);
    await assert.rejects(loadBundle(rehash(forged), f.context, f.options), { code: 'INTEGRITY_MISMATCH' });
  }
});

test('invalid source/project/action scope and unsupported combined semantics fail explicitly', async () => {
  const f = await combined();
  for (const mutate of [i => i.execution.sourceDigest = digest('foreign'), i => i.execution.projectChoices.missing = {}, i => i.execution.projects.push(i.execution.projects[0]),
    i => i.execution.requirements.push({ project: 'web', tool: 'python', role: 'runtime', actions: [`${f.natives[0].id}:build`], declarations: [], evidence: [f.natives[0].manifest] })]) {
    const input = structuredClone(f.inputs); mutate(input); assert.throws(() => plan(f.profile, input));
  }
  const input = structuredClone(f.inputs); input.execution.version = '2.0.0';
  assert.throws(() => plan(f.profile, input), { code: 'UNSUPPORTED_VERSION' });
});

test('graph cycles and unknown prerequisites block dependents without dropping independent actions', async () => {
  const f = await combined();
  f.inputs.context.hostCommands = { sourceDigest: f.profile.sourceDigest, provider: 'fixture-host', projects: [{ project: 'web', commands: [
    { id: 'cycle-a', kind: 'exec', executable: 'node', argv: [], cwd: 'web', purpose: 'build', prerequisites: ['cycle-b'], evidence: [f.profile.projects.find(p => p.id === 'web').manifest], parser: { status: 'absent', reason: 'No parser' } },
    { id: 'cycle-b', kind: 'exec', executable: 'node', argv: [], cwd: 'web', purpose: 'build', prerequisites: ['cycle-a'], evidence: [f.profile.projects.find(p => p.id === 'web').manifest], parser: { status: 'absent', reason: 'No parser' } },
  ] }] };
  let p = plan(f.profile, f.inputs);
  assert.equal(p.execution.actions.find(a => a.id === 'cycle-a').status, 'blocked');
  assert.equal(p.execution.actions.find(a => a.id === `${f.natives[1].id}:test`).status, 'blocked');
  assert.equal(p.execution.actions.find(a => a.id === `${f.natives[0].id}:test`).status, 'planned');
  f.inputs.context.hostCommands.projects[0].commands[0].prerequisites = ['missing'];
  f.inputs.context.hostCommands.projects[0].commands[1].prerequisites = ['cycle-a'];
  p = plan(f.profile, f.inputs);
  assert.match(p.execution.actions.find(a => a.id === 'cycle-a').reasons.join(' '), /Unknown action prerequisite/);
  assert.equal(p.execution.actions.find(a => a.id === 'cycle-b').status, 'blocked');
  const exported = await exportBundle(createDocument(f.profile, p, reconcile(f.profile, p, emptyReconcile)), f.context, f.options);
  const loaded = await loadBundle(exported.json, f.context, f.options);
  assert.equal(loaded.bundle.document.plan.execution.actions.find(a => a.id === 'cycle-b').status, 'blocked');
  assert.throws(() => prepareDispatch(loaded.bundle, 'cycle-a', { context: f.context, authorized: true, currentBinding: 'binding', completedPrerequisites: ['missing'] }), { code: 'INVALID_INPUT' });
});

test('combined repository constraints choose a common version and retain local declarations and primary runtime consistency', async () => {
  const f = await combined();
  f.inputs.catalog.tools.node.push({ version: '24.1.0', testedDefault: true });
  const web = f.profile.projects.find(p => p.id === 'web');
  f.inputs.execution.requirements.push({ project: 'web', tool: 'node', role: 'runtime', actions: [], declarations: [{ constraint: '>=22 <23', context: 'requirement', evidence: web.manifest }], evidence: [web.manifest] },
    { project: f.natives[0].id, tool: 'node', role: 'runtime', actions: [], declarations: [{ constraint: '>=22', context: 'requirement', evidence: f.natives[0].manifest }], evidence: [f.natives[0].manifest] });
  const p = plan(f.profile, f.inputs);
  const node = p.execution.tools.filter(t => t.selection.tool === 'node');
  assert.ok(node.every(t => t.selection.selected === '22.1.0'));
  assert.equal(node.find(t => t.project === 'web').selection.declarations[0].constraint, '>=22 <23');
  assert.equal(p.recipes.find(r => r.project === 'web').runtime.selected, '22.1.0');
  assert.equal(p.execution.groups.length, 1);
});

test('unsupported discovery and missing dependency setup remain blocked with a complete project population', async () => {
  const f = await combined();
  const native = f.natives[0];
  const profile = structuredClone(f.profile);
  profile.requirements.push({ id: 'native-lock-unsupported', subject: native.id, domain: 'setup', applicability: 'applicable', required: true, disposition: 'unsupported', predicate: 'Locked install unsupported', evidenceNeeded: [], evidence: [native.manifest], severity: 'required', policy: 'fixture', owner: 'CDAS', prerequisites: [], reason: 'Locked install unsupported' });
  let p = plan(profile, f.inputs);
  assert.equal(p.execution.groups.flatMap(g => g.projects).length, 4);
  assert.equal(p.execution.actions.find(a => a.id === `${native.id}:test`).status, 'blocked');
  assert.equal(p.execution.actions.find(a => a.id === 'web:script:test').status, 'planned');
  assert.ok(p.execution.unresolved.some(r => r.includes('native-lock-unsupported')));
  profile.projects.find(project => project.id === native.id).commands = [];
  p = plan(profile, f.inputs);
  assert.ok(p.execution.unresolved.some(r => r.includes('No executable actions')));
});

test('missing combination availability blocks one group and never manufactures a compatibility split', async () => {
  const f = await combined(); f.inputs.execution.profiles = [];
  const p = plan(f.profile, f.inputs);
  assert.equal(p.execution.groups.length, 1);
  assert.equal(p.execution.groups[0].status, 'blocked');
  assert.equal(p.execution.groups[0].projects.length, 4);
  assert.ok(!p.execution.groups[0].reasons.some(r => r.includes('Split required')));
});

test('CMake minimum versions are lower bounds and unknown ecosystems never inherit Node execution', async () => {
  const f = await combined(); const profile = structuredClone(f.profile);
  profile.declarations = [{ subject: f.natives[2].id, kind: 'cmake.minimum_required', value: '3.20...3.30', context: 'requirement', evidenceClass: 'declared',
    collector: { name: 'fixture', version: '1' }, source: f.natives[2].manifest, limitations: [] }];
  let p = plan(profile, f.inputs);
  const cmake = p.execution.tools.find(t => t.selection.tool === 'cmake');
  assert.equal(cmake.selection.declarations[0].constraint, '>=3.20');
  assert.equal(cmake.selection.selected, '3.31.0');
  profile.declarations[0].value = '3.34';
  p = plan(profile, f.inputs);
  assert.equal(p.execution.tools.find(t => t.selection.tool === 'cmake').selection.status, 'unresolved');
  profile.projects.find(p => p.id === f.natives[0].id).details.ecosystem = 'rust';
  p = plan(profile, f.inputs);
  assert.equal(p.recipes.find(r => r.project === f.natives[0].id).commands.length, 0);
  assert.ok(p.execution.unresolved.some(r => r.includes('Unsupported ecosystem')));
});
