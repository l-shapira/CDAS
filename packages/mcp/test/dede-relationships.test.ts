import { it, expect } from 'vitest';
import { digestBytes, type Inventory, type Project } from '@cdas/dede';
import { nativeRelationships } from '../src/dede-relationships.js';

function fixture(files: Record<string, string>, specs: [string, string][]) {
  const texts = new Map(Object.entries(files));
  const inventory = { entries: Object.entries(files).map(([path, text]) => ({ path, digest: digestBytes(text), status: 'available', type: 'file' })) } as Inventory;
  const projects = specs.map(([path, ecosystem]) => ({ id: `${ecosystem}:${path}`, root: path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '.', manifest: { path, digest: digestBytes(files[path]!), key: '' }, details: { ecosystem } })) as Project[];
  return { texts, inventory, projects };
}
it('resolves literal .NET references inside the snapshot and retains missing/conditional references', () => {
  const f = fixture({ 'app/App.csproj': '<Project><ItemGroup><ProjectReference Include="../lib/Lib.csproj"/><ProjectReference Include="../missing/Missing.csproj"/></ItemGroup></Project>', 'lib/Lib.csproj': '<Project/>' }, [['app/App.csproj', 'dotnet'], ['lib/Lib.csproj', 'dotnet']]);
  const result = nativeRelationships(f.projects, f.inventory, f.texts);
  expect(result.relationships.map(e => e.resolution.status)).toEqual(['available', 'absent']);
  expect(result.relationships[0]).toMatchObject({ source: 'dotnet:app/App.csproj', kind: 'build', required: true, resolution: { value: 'dotnet:lib/Lib.csproj' } });
  f.texts.set('app/App.csproj', '<Project><ItemGroup Condition="flag"><ProjectReference Include="../lib/Lib.csproj"/></ItemGroup></Project>');
  expect(nativeRelationships(f.projects, f.inventory, f.texts).relationships[0]!.resolution.status).toBe('unsupported');
});
it('resolves explicit generated artifact producers only when their declared output stays in the producer root', () => {
  const f = fixture({
    'service/App.csproj': '<Project><ItemGroup><CdasArtifactReference Project="../web/package.json" Path="../web/dist/site.json" /></ItemGroup></Project>',
    'web/package.json': '{"scripts":{"build":"node build.cjs"}}',
    'service/Tests.cs': 'class Tests {}',
  }, [['service/App.csproj', 'dotnet'], ['web/package.json', 'npm']]);
  const result = nativeRelationships(f.projects, f.inventory, f.texts);
  expect(result.relationships).toContainEqual(expect.objectContaining({ source: 'dotnet:service/App.csproj', target: 'web/package.json', kind: 'artifact', resolution: { status: 'available', value: 'npm:web/package.json' } }));
  f.texts.set('service/App.csproj', '<Project><ItemGroup><CdasArtifactReference Project="../web/package.json" Path="../../outside/site.json" /></ItemGroup></Project>');
  expect(nativeRelationships(f.projects, f.inventory, f.texts).relationships[0]?.resolution).toMatchObject({ status: 'denied' });
});
it('keeps solution containment distinct from projects and accounts for missing members', () => {
  const f = fixture({ 'app.sln': 'Project("{TYPE}") = "App", "src\\App.csproj", "{ID}"\nProject("{TYPE}") = "Missing", "missing\\Missing.csproj", "{ID2}"', 'src/App.csproj': '<Project/>' }, [['src/App.csproj', 'dotnet']]);
  const result = nativeRelationships(f.projects, f.inventory, f.texts);
  expect(result.projects).toHaveLength(1);
  expect(result.containers[0]).toMatchObject({ id: 'solution:app.sln', members: [{ target: 'src/App.csproj', resolution: { status: 'available', value: 'dotnet:src/App.csproj' } }, { target: 'missing/Missing.csproj', resolution: { status: 'absent' } }] });
});
it('attributes missing benchmark source to its CMake target and retains the global configure blocker', () => {
  const f = fixture({ 'CMakeLists.txt': 'project(app)\nadd_library(core src/core.cpp)\nadd_executable(bench ../benchmarks/missing.cpp)\nadd_executable(regression tools/regression.cpp)\nadd_test(NAME regression COMMAND regression)\nadd_dependencies(regression core)', 'src/core.cpp': '', 'tools/regression.cpp': '' }, [['CMakeLists.txt', 'cpp']]);
  const result = nativeRelationships(f.projects, f.inventory, f.texts);
  expect(result.requirements.find(r => r.id.includes('missing:'))?.reason).toContain('target bench');
  expect(result.requirements.find(r => r.id.includes('missing:'))?.reason).toContain('configure/generate may block all selected targets');
  const component = result.projects[0]!.details!.components!.find(c => c.name === 'regression')!;
  expect(component.roles.map(r => r.role)).toContain('test');
  expect(component.sources).toContainEqual(expect.objectContaining({ path: 'tools/regression.cpp', status: 'available' }));
  expect(component.scopeDecision).toBe('pending-user-review');
  expect(component.prerequisites).toEqual(['cpp:CMakeLists.txt:target:core']);
});
it('retains generated producer evidence and unresolved dynamic/nested configuration', () => {
  const f = fixture({ 'CMakeLists.txt': 'project(app)\nadd_custom_command(OUTPUT generated.cpp COMMAND generator)\nadd_library(core generated.cpp)\nif(BUILD_EXTRA)\nadd_executable(extra ${SOURCES})\nendif()\nadd_subdirectory(absent)', 'nested/CMakeLists.txt': 'add_library(nested n.cpp)' }, [['CMakeLists.txt', 'cpp']]);
  const result = nativeRelationships(f.projects, f.inventory, f.texts);
  expect(result.projects[0]!.details!.components![0]!.sources[0]!.status).toBe('generated');
  expect(result.requirements.some(r => r.id.startsWith('source-set:target:'))).toBe(true);
  expect(result.requirements.some(r => r.id.startsWith('source-set:subdirectory-missing:'))).toBe(true);
  expect(result.requirements.some(r => r.id.startsWith('source-set:unlinked:'))).toBe(true);
});

it('leaves recursive CMake source variables unresolved and continues collecting literal targets', () => {
  const f = fixture({
    'CMakeLists.txt': [
      'set(sources ${sources} module.cpp)',
      'set(left ${right})',
      'set(right ${left})',
      'add_custom_command(OUTPUT ${left} COMMAND generator)',
      'add_library(dynamic ${sources} ${right})',
      'set(part stub)',
      'add_custom_command(OUTPUT ${part}-${part}.cpp COMMAND generator)',
      'add_library(core ${part}-${part}.cpp main.cpp)',
    ].join('\n'),
    'main.cpp': '',
  }, [['CMakeLists.txt', 'cpp']]);
  const result = nativeRelationships(f.projects, f.inventory, f.texts);
  const gaps = result.requirements.filter(r => r.id.startsWith('source-set:target:'));
  expect(gaps.map(gap => gap.reason)).toEqual(['CMake target dynamic requires configured source membership']);
  const core = result.projects[0]!.details!.components!.find(c => c.name === 'core');
  expect(core?.sources).toContainEqual(expect.objectContaining({ path: 'main.cpp', status: 'available' }));
});
