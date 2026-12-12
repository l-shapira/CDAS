import { describe, expect, it } from 'vitest';
import { canonical } from '@cdas/dede';
import { createReader, runInventory } from '@cdas/repo-intel';
import { captureStage0 } from '../src/stage0.js';
import { captureDedeProfile, dedePolicyIdentity, dedeScope } from '../src/dede.js';
import { cdasPolicy } from '../src/inventory.js';
import { fixtureRepo } from '../../store/test/helpers.js';

const fixtures = [
  { name: 'web endpoints and npm declarations', files: { 'package.json': '{"dependencies":{"express":"^5.0.0"},"scripts":{"test":"node --test"}}', 'server.js': 'const app=require("express")(); app.get("/health",(req,res)=>res.json({ok:true}));' } },
  { name: 'native and dotnet declarations', files: { 'CMakeLists.txt': 'project(example)\nset(CMAKE_CXX_STANDARD 20)\n', 'main.cpp': 'int main(){return 0;}', 'web.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Example" Version="1.0"/></ItemGroup></Project>' } },
  { name: 'configuration privacy and unsupported formats', files: { '.npmrc': 'token=PARITY_SECRET_123\n', 'pyproject.toml': '[project]\nname="example"\nrequires-python=">=3.11"\n', 'pom.xml': '<project/>', 'main.py': 'print("hello")' } },
  { name: 'malformed npm configuration', files: { 'package.json': '{"name": invalid}', 'app.js': 'module.exports=1;' } },
];

describe('bound Stage 0 shadow parity', () => {
  for (const fixture of fixtures) it(fixture.name, async () => {
    const root = fixtureRepo(fixture.files), { inventory, binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
    const profile = await captureDedeProfile(root, { binding, reader: createReader(root, binding) });
    const legacy = captureStage0(root), shared = captureStage0(root, [], 0, undefined, null, { inventory, binding, profile, policyIdentity: dedePolicyIdentity() });
    for (const key of ['schema', 'root', 'source_binding_digest', 'file_count', 'files', 'inventory', 'application_profile', 'runtime_storage', 'capture_errors', 'analysis_errors'] as const) expect(shared[key], key).toEqual(legacy[key]);
    const facts = (value: typeof legacy) => value.declared_facts.map(f => ({ kind: f.kind, name: f.name, value: f.value, path: f.path, line: f.line, evidence: f.evidence })).sort((a, b) => canonical(a).localeCompare(canonical(b)));
    expect(facts(shared)).toEqual(facts(legacy));
    expect(shared.artifact_path).toContain('stage0');
    expect(shared.discovery_engine?.name).toBe('@cdas/dede');
    expect(legacy.discovery_engine?.name).toBe('legacy');
  });
});

describe('inferred Node dependency proof', () => {
  it('allows a dependency-free source harness only after syntax and import closure checks', async () => {
    for (const [path, source, expected] of [
      ['app.js', 'module.exports = { add: (a, b) => a + b };', 'resolved'],
      ['app.js', "const fs = require('node:fs'); module.exports = fs.existsSync;", 'resolved'],
      ['app.js', "const left = require('./left.js'); module.exports = left;", 'resolved'],
      ['app.js', "const app = require('express'); module.exports = app;", 'unsupported'],
      ['app.js', "const name = process.env.ADAPTER; require(name);", 'unsupported'],
      ['app.ts', "import fs = require('fs'); export default fs;", 'resolved'],
      ['app.ts', "import app = require('express'); export default app;", 'unsupported'],
      ['app.js', "module.require('express');", 'unsupported'],
      ['app.js', "import('./' + process.env.MODULE);", 'unsupported'],
    ] as const) {
      const files = { [path]: source, ...(source.includes("./left.js") ? { 'left.js': 'module.exports = 1;' } : {}) };
      const root = fixtureRepo(files), { binding } = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() });
      const profile = await captureDedeProfile(root, { binding, reader: createReader(root, binding) });
      const dependencies = profile.requirements.find(item => item.id === 'cdas:node:(inferred):dependencies');
      expect(dependencies?.disposition, `${source}: ${JSON.stringify(dependencies)}`).toBe(expected);
      const manifest = profile.requirements.find(item => item.id === 'cdas:node:(inferred):manifest');
      expect(manifest?.disposition, source).toBe(expected === 'resolved' ? 'resolved' : 'unresolved');
    }
  });
});
