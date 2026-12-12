import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { checkedCommit, collect, compareNetworkCounters } from './harness.mjs';
import { referenceFetchArgs } from './reference_git.mjs';

test('reference fetch updates shallow boundaries before checkout', () => {
  const args = referenceFetchArgs('source', 'a'.repeat(40));
  assert.deepEqual(args, ['-c', 'protocol.file.allow=always', 'fetch', '--update-shallow', '--no-tags', 'source', 'a'.repeat(40)]);
});

test('network limit fails closed on resets, changed interfaces and threshold', () => {
  assert.equal(compareNetworkCounters({ wifi: 100 }, { wifi: 150 }, 1000), 50);
  assert.throws(() => compareNetworkCounters({ wifi: 100 }, { wifi: 99 }, 1000), /reset/);
  assert.throws(() => compareNetworkCounters({ wifi: NaN }, { wifi: 100 }, 1000), /invalid/);
  assert.throws(() => compareNetworkCounters({ wifi: 100 }, { vpn: 101 }, 1000), /changed/);
  assert.throws(() => compareNetworkCounters({ wifi: 100 }, { wifi: 1050 }, 1000), /limit/);
});

test('records distinct read-only calls and rejects dirty or wrong-commit inputs', async () => {
  assert.ok(process.env.CDAS_TEMP_DIR, 'CDAS_TEMP_DIR must point to an existing external test root');
  const temp = await mkdtemp(join(process.env.CDAS_TEMP_DIR, 'cdas-harness-test-'));
  const repo = join(temp, 'repo'), output = join(temp, 'evidence');
  await mkdir(repo); await mkdir(output);
  const git = (...args) => execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8' });
  git('init', '-q'); git('config', 'user.email', 'test@example.invalid'); git('config', 'user.name', 'Fixture');
  await writeFile(join(repo, 'file.txt'), 'fixture'); git('add', 'file.txt'); git('commit', '-qm', 'fixture');
  const commit = git('rev-parse', 'HEAD').trim();
  const names = [];
  const client = { callTool: async ({ name }) => { names.push(name); return { content: [{ type: 'text', text: '{}' }] }; } };
  const result = await collect(client, { root: repo, commit, repository: 'fixture' }, output);
  assert.equal(result.state, 'discovery_captured');
  assert.match(result.assessment, /inconclusive/);
  assert.deepEqual(names, ['cdas_get_status', 'cdas_stage0_preflight', 'cdas_inventory', 'cdas_environment_plan']);
  assert.equal(JSON.parse(await readFile(join(result.run, 'run.json'))).stages.length, 4);
  const failing = { callTool: async ({ name }) => ({ isError: name === 'cdas_stage0_preflight', content: [] }) };
  const incomplete = await collect(failing, { root: repo, commit, repository: 'fixture' }, output);
  assert.equal(incomplete.state, 'incomplete');
  assert.equal(incomplete.stages.length, 2);
  const diskBlocked = await collect(client, { root: repo, commit, repository: 'fixture' }, output, 3000, true, () => { throw new Error('disk limit reached'); });
  assert.equal(diskBlocked.state, 'incomplete');
  assert.match(diskBlocked.error, /disk limit reached/);
  const sent = [];
  const approval = { callTool: async request => { sent.push(request); return request.name === 'cdas_build' ? { content: [{ type: 'text', text: '{"status":"AWAITING_APPROVAL"}' }] } : { content: [] }; } };
  const waiting = await collect(approval, { root: repo, commit, repository: 'fixture' }, output, 3000, true);
  assert.equal(waiting.state, 'awaiting_approval');
  assert.equal(sent.at(-1).name, 'cdas_build');
  assert.equal(sent.at(-1).arguments.authorize, true);
  assert.equal(sent.at(-1).arguments.approve_download, undefined);
  const approvedCalls = [];
  const approvedClient = { callTool: async request => { approvedCalls.push(request); return request.name === 'cdas_build' ? { content: [{ type: 'text', text: '{"status":"AWAITING_APPROVAL"}' }] } : { content: [{ type: 'text', text: '{}' }] }; } };
  const approved = await collect(approvedClient, { root: repo, commit, repository: 'fixture' }, output, 3000, true, undefined, undefined, undefined, true);
  assert.equal(approved.state, 'awaiting_approval');
  assert.equal(approvedCalls.at(-1).arguments.authorize, true);
  assert.equal(approvedCalls.at(-1).arguments.approve_download, true);
  const namesWithoutBuild = [];
  const noBuild = { callTool: async ({ name }) => { namesWithoutBuild.push(name); return name === 'cdas_build' ? { isError: true, content: [{ type: 'text', text: '{"status":"NOT_APPLICABLE"}' }] } : { content: [] }; } };
  const noBuildResult = await collect(noBuild, { root: repo, commit, repository: 'fixture' }, output, 3000, true);
  assert.equal(namesWithoutBuild.at(-1), 'cdas_test');
  assert.equal(noBuildResult.state, 'execution_responses_captured');
  assert.match(noBuildResult.assessment, /inconclusive/);
  await assert.rejects(() => collect(client, { root: repo, commit, repository: 'fixture' }, repo), /outside/);
  assert.throws(() => checkedCommit(repo, '0'.repeat(40)), /commit differs/);
  await writeFile(join(repo, 'file.txt'), 'dirty');
  assert.throws(() => checkedCommit(repo, commit), /dirty/);
});

test('rejects a checkout with an unavailable gitlink', async () => {
  const root = await mkdtemp(join(process.env.CDAS_TEMP_DIR, 'cdas-gitlink-test-'));
  const git = (...args) => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8' }).trim();
  git('init', '-q'); git('config', 'user.email', 'test@example.invalid'); git('config', 'user.name', 'Fixture');
  await writeFile(join(root, 'file.txt'), 'fixture'); git('add', 'file.txt'); git('commit', '-qm', 'base');
  const subCommit = git('rev-parse', 'HEAD');
  git('update-index', '--add', '--cacheinfo', `160000,${subCommit},missing-submodule`);
  git('commit', '-qm', 'gitlink');
  await mkdir(join(root, 'missing-submodule'));
  const head = git('rev-parse', 'HEAD');
  assert.throws(() => checkedCommit(root, head), /submodule|dirty/);
});
