// Preliminary MCP evidence collector; execution and download approval are explicit opt-ins.
// It is not yet the full validation harness described in full_review.md.
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { createHash, randomUUID } from 'node:crypto';
import { execFile, execFileSync } from 'node:child_process';
import { readFileSync, realpathSync, statfsSync, writeFileSync } from 'node:fs';
import { mkdir, readFile, realpath, rename, writeFile } from 'node:fs/promises';
import { isAbsolute, join, parse, resolve, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { dockerStatsSample } from './metrics.mjs';

const project = resolve(fileURLToPath(new URL('..', import.meta.url)));
const stages = ['cdas_get_status', 'cdas_stage0_preflight', 'cdas_inventory', 'cdas_environment_plan'];
const executionStatuses = new Set(['BLOCKED', 'NEEDS_SPECIFICATION', 'BUILT_UNAPPROVED', 'AWAITING_APPROVAL', 'RESOURCE_LIMIT', 'NOT_APPLICABLE', 'EXECUTED', 'EXECUTION_FAILED']);

async function saveJson(path, value) {
  const temporary = `${path}.${randomUUID()}.tmp`;
  await writeFile(temporary, JSON.stringify(value, null, 2) + '\n', { flag: 'wx' });
  await rename(temporary, path);
}

export function responseNeedsApproval(response) {
  return (response.content ?? []).some(item => item.type === 'text' && /AWAITING_APPROVAL|PERMISSION_REQUIRED/i.test(item.text ?? ''));
}

export function makeDiskGuard(paths, maxGrowthBytes, minFreeBytes, ledgerPath) {
  const read = path => { const s = statfsSync(path); return s.bavail * s.bsize; };
  let ledger;
  try { ledger = JSON.parse(readFileSync(ledgerPath, 'utf8')); }
  catch (error) {
    if (error.code !== 'ENOENT') throw error;
    ledger = { initial: Object.fromEntries(paths.map(path => [path, read(path)])), max_growth_bytes: maxGrowthBytes, min_free_bytes: minFreeBytes };
    writeFileSync(ledgerPath, JSON.stringify(ledger, null, 2), { flag: 'wx' });
  }
  if (ledger.max_growth_bytes !== maxGrowthBytes || ledger.min_free_bytes !== minFreeBytes || Object.keys(ledger.initial).sort().join('\n') !== [...paths].sort().join('\n')) throw new Error('disk budget differs from existing ledger');
  const initial = new Map(Object.entries(ledger.initial));
  return () => {
    for (const [path, before] of initial) {
      const free = read(path);
      if (free < minFreeBytes || before - free > maxGrowthBytes) throw new Error(`disk limit reached for ${path}: ${free} bytes free`);
    }
  };
}

export function compareNetworkCounters(initial, current, maxBytes) {
  const names = Object.keys(initial).sort();
  if (!names.length || names.join('\n') !== Object.keys(current).sort().join('\n')) throw new Error('network interface counters unavailable or changed');
  let total = 0;
  for (const name of names) {
    if (!Number.isSafeInteger(initial[name]) || initial[name] < 0 || !Number.isSafeInteger(current[name]) || current[name] < initial[name]) throw new Error(`network counter invalid or reset: ${name}`);
    total += current[name] - initial[name];
    if (!Number.isSafeInteger(total)) throw new Error('network counter total exceeds safe precision');
  }
  if (total >= Math.floor(maxBytes * 0.95)) throw new Error(`network limit approached: ${total} host-wide bytes`);
  return total;
}

async function networkCounters() {
  if (process.platform !== 'win32') throw new Error('host network counter monitor is only implemented on Windows');
  const command = "Get-Counter '\\Network Interface(*)\\Bytes Total/sec' -MaxSamples 1 | Select-Object -ExpandProperty CounterSamples | Select-Object InstanceName,RawValue | ConvertTo-Json -Compress";
  const { stdout } = await promisify(execFile)('powershell.exe', ['-NoProfile', '-Command', command], { timeout: 15000, windowsHide: true });
  const rows = JSON.parse(stdout);
  return Object.fromEntries((Array.isArray(rows) ? rows : [rows]).map(row => [row.InstanceName, Number(row.RawValue)]));
}

async function sampleWorkers(pid) {
  if (!Number.isInteger(pid) || pid < 1) throw new Error('MCP server PID unavailable');
  const run = promisify(execFile);
  const options = { timeout: 15000, windowsHide: true, maxBuffer: 1024 * 1024 };
  const listed = await run('docker', ['ps', '--filter', `label=cdas.owner_pid=${pid}`, '--format', '{{.ID}}'], options);
  const ids = listed.stdout.trim().split(/\s+/).filter(Boolean);
  if (ids.some(id => !/^[a-f0-9]{12,64}$/.test(id))) throw new Error('unexpected Docker container identity');
  if (!ids.length) return [];
  const stats = await run('docker', ['stats', '--no-stream', '--format', '{{json .}}', ...ids], options);
  return stats.stdout.trim().split(/\r?\n/).filter(Boolean).map(line => ({ ...dockerStatsSample(line), raw: JSON.parse(line) }));
}

export async function makeNetworkGuard(maxBytes, ledgerPath) {
  const current = await networkCounters();
  let state;
  try { state = JSON.parse(await readFile(ledgerPath, 'utf8')); }
  catch (error) {
    if (error.code !== 'ENOENT') throw error;
    state = { method: 'Windows host interface cumulative counters; includes other activity', initial: current, observed_bytes: 0, max_bytes: maxBytes };
  }
  if (state.max_bytes !== maxBytes) throw new Error('network budget differs from existing ledger');
  state.observed_bytes = compareNetworkCounters(state.initial, current, maxBytes);
  await saveJson(ledgerPath, state);
  let queue = Promise.resolve();
  return { state, check() {
    queue = queue.then(async () => { state.observed_bytes = compareNetworkCounters(state.initial, await networkCounters(), maxBytes); await saveJson(ledgerPath, state); });
    return queue;
  } };
}

export function checkedCommit(root, expected) {
  if (!isAbsolute(root) || !/^[0-9a-f]{40}$/.test(expected)) throw new Error('absolute repository root and full commit SHA required');
  const head = execFileSync('git', ['-c', 'core.longpaths=true', '-C', root, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const dirty = execFileSync('git', ['-c', 'core.longpaths=true', '-c', 'core.fsmonitor=false', '-C', root, 'status', '--porcelain', '--untracked-files=all', '--ignore-submodules=none'], { encoding: 'utf8' });
  if (head !== expected || dirty) throw new Error(`repository is dirty or commit differs: ${root}`);
  const index = execFileSync('git', ['-c', 'core.longpaths=true', '-C', root, 'ls-files', '--stage', '-z'], { encoding: 'utf8', maxBuffer: 128 * 1024 * 1024 });
  for (const entry of index.split('\0')) {
    const match = /^160000 ([a-f0-9]{40}) [0-3]\t([\s\S]+)$/.exec(entry);
    if (!match) continue;
    const subroot = join(root, match[2]);
    let subhead;
    try {
      const rel = relative(realpathSync(root), realpathSync(subroot));
      if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) throw new Error('gitlink outside repository');
      subhead = execFileSync('git', ['-c', 'core.longpaths=true', '-C', subroot, 'rev-parse', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      const subdirty = execFileSync('git', ['-c', 'core.longpaths=true', '-c', 'core.fsmonitor=false', '-C', subroot, 'status', '--porcelain', '--untracked-files=all', '--ignore-submodules=none'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      if (subdirty) throw new Error('submodule dirty');
    } catch { throw new Error(`submodule unavailable: ${match[2]}`); }
    if (subhead !== match[1]) throw new Error(`submodule unavailable or not at pinned commit: ${match[2]}`);
  }
  return head;
}

export async function recordCall(client, directory, name, args, timeoutMs, diskGuard, networkGuard, serverPid) {
  const start = Date.now();
  const controller = new AbortController();
  let diskError;
  diskGuard?.();
  if (networkGuard) await networkGuard.check();
  const monitor = diskGuard ? setInterval(() => { try { diskGuard(); } catch (error) { diskError = error; controller.abort(); } }, 2000) : null;
  let networkError, sampling = false;
  const networkMonitor = networkGuard ? setInterval(async () => {
    if (sampling) return;
    sampling = true;
    try { await networkGuard.check(); } catch (error) { networkError = error; controller.abort(); }
    finally { sampling = false; }
  }, 5000) : null;
  const samples = [];
  let pendingSample = null, sampleErrors = 0;
  const sampleTimer = serverPid && ['cdas_build', 'cdas_test'].includes(name) ? setInterval(() => {
    if (pendingSample || samples.length >= 10000) return;
    pendingSample = sampleWorkers(serverPid).then(rows => samples.push(...rows)).catch(() => { sampleErrors++; }).finally(() => { pendingSample = null; });
  }, 5000) : null;
  let response, mcpElapsedMs;
  const mcpStart = Date.now();
  try { response = await client.callTool({ name, arguments: args }, undefined, { timeout: timeoutMs, signal: controller.signal }); mcpElapsedMs = Date.now() - mcpStart; }
  catch (error) { throw diskError ?? networkError ?? error; }
  finally { if (monitor) clearInterval(monitor); if (networkMonitor) clearInterval(networkMonitor); if (sampleTimer) clearInterval(sampleTimer); if (pendingSample) await pendingSample; }
  const raw = JSON.stringify(response, null, 2) + '\n';
  await writeFile(join(directory, `${name}.json`), raw, { flag: 'wx' });
  if (networkGuard) await networkGuard.check();
  let status = null;
  try { status = JSON.parse(response.content.find(item => item.type === 'text').text).status ?? null; } catch { /* preserve unparseable output without interpreting it */ }
  return { tool: name, args, elapsed_ms: Date.now() - start, mcp_elapsed_ms: mcpElapsedMs, is_error: Boolean(response.isError), reported_status: status, awaiting_approval: responseNeedsApproval(response), sha256: createHash('sha256').update(raw).digest('hex'), resource_samples: { scope: 'running Docker containers labeled with MCP server PID; sampled at approximately 5-second intervals', samples, sample_errors: sampleErrors } };
}

export async function collect(client, repo, output, timeoutMs = 300000, execute = false, diskGuard, networkGuard, serverPid, approveDownloads = false) {
  checkedCommit(repo.root, repo.commit);
  const relation = relative(await realpath(repo.root), await realpath(output));
  if (!relation || (!relation.startsWith(`..${sep}`) && relation !== '..' && !isAbsolute(relation))) throw new Error('evidence must be outside the reviewed repository');
  const run = join(output, randomUUID());
  await mkdir(run, { recursive: false });
  const metadata = { state: 'in_progress', repository: repo.repository, root: repo.root, commit: repo.commit, started_utc: new Date().toISOString(), stages: [], assessment: 'inconclusive: discovery only' };
  await saveJson(join(run, 'run.json'), metadata);
  try {
    const requested = execute ? [...stages, 'cdas_build', 'cdas_test'] : stages;
    for (const name of requested) {
      const args = name === 'cdas_get_status' ? {} : { root: repo.root, ...(name === 'cdas_environment_plan' ? { action: 'test' } : {}) };
      if (name === 'cdas_build' || name === 'cdas_test') {
        args.authorize = true;
        if (approveDownloads) args.approve_download = true;
      }
      metadata.stages.push(await recordCall(client, run, name, args, timeoutMs, diskGuard, networkGuard, serverPid));
      await saveJson(join(run, 'run.json'), metadata);
      const last = metadata.stages.at(-1);
      if ((last.is_error && !(name === 'cdas_build' && executionStatuses.has(last.reported_status))) || last.awaiting_approval) break;
    }
    checkedCommit(repo.root, repo.commit);
    const received = metadata.stages.every(stage => !stage.is_error || (['cdas_build', 'cdas_test'].includes(stage.tool) && executionStatuses.has(stage.reported_status)));
    metadata.state = metadata.stages.some(stage => stage.awaiting_approval) ? 'awaiting_approval' : metadata.stages.length === requested.length && received ? (execute ? 'execution_responses_captured' : 'discovery_captured') : 'incomplete';
    if (execute) metadata.assessment = 'inconclusive: responses require independent outcome comparison';
  } catch (error) {
    metadata.state = 'incomplete';
    metadata.error = String(error);
  }
  metadata.ended_utc = new Date().toISOString();
  await saveJson(join(run, 'run.json'), metadata);
  return { run, ...metadata };
}

async function main() {
  const [manifestPath, output, indexString = '0', mode = 'preview', repeatString = '1', approvalFlag] = process.argv.slice(2);
  if (!manifestPath || !output || !isAbsolute(output) || !['preview', 'execute'].includes(mode) || (approvalFlag !== undefined && approvalFlag !== '--approve-downloads') || (approvalFlag && mode !== 'execute')) throw new Error('usage: node validation/harness.mjs MANIFEST ABSOLUTE_OUTPUT [INDEX|all] [preview|execute] [REPEATS] [--approve-downloads]');
  const approveDownloads = approvalFlag === '--approve-downloads';
  const manifest = JSON.parse((await readFile(manifestPath, 'utf8')).replace(/^\uFEFF/, ''));
  const selected = indexString === 'all' ? manifest.repositories : [manifest.repositories[Number(indexString)]];
  const repeats = Number(repeatString);
  const timeoutMs = Number(process.env.CDAS_VALIDATION_TIMEOUT_MS ?? 23400000);
  const maxGrowth = Number(process.env.CDAS_VALIDATION_MAX_DISK_BYTES ?? 150 * 1024 ** 3);
  const minFree = Number(process.env.CDAS_VALIDATION_MIN_FREE_BYTES ?? 1024 ** 3);
  const maxNetwork = Number(process.env.CDAS_VALIDATION_MAX_NETWORK_BYTES ?? 100 * 1024 ** 3);
  if (!selected.length || selected.some(repo => !repo) || !Number.isInteger(repeats) || repeats < 1 || repeats > 100 || !Number.isInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 86400000 || !Number.isSafeInteger(maxGrowth) || maxGrowth < 0 || !Number.isSafeInteger(minFree) || minFree < 0 || !Number.isSafeInteger(maxNetwork) || maxNetwork < 1) throw new Error('unknown repository or invalid limit');
  await mkdir(output, { recursive: true });
  const batchPath = join(output, `batch-${randomUUID()}.json`);
  const roots = [...new Set([parse(resolve(output)).root, ...(process.env.SystemDrive ? [`${process.env.SystemDrive}${sep}`] : [])])];
  const diskGuard = mode === 'execute' ? makeDiskGuard(roots, maxGrowth, minFree, join(output, 'disk-budget.json')) : undefined;
  const networkGuard = mode === 'execute' ? await makeNetworkGuard(maxNetwork, join(output, 'network-budget.json')) : undefined;
  const codeFiles = ['harness.mjs', 'metrics.mjs'];
  const codeSha256 = Object.fromEntries(await Promise.all(codeFiles.map(async name => [name, createHash('sha256').update(await readFile(new URL(name, import.meta.url))).digest('hex')])));
  const batch = { state: 'in_progress', mode, repeats, approve_downloads: approveDownloads, code_sha256: codeSha256, timeout_ms: timeoutMs, disk_roots: roots, max_disk_growth_bytes: maxGrowth, min_free_bytes: minFree, network: networkGuard?.state ?? null, started_utc: new Date().toISOString(), results: [] };
  const save = () => saveJson(batchPath, batch);
  await save();
  const client = new Client({ name: 'cdas-validation-preview', version: '0.1.0' });
  const transport = new StdioClientTransport({ command: process.execPath, args: [join(project, 'packages/mcp/dist/main.js')], env: Object.fromEntries(Object.entries(process.env).filter(([, v]) => v !== undefined)) });
  await client.connect(transport);
  try {
    outer: for (const repo of selected) for (let iteration = 1; iteration <= repeats; iteration++) {
      let result;
      try { result = await collect(client, repo, output, timeoutMs, mode === 'execute', diskGuard, networkGuard, transport.pid, approveDownloads); }
      catch (error) { result = { repository: repo.repository, state: 'incomplete', error: String(error) }; }
      batch.results.push({ iteration, ...result });
      await save();
      if (result.state === 'awaiting_approval') { batch.state = 'awaiting_approval'; break outer; }
    }
    if (batch.state !== 'awaiting_approval') batch.state = batch.results.every(r => ['discovery_captured', 'execution_responses_captured'].includes(r.state)) ? 'responses_captured' : 'incomplete';
    batch.ended_utc = new Date().toISOString();
    await save();
    console.log(JSON.stringify({ batch_path: batchPath, ...batch }, null, 2));
    if (batch.state !== 'responses_captured') process.exitCode = 1;
  }
  finally { await client.close(); }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main().catch(error => { console.error(error); process.exitCode = 1; });
