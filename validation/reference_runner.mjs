// Run one independently specified native command in an offline, non-root container.
// This is preliminary: dependency acquisition is intentionally not automated.
import { checkedSpawnAsync } from '@cdas/core';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, realpath, rename, writeFile } from 'node:fs/promises';
import { isAbsolute, join, parse, relative, resolve, sep } from 'node:path';
import { checkedCommit, makeDiskGuard, makeNetworkGuard } from './harness.mjs';
import { dockerStatsSample } from './metrics.mjs';
import { referenceFetchArgs } from './reference_git.mjs';

async function save(path, value) {
  const temporary = `${path}.${randomUUID()}.tmp`;
  await writeFile(temporary, JSON.stringify(value, null, 2) + '\n', { flag: 'wx' });
  await rename(temporary, path);
}

async function monitored(program, args, options, disk, network) {
  disk(); await network.check();
  const abort = new AbortController();
  let reason, sampling = false;
  const timer = setInterval(async () => {
    if (sampling) return;
    sampling = true;
    try { disk(); await network.check(); } catch (error) { reason = String(error); abort.abort(); }
    finally { sampling = false; }
  }, 5000);
  try {
    const start = Date.now();
    const result = await checkedSpawnAsync('validation.reference', 'isolated reference', program, args, { ...options, signal: abort.signal, maxOutputBytes: 16 * 1024 * 1024, windowsHide: true });
    return { program, args, elapsed_ms: Date.now() - start, ...result, guard_failure: reason ?? null };
  } finally { clearInterval(timer); }
}

async function main() {
  const [jobPath, output, budget] = process.argv.slice(2);
  if (!jobPath || !isAbsolute(output ?? '') || !isAbsolute(budget ?? '')) throw new Error('usage: node validation/reference_runner.mjs JOB ABSOLUTE_OUTPUT ABSOLUTE_BUDGET_ROOT');
  const job = JSON.parse((await readFile(jobPath, 'utf8')).replace(/^\uFEFF/, ''));
  if (!isAbsolute(job.root ?? '') || !/^[a-f0-9]{40}$/.test(job.commit ?? '') || !/^sha256:[a-f0-9]{64}$/.test(job.image_id ?? '') || !Array.isArray(job.argv) || !job.argv.length || job.argv.some(arg => typeof arg !== 'string' || /[\0\r\n]/.test(arg)) || !Number.isInteger(job.timeout_ms) || job.timeout_ms < 1000 || job.timeout_ms > 3600000) throw new Error('invalid reference job');
  const out = resolve(output), budgetRoot = resolve(budget);
  for (const path of [out, budgetRoot]) {
    const lexical = relative(resolve(job.root), path);
    if (!lexical || (!lexical.startsWith(`..${sep}`) && lexical !== '..' && !isAbsolute(lexical))) throw new Error('reference output and budget must be outside source checkout');
  }
  if (out.includes(',')) throw new Error('Docker bind source cannot contain commas');
  checkedCommit(job.root, job.commit);
  await mkdir(out, { recursive: true }); await mkdir(budgetRoot, { recursive: true });
  for (const path of [out, budgetRoot]) {
    const relation = relative(await realpath(job.root), await realpath(path));
    if (!relation || (!relation.startsWith(`..${sep}`) && relation !== '..' && !isAbsolute(relation))) throw new Error('reference output and budget must be outside source checkout');
  }
  const roots = [...new Set([parse(out).root, ...(process.env.SystemDrive ? [`${process.env.SystemDrive}\\`] : [])])];
  const disk = makeDiskGuard(roots, Number(process.env.CDAS_VALIDATION_MAX_DISK_BYTES ?? 150 * 1024 ** 3), Number(process.env.CDAS_VALIDATION_MIN_FREE_BYTES ?? 1024 ** 3), join(budgetRoot, 'disk-budget.json'));
  disk();
  const network = await makeNetworkGuard(Number(process.env.CDAS_VALIDATION_MAX_NETWORK_BYTES ?? 100 * 1024 ** 3), join(budgetRoot, 'network-budget.json'));
  const id = randomUUID();
  const run = join(out, id), workspace = join(run, 'workspace'), config = join(run, 'gitconfig'), hooks = join(run, 'disabled-hooks');
  await mkdir(run); await mkdir(workspace); await mkdir(hooks); await writeFile(config, '');
  const env = Object.fromEntries(['PATH', 'Path', 'SystemRoot', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'TEMP', 'TMP', 'TMPDIR', 'CDAS_TEMP_DIR'].filter(k => process.env[k] !== undefined).map(k => [k, process.env[k]]));
  Object.assign(env, { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: config, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1', GIT_ATTR_NOSYSTEM: '1' });
  const codeFiles = ['reference_runner.mjs', 'metrics.mjs', 'harness.mjs'];
  const codeSha256 = Object.fromEntries(await Promise.all(codeFiles.map(async name => [name, createHash('sha256').update(await readFile(new URL(name, import.meta.url))).digest('hex')])));
  const record = { state: 'in_progress', job, source_verified: true, code_sha256: codeSha256, started_utc: new Date().toISOString(), commands: [] };
  const recordPath = join(run, 'reference.json');
  await save(recordPath, record);
  const add = async result => { record.commands.push(result); await save(recordPath, record); if (!result.ok) throw new Error(result.guard_failure ?? result.explanation ?? 'command failed'); };
  try {
    for (const args of [['init', '-q'], referenceFetchArgs(job.root, job.commit), ['-c', 'core.longpaths=true', '-c', `core.hooksPath=${hooks}`, 'checkout', 'FETCH_HEAD']]) await add(await monitored('git', args, { cwd: workspace, env, timeout: 600000 }, disk, network));
    checkedCommit(workspace, job.commit);
    const inspect = await monitored('docker', ['image', 'inspect', '--format', '{{.Id}}', job.image_id], { env, timeout: 60000 }, disk, network);
    await add(inspect);
    if (inspect.stdout.trim() !== job.image_id) throw new Error('image identity mismatch');
    const container = `cdas-validation-ref-${id}`;
    const args = ['run', '--rm', '--pull=never', '--name', container, '--label', `cdas.validation=${id}`, '--network', 'none', '--read-only', '--user', '65534:65534', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '256', '--memory', '1g', '--cpus', '1', '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m', '--env', 'HOME=/tmp', '--mount', `type=bind,src=${workspace},dst=/work`, '--workdir', '/work', '--entrypoint', job.argv[0], job.image_id, ...job.argv.slice(1)];
    const samples = [];
    let pending = null;
    const sampler = setInterval(() => {
      if (pending || samples.length >= 10000) return;
      pending = checkedSpawnAsync('validation.metrics', 'reference container sample', 'docker', ['stats', '--no-stream', '--format', '{{json .}}', container], { env, timeout: 15000, maxOutputBytes: 10000 }).then(sample => {
        if (sample.ok) { try { samples.push(dockerStatsSample(sample.stdout)); } catch { /* unavailable sample is not a zero */ } }
      }).finally(() => { pending = null; });
    }, 5000);
    let result;
    try { result = await monitored('docker', args, { env, timeout: job.timeout_ms }, disk, network); }
    finally { clearInterval(sampler); if (pending) await pending; }
    const cpu = samples.map(sample => sample.cpu_percent).filter(Number.isFinite);
    const memory = samples.map(sample => sample.memory_bytes).filter(Number.isFinite);
    record.resource_samples = { method: 'docker stats, approximately every 5 seconds; sampled maxima are lower bounds', samples, sampled_max_cpu_percent: cpu.length ? Math.max(...cpu) : null, sampled_max_memory_bytes: memory.length ? Math.max(...memory) : null };
    record.commands.push(result); await save(recordPath, record);
    // A killed Docker CLI does not prove the daemon stopped its container. Check and stop only our unique label.
    const listing = await checkedSpawnAsync('validation.cleanup', 'reference container check', 'docker', ['ps', '-a', '--filter', `label=cdas.validation=${id}`, '--format', '{{.ID}}'], { env, timeout: 60000, maxOutputBytes: 10000 });
    record.cleanup_check = listing;
    if (!listing.ok) record.cleanup = 'unverified';
    else if (!listing.stdout.trim()) record.cleanup = 'absent';
    else {
      const ids = listing.stdout.trim().split(/\s+/);
      if (ids.length !== 1 || !/^[a-f0-9]{12,64}$/.test(ids[0])) record.cleanup = 'unverified';
      else {
        record.cleanup_stop = await checkedSpawnAsync('validation.cleanup', 'stop owned reference container', 'docker', ['stop', '--timeout', '3', ids[0]], { env, timeout: 60000, maxOutputBytes: 10000 });
        record.cleanup_verify = [];
        record.cleanup = 'unverified';
        for (let attempt = 0; attempt < 10; attempt++) {
          const after = await checkedSpawnAsync('validation.cleanup', 'verify owned reference container absent', 'docker', ['ps', '-a', '--filter', `label=cdas.validation=${id}`, '--format', '{{.ID}}'], { env, timeout: 60000, maxOutputBytes: 10000 });
          record.cleanup_verify.push(after);
          if (after.ok && !after.stdout.trim()) { record.cleanup = 'absent'; break; }
          if (!after.ok) break;
          await new Promise(resolve => setTimeout(resolve, 500));
        }
      }
    }
    record.state = result.timedOut || result.guard_failure || result.code || result.status === null || [125, 126, 127].includes(result.status) || record.cleanup !== 'absent' ? 'incomplete' : 'native_command_observed';
    record.native_exit_code = result.status;
    record.assessment = 'unclassified: native exit alone does not establish build or test success';
  } catch (error) { record.state = 'incomplete'; record.error = String(error); }
  record.ended_utc = new Date().toISOString();
  await save(recordPath, record);
  console.log(JSON.stringify({ path: recordPath, state: record.state, native_exit_code: record.native_exit_code ?? null, cleanup: record.cleanup ?? 'not_started' }, null, 2));
  if (record.state !== 'native_command_observed') process.exitCode = 1;
}

main().catch(error => { console.error(error); process.exitCode = 1; });
