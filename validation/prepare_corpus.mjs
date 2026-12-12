// Acquire pinned public sources for inspection. Never executes repository code.
import { checkedSpawnAsync } from '@cdas/core';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, readdir, realpath, rename, writeFile } from 'node:fs/promises';
import { isAbsolute, join, parse, relative, resolve, sep } from 'node:path';
import { checkedCommit, makeDiskGuard, makeNetworkGuard } from './harness.mjs';

async function save(path, value) {
  const temporary = `${path}.${randomUUID()}.tmp`;
  await writeFile(temporary, JSON.stringify(value, null, 2) + '\n', { flag: 'wx' });
  await rename(temporary, path);
}

async function command(args, cwd, env, disk, network) {
  const abort = new AbortController();
  let guardFailure, busy = false;
  disk(); await network.check();
  const timer = setInterval(async () => {
    if (busy) return;
    busy = true;
    try { disk(); await network.check(); } catch (error) { guardFailure = String(error); abort.abort(); }
    finally { busy = false; }
  }, 5000);
  try {
    const started = Date.now();
    const result = await checkedSpawnAsync('validation.git', 'corpus acquisition', 'git', args, { cwd, env, timeout: 600000, maxOutputBytes: 4 * 1024 * 1024, signal: abort.signal, windowsHide: true });
    return { args, elapsed_ms: Date.now() - started, ...result, guard_failure: guardFailure ?? null };
  } finally { clearInterval(timer); }
}

async function main() {
  const [candidatePath, destination, selection = 'all'] = process.argv.slice(2);
  if (!candidatePath || !destination || !isAbsolute(destination)) throw new Error('usage: node validation/prepare_corpus.mjs CANDIDATES ABSOLUTE_OUTPUT [INDEX|all]');
  const candidates = JSON.parse((await readFile(candidatePath, 'utf8')).replace(/^\uFEFF/, '')).repositories.filter(r => r.commit);
  const selected = selection === 'all' ? candidates : [candidates[Number(selection)]];
  if (!selected.length || selected.some(r => !r)) throw new Error('invalid candidate selection');
  const output = resolve(destination);
  await mkdir(output, { recursive: true });
  const gitConfig = join(output, 'empty-git-config');
  try { await writeFile(gitConfig, '', { flag: 'wx' }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  const disabledHooks = join(output, 'disabled-hooks');
  await mkdir(disabledHooks, { recursive: true });
  const roots = [...new Set([parse(output).root, ...(process.env.SystemDrive ? [`${process.env.SystemDrive}\\`] : [])])];
  const maxDisk = Number(process.env.CDAS_VALIDATION_MAX_DISK_BYTES ?? 150 * 1024 ** 3);
  const minFree = Number(process.env.CDAS_VALIDATION_MIN_FREE_BYTES ?? 1024 ** 3);
  const maxNetwork = Number(process.env.CDAS_VALIDATION_MAX_NETWORK_BYTES ?? 100 * 1024 ** 3);
  if (![maxDisk, minFree, maxNetwork].every(Number.isSafeInteger) || maxDisk < 0 || minFree < 0 || maxNetwork < 1) throw new Error('invalid resource limits');
  const disk = makeDiskGuard(roots, maxDisk, minFree, join(output, 'disk-budget.json'));
  disk();
  const network = await makeNetworkGuard(maxNetwork, join(output, 'network-budget.json'));
  const env = Object.fromEntries(['PATH', 'Path', 'SystemRoot', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'TEMP', 'TMP', 'TMPDIR', 'CDAS_TEMP_DIR'].filter(k => process.env[k] !== undefined).map(k => [k, process.env[k]]));
  Object.assign(env, { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: gitConfig, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1', GIT_ATTR_NOSYSTEM: '1' });
  const batchPath = join(output, `acquisition-${randomUUID()}.json`);
  const codeFiles = ['prepare_corpus.mjs', 'harness.mjs'];
  const codeSha256 = Object.fromEntries(await Promise.all(codeFiles.map(async name => [name, createHash('sha256').update(await readFile(new URL(name, import.meta.url))).digest('hex')])));
  const batch = { state: 'in_progress', started_utc: new Date().toISOString(), code_sha256: codeSha256, results: [], network: network.state };
  await save(batchPath, batch);
  const prior = [];
  for (const filename of await readdir(output)) {
    if (!/^acquisition-[a-f0-9-]+\.json$/.test(filename) || join(output, filename) === batchPath) continue;
    try { prior.push(...JSON.parse(await readFile(join(output, filename), 'utf8')).results.filter(row => row.status === 'acquired' || (row.status === 'incomplete' && row.commands?.at(-1)?.code === 'ENOBUFS' && row.commands.at(-1).args?.join(' ') === 'ls-files --stage'))); }
    catch { /* damaged or interrupted prior records are never considered successful */ }
  }
  for (const candidate of selected) {
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(candidate.repository) || !/^[0-9a-f]{40}$/.test(candidate.commit) || candidate.url !== `https://github.com/${candidate.repository}.git`) throw new Error('invalid candidate URL or commit');
    const previous = prior.find(row => row.repository === candidate.repository && row.commit === candidate.commit);
    if (previous) {
      try {
        const rel = relative(await realpath(output), await realpath(previous.root));
        if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) throw new Error('prior checkout outside corpus');
        checkedCommit(previous.root, candidate.commit);
        batch.results.push({ repository: candidate.repository, commit: candidate.commit, root: previous.root, status: 'acquired', reused: true, recovered_from_incomplete: previous.status === 'incomplete', gitlinks_verified: true, provenance: 'prior acquisition record; checkout reverified' });
        await save(batchPath, batch);
        continue;
      } catch { /* retain prior record and create a separately recorded attempt */ }
    }
    const repoRoot = join(output, `${candidate.repository.replace('/', '__')}--${randomUUID()}`);
    const record = { repository: candidate.repository, commit: candidate.commit, root: repoRoot, status: 'in_progress', commands: [] };
    batch.results.push(record); await save(batchPath, batch);
    try {
      disk(); await network.check();
      await mkdir(repoRoot);
      for (const args of [['init', '-q'], ['-c', 'credential.helper=', '-c', 'http.sslBackend=schannel', 'fetch', '--depth=1', '--no-tags', candidate.url, candidate.commit], ['-c', 'core.longpaths=true', '-c', `core.hooksPath=${disabledHooks}`, 'checkout', '--detach', 'FETCH_HEAD']]) {
        const result = await command(args, repoRoot, env, disk, network);
        record.commands.push(result); await save(batchPath, batch);
        if (!result.ok) throw new Error(result.guard_failure ?? (result.termination === 'unverified' ? 'termination unverified' : result.explanation || `git exited ${result.status}`));
        disk(); await network.check();
      }
      checkedCommit(repoRoot, candidate.commit);
      record.gitlinks_verified = true;
      record.status = 'acquired';
    } catch (error) {
      record.status = 'incomplete'; record.error = String(error);
      if (/disk limit|network limit|network counter|interface counters|termination.*unverified/i.test(record.error)) { batch.state = 'resource_blocked'; await save(batchPath, batch); break; }
    }
    await save(batchPath, batch);
  }
  if (batch.state === 'in_progress') batch.state = batch.results.every(r => r.status === 'acquired') && batch.results.length === selected.length ? 'acquired' : 'incomplete';
  batch.ended_utc = new Date().toISOString();
  await save(batchPath, batch);
  console.log(JSON.stringify({ batch_path: batchPath, state: batch.state, acquired: batch.results.filter(r => r.status === 'acquired').length, attempted: batch.results.length }, null, 2));
  if (batch.state !== 'acquired') process.exitCode = 1;
}

main().catch(error => { console.error(error); process.exitCode = 1; });
