import { lstatSync, readdirSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { sha256Hex, hashJson, noopLogger, type Logger, logSwallowed } from "@cdas/core";
import { discoverDocker, dockerActionIdleVerifier, dockerExec, dockerStream, sameExecutable, type DockerCli } from "./docker.js";
import { imageInterpreter, isBuilderImage, pythonImageFor } from "./python-images.js";
import { treeDigest } from "./tree-digest.js";
import { getApprovedEnvironmentExecution } from "./env-approval.js";
import { dockerReadiness, type DockerState } from "./docker-capability.js";
import { recordNotTested, type NotTestedReason } from "./not-tested.js";
import { DockerActionUnverified, withCompanionDockerLease, withDockerAction, withDockerCleanup } from "./docker-queue.js";

/**
 * Docker sandbox backend (Stage 8a). Fail closed: if the daemon, the digest-pinned image, or any limit cannot be
 * verified by an in-container probe, nothing runs and the result is SANDBOX_UNAVAILABLE. There is no host fallback.
 *
 * Limits applied to every run: no network, read-only root, workspace read-only by default (Stage 15 may write only to an
 * approval-bound isolated workspace), tmpfs scratch,
 * non-root user, all capabilities dropped, no-new-privileges, pids/memory/cpu caps, hard wall-clock timeout,
 * output cap. After every run the container is removed and removal is verified.
 */

export const SANDBOX_UNAVAILABLE = "SANDBOX_UNAVAILABLE";

export interface SandboxConfig {
  /** Must be `name@sha256:<64 hex>`. Tags are refused: the image is bound by content digest. */
  image: string;
  memory_mb: number;
  cpus: number;
  pids: number;
  tmpfs_mb: number;
  user: string;
  network: "none";
  dockerBin?: string;
}

export const DEFAULT_SANDBOX: Omit<SandboxConfig, "image"> = { memory_mb: 512, cpus: 1, pids: 128, tmpfs_mb: 64, user: "1000:1000", network: "none" };
/** Hard CDAS ceilings shared with the repository sandbox policy and Stage 15's resource estimator. */
export const SANDBOX_CEILINGS = { memory_mb: 4096, cpus: 4, pids: 1024, tmpfs_mb: 256 } as const;

const DIGEST_REF = /^[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$/;

export interface ProbeCheck { name: string; ok: boolean; detail: string }
export interface ProbeResult {
  available: boolean;
  image: string;
  checks: ProbeCheck[];
  reasons: string[];
  /** Set when Docker itself could not be used: AVAILABLE/UNAVAILABLE/CHECK_ERROR from the capability check. */
  docker_state?: DockerState;
  /** Set with docker_state when the tests/steps that need Docker did not run: the one identifiable reason. */
  not_tested?: NotTestedReason;
}

/** In-container self-test, JSON on stdout. No network access is attempted outside the container's own namespace. */
const NODE_PROBE_SCRIPT = `
const fs=require('fs'),net=require('net');
const out={};
const rd=(p)=>{try{return fs.readFileSync(p,'utf8').trim()}catch(e){ return null}};
out.uid=process.getuid();
out.nonewprivs=(rd('/proc/self/status')||'').split('\\n').find(l=>l.startsWith('NoNewPrivs'))||null;
out.capeff=(rd('/proc/self/status')||'').split('\\n').find(l=>l.startsWith('CapEff'))||null;
out.memmax=rd('/sys/fs/cgroup/memory.max');
out.pidsmax=rd('/sys/fs/cgroup/pids.max');
try{fs.writeFileSync('/work/.probe','x');out.workwrite=true}catch(e){ out.workwrite=false}
try{fs.writeFileSync('/probe-root','x');out.rootwrite=true}catch(e){ out.rootwrite=false}
try{fs.writeFileSync('/tmp/probe','x');out.tmpwrite=true}catch(e){ out.tmpwrite=false}
out.ifaces=Object.keys(require('os').networkInterfaces()).filter(n=>n!=='lo');
const s=net.connect({host:'1.1.1.1',port:53,timeout:1500});
const done=(r)=>{out.netconnect=r;console.log(JSON.stringify(out));process.exit(0)};
s.on('connect',()=>done('CONNECTED'));s.on('error',(e)=>done('FAILED:'+e.code));s.on('timeout',()=>done('FAILED:TIMEOUT'));
`;

/** The same self-test for the Python images (no Node there), plus the interpreter and glibc versions actually present. */
const PYTHON_PROBE_SCRIPT = `
import json, os, platform, socket
o = {}
def rd(p):
    try:
        with open(p) as f: return f.read().strip()
    except Exception: return None
def wr(p):
    try:
        with open(p, 'w') as f: f.write('x')
        return True
    except Exception: return False
st = (rd('/proc/self/status') or '').splitlines()
o['uid'] = os.getuid()
o['nonewprivs'] = next((l for l in st if l.startswith('NoNewPrivs')), None)
o['capeff'] = next((l for l in st if l.startswith('CapEff')), None)
o['memmax'] = rd('/sys/fs/cgroup/memory.max')
o['pidsmax'] = rd('/sys/fs/cgroup/pids.max')
o['workwrite'] = wr('/work/.probe')
o['rootwrite'] = wr('/probe-root')
o['tmpwrite'] = wr('/tmp/probe')
o['ifaces'] = [n for _, n in socket.if_nameindex() if n != 'lo']
o['python'] = platform.python_version()
o['glibc'] = os.confstr('CS_GNU_LIBC_VERSION')
try:
    socket.create_connection(('1.1.1.1', 53), timeout=1.5).close()
    o['netconnect'] = 'CONNECTED'
except OSError as e:
    o['netconnect'] = 'FAILED:' + type(e).__name__
print(json.dumps(o))
`;

/** Checks the requested host binds from inside a disposable container with the exact workload uid/gid. */
function mountAccessScript(targets: readonly { path: string; writable: boolean }[]): string {
  const encoded = JSON.stringify(targets);
  return `import json, os, sys\nitems=json.loads(${JSON.stringify(encoded)})\nout=[]\ndef first_file(root):\n  for base, dirs, files in os.walk(root):\n    dirs.sort(); files.sort()\n    if files: return os.path.join(base, files[0])\n  return None\nfor item in items:\n  p=item['path']; ok=False; detail=''\n  try:\n    if not os.path.isdir(p): raise OSError('not a directory')\n    os.listdir(p)\n    f=first_file(p)\n    if f:\n      with open(f,'rb') as stream: stream.read(1)\n    if item['writable']:\n      probe=os.path.join(p,'.cdas-access-probe-'+str(os.getpid()))\n      with open(probe,'xb') as stream: stream.write(b'x')\n      os.unlink(probe)\n    ok=True; detail='directory listing'+('; representative file read' if f else '')+('; create/remove' if item['writable'] else '')\n  except Exception as e: detail=type(e).__name__+': '+str(e)\n  out.append({'path':p,'ok':ok,'detail':detail})\nprint(json.dumps(out))\nsys.exit(0 if all(x['ok'] for x in out) else 3)`;
}

function nodeMountAccessScript(targets: readonly { path: string; writable: boolean }[]): string {
  return `const fs=require('fs'),path=require('path');const items=${JSON.stringify(targets)};const out=[];function firstFile(root){const stack=[root];while(stack.length){const d=stack.pop();const names=fs.readdirSync(d).sort();for(const n of names){const p=path.join(d,n),s=fs.lstatSync(p);if(s.isDirectory())stack.push(p);else if(s.isFile())return p;}}return null;}for(const i of items){let ok=false,detail='';try{if(!fs.statSync(i.path).isDirectory())throw Error('not a directory');fs.readdirSync(i.path);const f=firstFile(i.path);if(f){const fd=fs.openSync(f,'r');fs.closeSync(fd);}if(i.writable){const p=path.join(i.path,'.cdas-access-probe-'+process.pid);const fd=fs.openSync(p,'wx');fs.writeSync(fd,'x');fs.closeSync(fd);fs.unlinkSync(p);}ok=true;detail='directory listing'+(f?'; representative file read':'')+(i.writable?'; create/remove':'');}catch(e){detail=(e.name||'Error')+': '+e.message;}out.push({path:i.path,ok,detail});}console.log(JSON.stringify(out));process.exit(out.every(x=>x.ok)?0:3);`;
}

/** The only container a sandbox may share a network namespace with: a CDAS DB companion that itself runs with `--network none`. */
const SHARED_NETNS_NAME = /^cdas-db-companion-[0-9]+-[0-9a-z]+$/;

function limitArgs(c: SandboxConfig, name: string, runLabel: string, shareNetworkWith: string | null = null): string[] {
  if (shareNetworkWith !== null && !SHARED_NETNS_NAME.test(shareNetworkWith)) throw new Error(`refusing to share a network namespace with ${JSON.stringify(shareNetworkWith)}`);
  return ["--rm", "--name", name, "--label", `cdas.run=${runLabel}`, "--label", `cdas.owner_pid=${process.pid}`, "--pull", "never", "--network", shareNetworkWith === null ? c.network : `container:${shareNetworkWith}`,
    "--read-only", "--tmpfs", `/tmp:rw,noexec,nosuid,size=${c.tmpfs_mb}m`, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--pids-limit", String(c.pids), "--memory", `${c.memory_mb}m`, "--memory-swap", `${c.memory_mb}m`, "--cpus", String(c.cpus), "--user", c.user];
}

/** Creating a container is a control-plane request; it is awaited (never killed mid-request, which would let the daemon create it late). */
const CREATE_TIMEOUT_MS = 300_000;

/**
 * Remove a container by name and verify it is gone. Verification needs TWO consecutive clean observations, so a create request
 * that the daemon is still finishing (a killed or timed-out CLI under load) is not mistaken for "never existed".
 */
export function removeVerified(cli: DockerCli, name: string): Promise<boolean> {
  // Hold the lease through removal and its read-only verification. If the
  // removal CLI times out, a second leased action would wait on this owner.
  return withDockerAction(() => withDockerCleanup(async () => {
    let clean = 0;
    let unverified: DockerActionUnverified | undefined;
    for (let attempt = 0; attempt < CLEANUP_ATTEMPTS * 2 && clean < 2; attempt++) {
      if (attempt > 0) await new Promise(resolve => setTimeout(resolve, CLEANUP_RETRY_MS));
      if (!unverified && clean === 0) {
        try { await dockerExec(cli, ["rm", "-f", name], 15_000); }
        catch (error) {
          if (!(error instanceof DockerActionUnverified)) throw error;
          unverified = error;
        }
      }
      const left = await dockerExec(cli, ["ps", "-a", "--filter", `name=^${name}$`, "--format", "{{.ID}}"], 15_000);
      clean = left.ok && left.stdout.trim() === "" ? clean + 1 : 0;
    }
    if (clean < 2 && unverified) throw unverified;
    return clean >= 2;
  }), undefined, dockerActionIdleVerifier(cli));
}

const firstLine = (t: string): string => (t.split(/\r?\n/)[0] ?? "").trim();

function sameHostPath(actual: unknown, expected: string): boolean {
  if (typeof actual !== "string") return false;
  const a = resolve(actual).replace(/\\/g, "/");
  const b = resolve(expected).replace(/\\/g, "/");
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

let nonce = 0;
export const containerName = (): string => `cdas-${process.pid}-${process.hrtime.bigint().toString(36)}-${(nonce++).toString(36)}`;

export function validateConfig(c: SandboxConfig, environmentPermit?: object): string[] {
  const r: string[] = [];
  const environment = environmentPermit ? getApprovedEnvironmentExecution(environmentPermit) : null;
  const environmentImage = !!environment && c.image === environment.image && /^cdas-env:[0-9a-f]{64}$/.test(c.image);
  if (!DIGEST_REF.test(c.image) && !environmentImage) r.push(`image must be pinned by digest (name@sha256:<64 hex>) or use a verified Stage 15 permit, got ${JSON.stringify(c.image)}`);
  if (environmentImage) {
    const over = (Object.keys(SANDBOX_CEILINGS) as (keyof typeof SANDBOX_CEILINGS)[]).filter((k) => c[k] > SANDBOX_CEILINGS[k]);
    if (over.length) r.push(over.map((k) => `${k}=${c[k]} exceeds the central CDAS ceiling ${SANDBOX_CEILINGS[k]}`).join("; "));
  }
  if (c.network !== "none") r.push("network must be 'none' in Stage 8a");
  if (!(c.memory_mb >= 32 && c.memory_mb <= 8192)) r.push("memory_mb out of range 32..8192");
  if (!(c.cpus > 0 && c.cpus <= 8)) r.push("cpus out of range (0,8]");
  if (!(Number.isInteger(c.pids) && c.pids >= 8 && c.pids <= 4096)) r.push("pids out of range 8..4096");
  if (!/^[0-9]+:[0-9]+$/.test(c.user) || c.user.startsWith("0:") || c.user === "0") r.push("user must be a non-root uid:gid");
  return r;
}

const probeCache = new Map<string, ProbeResult>();

/** Verify the daemon, image and enforced limits. Cached per configuration within the process. */
export async function probeSandbox(c: SandboxConfig, cli: DockerCli = discoverDocker(c.dockerBin), environmentPermit?: object, logger: Logger = noopLogger): Promise<ProbeResult> {
  const environment = environmentPermit ? getApprovedEnvironmentExecution(environmentPermit) : null;
  const bad = validateConfig(c, environmentPermit);
  const base: ProbeResult = { available: false, image: c.image, checks: [], reasons: [] };
  if (bad.length) return { ...base, reasons: bad.map((b) => `${SANDBOX_UNAVAILABLE}: invalid configuration: ${b}`) };
  if (environmentPermit && (!environment || c.image !== environment.image)) return { ...base, reasons: [`${SANDBOX_UNAVAILABLE}: Stage 15 execution permit does not authorize this immutable environment image`] };
  const key = hashJson({ c, bin: cli.bin, environment: environment ? { recipe_hash: environment.recipe_hash, image_digest: environment.image_digest } : null });
  const hit = probeCache.get(key);
  if (hit) return hit;
  const fail = (reason: string, checks: ProbeCheck[] = []): ProbeResult => {
    logger.event("runner.sandbox.probe_failed", { image: c.image, reason }, "WARN");
    return { ...base, checks, reasons: [`${SANDBOX_UNAVAILABLE}: ${reason}`] };
  };

  // Capability first (no docker command is started to find out), then readiness (one shared 300 s deadline for the whole process).
  const ready = await dockerReadiness(cli);
  // Only the program CDAS itself discovered produces a centralized NOT_TESTED record. A program a caller supplied on purpose (the tests that prove
  // a dead docker fails closed) still gets the correct unavailable result below, but is not reported as an untested file.
  const own = sameExecutable(cli.bin, discoverDocker().bin);
  if (ready.state === "UNAVAILABLE") {
    if (own) recordNotTested({ reason: "DOCKER_UNAVAILABLE", detail: ready.reason });
    logger.event("runner.sandbox.docker_unavailable", { reason: ready.reason }, "WARN");
    return { ...base, reasons: [`${SANDBOX_UNAVAILABLE}: ${ready.reason}`], docker_state: "UNAVAILABLE", not_tested: "DOCKER_UNAVAILABLE" };
  }
  if (ready.state === "CHECK_ERROR") {
    if (own) recordNotTested({ reason: "DOCKER_CHECK_ERROR", detail: ready.reason });
    logger.event("runner.sandbox.docker_check_error", { reason: ready.reason }, "ERROR");
    return { ...base, reasons: [`${SANDBOX_UNAVAILABLE}: NOT_PERFORMED: could not decide whether Docker is present: ${ready.reason}`], docker_state: "CHECK_ERROR", not_tested: "DOCKER_CHECK_ERROR" };
  }
  if (ready.ready !== true) {
    if (own) recordNotTested({ reason: "DOCKER_NOT_READY", detail: ready.reason });
    return { ...fail(ready.reason), docker_state: "AVAILABLE", not_tested: "DOCKER_NOT_READY" };
  }
  // Docker Desktop sometimes answers a successful inspect with empty output while it is busy; ask again before deciding.
  let img = await dockerExec(cli, ["image", "inspect", c.image, "--format", "{{.Os}}/{{.Architecture}}"], 20_000);
  for (let attempt = 1; attempt < INSPECT_ATTEMPTS && img.ok && img.stdout.trim() === ""; attempt++) {
    await new Promise((r) => setTimeout(r, CLEANUP_RETRY_MS * attempt));
    img = await dockerExec(cli, ["image", "inspect", c.image, "--format", "{{.Os}}/{{.Architecture}}"], 20_000);
  }
  if (img.ok && img.stdout.trim() === "") return fail(`docker returned no platform for image ${c.image} after ${INSPECT_ATTEMPTS} attempts`);
  if (!img.ok) return fail(`image ${c.image} is not present locally (pulls are disabled at run time)`);
  if (!img.stdout.trim().startsWith("linux/")) return fail(`image is ${img.stdout.trim()}, expected linux`);
  if (environment) {
    const identity = await dockerExec(cli, ["image", "inspect", c.image, "--format", "{{.Id}}"], 20_000);
    if (!identity.ok || identity.stdout.trim() !== environment.image_digest) return fail(`approved environment tag does not resolve to the approved immutable image ${environment.image_digest}`);
  }

  if (environment?.interpreter === "windows") return fail("a Windows execution permit cannot run in the Linux sandbox");
  const interpreter = environment?.interpreter ?? imageInterpreter(c.image);
  if (interpreter === null) return fail(`image ${c.image} provides no interpreter CDAS knows how to probe; only approved node and python images run`);
  const py = pythonImageFor(environment?.base_image ?? c.image);
  const name = containerName();
  // create (awaited: the container exists by this name once it returns) then start: a kill/remove by name is never racing creation.
  const probeArgv = interpreter === "python" ? ["python3", c.image, "-I", "-S", "-c", PYTHON_PROBE_SCRIPT] : ["node", c.image, "-e", NODE_PROBE_SCRIPT];
  const made = await dockerExec(cli, ["create", ...limitArgs(c, name, "probe"), "--entrypoint", ...probeArgv], CREATE_TIMEOUT_MS);
  const run = made.ok ? await dockerExec(cli, ["start", "-a", name], 60_000) : made;
  const gone = await removeVerified(cli, name);
  if (!gone) return fail("probe container could not be removed");
  if (!run.ok) return fail(`probe container failed: ${run.stderr.split(/\r?\n/)[0] || `exit ${run.code}`}`);
  let o: Record<string, unknown>;
  try { o = JSON.parse(run.stdout.trim().split(/\r?\n/).pop() ?? "") as Record<string, unknown>; } catch (e) { logSwallowed("sandbox.fail_failed", e, {}, "INFO"); return fail("probe output not parseable"); }

  const expectMem = String(c.memory_mb * 1024 * 1024);
  const checks: ProbeCheck[] = [
    { name: "non-root", ok: typeof o.uid === "number" && o.uid !== 0, detail: `uid=${String(o.uid)}` },
    { name: "no-new-privileges", ok: typeof o.nonewprivs === "string" && /1$/.test(o.nonewprivs), detail: String(o.nonewprivs) },
    { name: "capabilities-dropped", ok: typeof o.capeff === "string" && /0{16}$/.test(o.capeff), detail: String(o.capeff) },
    { name: "memory-limit", ok: o.memmax === expectMem, detail: `memory.max=${String(o.memmax)} expected ${expectMem}` },
    { name: "pids-limit", ok: o.pidsmax === String(c.pids), detail: `pids.max=${String(o.pidsmax)} expected ${c.pids}` },
    { name: "root-read-only", ok: o.rootwrite === false, detail: `rootwrite=${String(o.rootwrite)}` },
    { name: "network-isolated", ok: Array.isArray(o.ifaces) && o.ifaces.length === 0 && typeof o.netconnect === "string" && o.netconnect.startsWith("FAILED"),
      detail: `interfaces=${JSON.stringify(o.ifaces)} connect=${String(o.netconnect)}` },
    { name: "tmpfs-writable", ok: o.tmpwrite === true, detail: `tmpwrite=${String(o.tmpwrite)}` },
  ];
  if (py !== undefined) {
    const glibc = `glibc ${py.glibc.join(".")}`;
    checks.push(
      { name: "python-version", ok: o.python === py.python, detail: `python=${String(o.python)} expected ${py.python}` },
      { name: "glibc-version", ok: o.glibc === glibc, detail: `${String(o.glibc)} expected ${glibc}` },
    );
  }
  const failed = checks.filter((k) => !k.ok);
  if (failed.length) logger.event("runner.sandbox.probe_checks_failed", { image: c.image, checks: failed.map((k) => k.name).join(",") }, "WARN");
  const res: ProbeResult = failed.length
    ? { ...base, checks, reasons: failed.map((k) => `${SANDBOX_UNAVAILABLE}: probe check '${k.name}' failed: ${k.detail}`) }
    : { available: true, image: c.image, checks, reasons: [] };
  probeCache.set(key, res);
  return res;
}

export function clearProbeCache(): void { probeCache.clear(); }

export interface SandboxRunSpec {
  config: SandboxConfig;
  environmentPermit?: object;
  /** Human-readable reason for this approved container invocation; included in run diagnostics. */
  purpose?: string;
  /** Absolute path of the ephemeral workspace copy; read-only by default. */
  workspaceDir: string;
  /** Stage 15 may write build outputs only to its bound isolated workspace and only after run approval. */
  workspaceWritable?: boolean;
  workspaceManifestSha256: string;
  /** Executable inside the image (e.g. "node") and its arguments. Relative paths resolve under /work. */
  argv: readonly string[];
  /** The complete container environment. */
  env: Readonly<Record<string, string>>;
  timeoutMs: number;
  maxOutputBytes: number;
  /**
   * CDAS-owned directories mounted read-only beside the workspace (a prepared Python environment, the pinned node runtime for
   * the adversary driver). Each tree is re-hashed immediately before the container is created; a digest other than
   * `sha256` (anything modified, added or removed since preparation) refuses the run.
   */
  mounts?: readonly SandboxMount[];
  /**
   * Writable host directories for an offline sdist build ONLY: `out` at /out (the built wheel) and `scratch` at /scratch
   * (HOME/TMPDIR, discarded). Refused unless the image is a Python builder image, so reviewed code never gets a writable host
   * mount. Both must be existing, empty, absolute directories; the caller digests /out after the run.
   */
  writable?: { out: string; scratch: string };
  /**
   * Stage 16a: called once the container has been started, with its name. It may run companion containers on this container's
   * network namespace (runCompanion); the run's result is read only after it returns. It must record its own outcome.
   */
  whileRunning?: (containerName: string, cli: DockerCli) => Promise<void>;
  /**
   * Stage 16c: called before the container is created. It starts a companion (e.g. a DB) that runs on `--network none` and is
   * READY, and returns its name; the container is then created with `--network container:<that name>`, so it reaches the
   * companion on 127.0.0.1 and nothing else (the companion has no network either). Docker cannot join the network namespace of a
   * container that is only created, which is why the companion goes first. Returns null when it could not provision the companion
   * (it records that itself, e.g. as `not_tested`): the run then goes ahead with `--network none` and no companion. Never throws.
   */
  signal?: AbortSignal | undefined;
  beforeCreate?: (cli: DockerCli) => Promise<string | null>;
}

export interface SandboxMount {
  /** Absolute host directory. */
  source: string;
  target: (typeof MOUNT_TARGETS)[number];
  /** treeDigest(source).sha256 recorded when the tree was prepared. */
  sha256: string;
}

/** The only container paths CDAS mounts extra trees at. /opt/cdas-db holds a scanner vulnerability database (scanner-db.ts); /opt/cdas-config a CDAS-pinned scanner config. */
export const MOUNT_TARGETS = ["/opt/cdas-node", "/opt/cdas-pyenv", "/opt/cdas-build", "/opt/cdas-db", "/opt/cdas-config"] as const;

export type SandboxOutcome = "EXITED" | "TIMEOUT" | "OUTPUT_LIMIT" | "SANDBOX_UNAVAILABLE" | "SPAWN_ERROR";

export interface SandboxResult {
  outcome: SandboxOutcome;
  exit_code: number | null;
  /**
   * INFERRED, not observed. Set only for outcome EXITED with an exit code above 128, as exit_code - 128 by the shell convention
   * (139 -> 11). Docker's exit status cannot tell a real signal from a process that simply called exit(139), so this is a hint and
   * nothing in CDAS treats it as a fact. A diagnosis needs corroborating evidence: see `diagnoseExit`.
   */
  exit_signal_hint: number | null;
  stdout: string;
  stderr: string;
  reasons: string[];
  /** Evidence: what actually bounded this run. No durations, no container names. */
  evidence: {
    backend: "docker";
    image: string;
    limits: { memory_mb: number; cpus: number; pids: number; tmpfs_mb: number; /** null: no time limit (Stage 16a companion hold). */ timeout_ms: number | null; max_output_bytes: number };
    network: "none";
    user: string;
    workspace_manifest_sha256: string;
    probe: ProbeCheck[];
    argv: string[];
  /** Human-readable build/test/install/probe purpose, for execution diagnostics. */
  purpose?: string;
    mounts: { target: string; sha256: string }[];
    /** Writable mount targets (builder runs only). */
    writable: string[];
    environment_binding?: { recipe_hash: string; image_digest: string };
    env_names: string[];
    env_sha256: string;
    workspace_access: "read-only" | "read-write";
    cleanup_verified: boolean;
    session?: { container_id: string; started_at: string; action: number };
    mount_access?: { path: string; ok: boolean; detail: string }[];
  };
  config_sha256: string;
}

export type ExitDiagnosis = "NOT_EXITED" | "CLEAN_EXIT" | "NONZERO_EXIT" | "EXIT_ABOVE_128_UNCORROBORATED" | "V8_HEAP_EXHAUSTION";

/**
 * Evidence-based reading of an EXITED run. Only a stated, corroborated condition is named: V8's own fatal heap-exhaustion text in the
 * target's stderr together with an exit code above 128. A bare exit code above 128 is reported as uncorroborated: it may be a signal
 * or an explicit exit(n), and CDAS does not claim to know which.
 */
export function diagnoseExit(r: Pick<SandboxResult, "outcome" | "exit_code" | "stderr">): ExitDiagnosis {
  if (r.outcome !== "EXITED" || r.exit_code === null) return "NOT_EXITED";
  if (r.exit_code === 0) return "CLEAN_EXIT";
  if (r.exit_code <= 128) return "NONZERO_EXIT";
  return /FATAL ERROR: .*JavaScript heap out of memory/.test(r.stderr) ? "V8_HEAP_EXHAUSTION" : "EXIT_ABOVE_128_UNCORROBORATED";
}

/** Bounded wait for container removal to be observable: at most ~CLEANUP_ATTEMPTS * (CLEANUP_RETRY_MS + docker calls). */
const CLEANUP_ATTEMPTS = 8;
const CLEANUP_RETRY_MS = 500;
const INSPECT_ATTEMPTS = 4;

/** Mount targets must be distinct CDAS paths, sources absolute directories, and each tree must still hash to its recorded digest. */
function verifyMounts(mounts: readonly SandboxMount[]): string[] {
  const r: string[] = [];
  const seen = new Set<string>();
  for (const m of mounts) {
    if (!(MOUNT_TARGETS as readonly string[]).includes(m.target)) { r.push(`mount target ${JSON.stringify(m.target)} is not a CDAS mount path`); continue; }
    if (seen.has(m.target)) { r.push(`mount target ${m.target} is given twice`); continue; }
    seen.add(m.target);
    if (!isAbsolute(m.source)) { r.push(`mount source for ${m.target} must be an absolute path`); continue; }
    const d = treeDigest(m.source);
    if (!d.ok) r.push(`mount ${m.target}: ${d.reason}`);
    else if (d.sha256 !== m.sha256) r.push(`DIGEST_MISMATCH: mount ${m.target} hashes to ${d.sha256}, but ${m.sha256} was recorded when it was prepared; it was modified and is not used`);
  }
  return r;
}

/** Writable mounts: builder images only; distinct, absolute, existing, empty directories. */
function verifyWritable(image: string, w: SandboxRunSpec["writable"]): string[] {
  if (w === undefined) return [];
  if (!isBuilderImage(image)) return [`writable mounts are allowed only for a Python builder image, not ${image}`];
  const r: string[] = [];
  for (const [k, p] of [["out", w.out], ["scratch", w.scratch]] as const) {
    if (!isAbsolute(p)) { r.push(`writable ${k} directory must be an absolute path`); continue; }
    let names: string[];
    try { if (!lstatSync(p).isDirectory()) { r.push(`writable ${k} '${p}' is not a directory`); continue; } names = readdirSync(p); }
    catch (e) { logSwallowed("sandbox.verify_writable_failed", e, {}, "INFO");  r.push(`writable ${k} directory '${p}' does not exist`); continue; }
    if (names.length) r.push(`writable ${k} directory '${p}' is not empty`);
  }
  if (resolve(w.out) === resolve(w.scratch)) r.push("writable out and scratch must be different directories");
  return r;
}

export interface SandboxSession {
  readonly containerId: string;
  run(spec: SandboxRunSpec): Promise<SandboxResult>;
  close(): Promise<SandboxResult>;
}

/** Host-owned companions share one isolated namespace for this worker only.
 * start/check must fail when any required service is unavailable or replaced. */
export interface SandboxSessionCompanions {
  start(cli: DockerCli): Promise<string>;
  check(cli: DockerCli): Promise<void>;
  close(cli: DockerCli): Promise<boolean>;
}

/** One review owns this worker. close() is mandatory in the caller's finally.
 * Creation still goes through the sandbox's permit, control and mount checks.
 * There is no restart/reconnect or cross-review session cache. */
export async function openSandboxSession(spec: SandboxRunSpec, cli: DockerCli = discoverDocker(spec.config.dockerBin), logger: Logger = noopLogger, lifetimeMs = spec.timeoutMs, companions?: SandboxSessionCompanions): Promise<SandboxSession> {
  const authority = spec.environmentPermit ? getApprovedEnvironmentExecution(spec.environmentPermit) : null;
  if (!authority || authority.os !== "linux" || authority.image !== spec.config.image) throw new Error("Worker session requires a verified Linux environment permit");
  if (!Number.isFinite(lifetimeMs) || lifetimeMs <= 0) throw new Error("Worker session requires a finite positive lifetime budget");
  if (spec.beforeCreate || spec.whileRunning || spec.writable) throw new Error("Session hooks and auxiliary writable mounts require a dedicated lifecycle adapter");
  let release!: () => void;
  const hold = new Promise<void>(resolve => { release = resolve; });
  let ready!: (value: { containerId: string; run: SandboxSession["run"] }) => void;
  let unavailable!: (error: Error) => void;
  const waiting = new Promise<{ containerId: string; run: SandboxSession["run"] }>((resolve, reject) => { ready = resolve; unavailable = reject; });
  const lifecycle = (async () => {
    let result: SandboxResult | undefined;
    let removed = true;
    try {
      const beforeCreate = companions ? async () => {
        const anchor = await companions.start(cli);
        if (!SHARED_NETNS_NAME.test(anchor)) throw new Error("Invalid worker companion namespace");
        await companions.check(cli);
        return anchor;
      } : undefined;
      result = await runSandbox({ ...spec, ...(beforeCreate ? { beforeCreate } : {}), argv: ["sh", "-c", "while :; do sleep 3600; done"], purpose: "review worker session" }, cli, logger, async (containerId, run) => {
        ready({ containerId, run });
        await hold;
      }, lifetimeMs, companions);
    } finally {
      if (companions && result?.evidence.cleanup_verified !== false) {
        removed = await companions.close(cli).catch(error => { logSwallowed("sandbox.session_companion_cleanup_failed", error, {}, "ERROR"); return false; });
        logger.event("runner.session.companions_closed", { cleanup_verified: removed }, removed ? "INFO" : "ERROR");
      }
    }
    if (!removed) {
      const evidence = { ...result.evidence, cleanup_verified: false };
      return { ...result, outcome: "SANDBOX_UNAVAILABLE" as const, exit_code: null, reasons: [...result.reasons, "Companion cleanup could not be verified"], evidence, config_sha256: hashJson(evidence) };
    }
    return result;
  })();
  // Observe both error channels immediately; a failed creation never hangs open().
  void lifecycle.then(result => unavailable(new Error(result.reasons.join("; ") || "Worker session ended before readiness")), error => unavailable(error instanceof Error ? error : new Error(String(error))));
  const worker = await waiting;
  return { ...worker, async close() { release(); return lifecycle; } };
}

export function runInSandbox(spec: SandboxRunSpec, cli: DockerCli = discoverDocker(spec.config.dockerBin), logger: Logger = noopLogger): Promise<SandboxResult> {
  return runSandbox(spec, cli, logger);
}

async function runSandbox(spec: SandboxRunSpec, cli: DockerCli, logger: Logger, sessionBody?: (containerId: string, run: SandboxSession["run"]) => Promise<void>, lifetimeMs?: number, companions?: SandboxSessionCompanions): Promise<SandboxResult> {
  const c = spec.config;
  const evidence = (probe: ProbeCheck[], cleanup: boolean, mountAccess?: Array<{ path: string; ok: boolean; detail: string }>): SandboxResult["evidence"] => ({
    backend: "docker", image: c.image,
    limits: { memory_mb: c.memory_mb, cpus: c.cpus, pids: c.pids, tmpfs_mb: c.tmpfs_mb, timeout_ms: Number.isFinite(spec.timeoutMs) ? spec.timeoutMs : null, max_output_bytes: spec.maxOutputBytes },
    network: "none", user: c.user, workspace_manifest_sha256: spec.workspaceManifestSha256, probe,
    argv: [...spec.argv], mounts: (spec.mounts ?? []).map((m) => ({ target: m.target, sha256: m.sha256 })),
    ...(environment ? { environment_binding: { recipe_hash: environment.recipe_hash, image_digest: environment.image_digest } } : {}),
    writable: [...(spec.workspaceWritable ? ["/work"] : []), ...(spec.writable === undefined ? [] : ["/out", "/scratch"])], env_names: Object.keys(spec.env).sort(), env_sha256: hashJson(spec.env),
    workspace_access: spec.workspaceWritable ? "read-write" : "read-only", cleanup_verified: cleanup,
    ...(mountAccess !== undefined ? { mount_access: mountAccess } : {}),
  });
  const configHash = (probe: ProbeCheck[]) => sha256Hex(JSON.stringify(evidence(probe, true)));

  const environment = spec.environmentPermit ? getApprovedEnvironmentExecution(spec.environmentPermit) : null;
  if (spec.environmentPermit && !environment) {
    logger.event("runner.sandbox.unavailable", { image: c.image, reason: "invalid execution permit" }, "WARN");
    return { outcome: "SANDBOX_UNAVAILABLE", exit_code: null, exit_signal_hint: null, stdout: "", stderr: "", reasons: [`${SANDBOX_UNAVAILABLE}: invalid Stage 15 execution permit`], evidence: {
      backend: "docker", image: c.image, limits: { memory_mb: c.memory_mb, cpus: c.cpus, pids: c.pids, tmpfs_mb: c.tmpfs_mb, timeout_ms: Number.isFinite(spec.timeoutMs) ? spec.timeoutMs : null, max_output_bytes: spec.maxOutputBytes }, network: "none", user: c.user,
      workspace_manifest_sha256: spec.workspaceManifestSha256, probe: [], argv: [...spec.argv], mounts: [], writable: [], env_names: Object.keys(spec.env).sort(), env_sha256: hashJson(spec.env), workspace_access: "read-only", cleanup_verified: true,
    }, config_sha256: hashJson({ invalid_environment_permit: true, image: c.image }) };
  }
  if (spec.workspaceWritable && !environment) {
    logger.event("runner.sandbox.unavailable", { image: c.image, reason: "writable workspace without a verified permit" }, "WARN");
    return { outcome: "SANDBOX_UNAVAILABLE", exit_code: null, exit_signal_hint: null, stdout: "", stderr: "", reasons: [`${SANDBOX_UNAVAILABLE}: a writable workspace requires a verified Stage 15 execution permit`], evidence: {
      backend: "docker", image: c.image, limits: { memory_mb: c.memory_mb, cpus: c.cpus, pids: c.pids, tmpfs_mb: c.tmpfs_mb, timeout_ms: Number.isFinite(spec.timeoutMs) ? spec.timeoutMs : null, max_output_bytes: spec.maxOutputBytes }, network: "none", user: c.user,
      workspace_manifest_sha256: spec.workspaceManifestSha256, probe: [], argv: [...spec.argv], mounts: [], writable: [], env_names: Object.keys(spec.env).sort(), env_sha256: hashJson(spec.env), workspace_access: "read-only", cleanup_verified: true,
    }, config_sha256: hashJson({ unauthorized_writable_workspace: true, image: c.image }) };
  }
  const probe = await probeSandbox(c, cli, spec.environmentPermit, logger);
  if (!probe.available) {
    logger.event("runner.sandbox.unavailable", { image: c.image, reasons: probe.reasons.join("; ") }, "WARN");
    return { outcome: "SANDBOX_UNAVAILABLE", exit_code: null, exit_signal_hint: null, stdout: "", stderr: "", reasons: probe.reasons, evidence: evidence(probe.checks, true), config_sha256: configHash(probe.checks) };
  }

  const mountProblems = [...verifyMounts(spec.mounts ?? []), ...verifyWritable(c.image, spec.writable)];
  if (mountProblems.length) {
    logger.event("runner.sandbox.mount_rejected", { image: c.image, problems: mountProblems.join("; ") }, "WARN");
    return { outcome: "SANDBOX_UNAVAILABLE", exit_code: null, exit_signal_hint: null, stdout: "", stderr: "", reasons: mountProblems.map((r) => `${SANDBOX_UNAVAILABLE}: ${r}`), evidence: evidence(probe.checks, true), config_sha256: configHash(probe.checks) };
  }

  const name = containerName();
  let removal: Promise<boolean> | undefined;
  const cleanupContainer = () => removal ??= removeVerified(cli, name).catch(error => {
    logSwallowed("sandbox.container_cleanup_unverified", error, { container: name }, "ERROR");
    return false;
  });
  try {
  const mountArgs = [...(spec.mounts ?? []).flatMap((m) => ["-v", `${m.source}:${m.target}:ro`]),
    ...(spec.writable === undefined ? [] : ["-v", `${spec.writable.out}:/out:rw`, "-v", `${spec.writable.scratch}:/scratch:rw`])];
  const envArgs = Object.keys(spec.env).sort().flatMap((k) => ["--env", `${k}=${spec.env[k]!}`]);
  const workspaceMode = spec.workspaceWritable ? "rw" : "ro";
  const offered = spec.beforeCreate ? (sessionBody ? await spec.beforeCreate(cli) : await spec.beforeCreate(cli).catch((e: unknown) => { logSwallowed("sandbox.before_create_failed", e, {}); return null; })) : null;
  const sharedWith = offered !== null && SHARED_NETNS_NAME.test(offered) ? offered : null;
  const createArgs = ["create", ...(sessionBody ? ["--init"] : []), ...limitArgs(c, name, hashJson(spec.argv).slice(0, 12), sharedWith), "-v", `${spec.workspaceDir}:/work:${workspaceMode}`, ...mountArgs, "-w", "/work",
    ...envArgs, "--entrypoint", spec.argv[0]!, c.image, ...spec.argv.slice(1)];
  logger.event("runner.sandbox.container_plan", { image: c.image, image_digest: environment?.image_digest, base_image: environment?.base_image, image_reason: environment?.image_reason, recipe_hash: environment?.recipe_hash, os: environment?.os ?? "configured sandbox OS", architecture: environment?.architecture, platform: environment ? `${environment.os}/${environment.architecture}` : undefined, languages: environment?.ecosystems.map((e) => e.language).join(","), requirements: environment?.ecosystems.flatMap((e) => e.requirements.map((r) => `${e.language}:${r.component}@${r.version}:${r.install_method}`)).join(",").slice(0, 350), package_managers: environment?.ecosystems.flatMap((e) => e.package_managers).join(","), package_count: environment?.ecosystems.reduce((n, e) => n + e.package_count, 0), purpose: spec.purpose ?? "Stage 15 approved container command", argv: spec.argv.join(" ").slice(0, 350), workspace: spec.workspaceDir, workspace_source_access: "host bind mount", workspace_container_target: "/work", workspace_mode: workspaceMode, workspace_snapshot: spec.workspaceManifestSha256, extra_mounts: (spec.mounts ?? []).map((m) => `${m.source}:${m.target}:ro`).join(","), writable_mounts: spec.writable ? `${spec.writable.out}:/out:rw,${spec.writable.scratch}:/scratch:rw` : "none", network: c.network, memory_mb: c.memory_mb, cpus: c.cpus, pids: c.pids, timeout_ms: spec.timeoutMs, output_limit_bytes: spec.maxOutputBytes, docker_socket_mount: false, env_names: Object.keys(spec.env).sort(), env_values_logged: false });
  const stop = async () => { await dockerExec(cli, ["kill", name], 15_000); await dockerExec(cli, ["rm", "-f", name], 15_000); };
  // Create first and await it: only a container that provably exists is ever started, killed or removed by name.
  const made = await dockerExec(cli, createArgs, CREATE_TIMEOUT_MS);
  logger.event("runner.sandbox.container_created", { image: c.image, container: name, create_ok: made.ok, create_code: made.code, create_timed_out: made.timedOut, create_timeout_ms: CREATE_TIMEOUT_MS, create_stderr: made.stderr.slice(-500) || undefined, workspace_host_path: spec.workspaceDir, workspace_target: "/work", workspace_mode: workspaceMode, workspace_manifest_sha256: spec.workspaceManifestSha256 }, made.ok ? "INFO" : "ERROR");
  const createdImage = made.ok && environment ? await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{.Image}}", name], 20_000) : null;
  const exactApprovedImage = !environment || (createdImage?.ok === true && createdImage.stdout.trim() === environment.image_digest);
  // Confirm every requested host resource is actually mounted at the expected container path with the expected access.
  // A successful `docker create` alone is not evidence that the reviewed workspace and auxiliary resources are available.
  const mountInspection = made.ok ? await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .Mounts}}", name], 20_000) : null;
  let exactWorkspaceMount = false;
  if (mountInspection?.ok) {
    try {
      const mounts: unknown = JSON.parse(mountInspection.stdout.trim());
      const actual = Array.isArray(mounts) ? mounts.filter((mount): mount is Record<string, unknown> => typeof mount === "object" && mount !== null) : [];
      // Images may declare Docker-managed anonymous volumes. They are not host resources and are allowed;
      // every host bind mount, however, must be exactly one of the explicitly requested paths below.
      const binds = actual.filter((m) => m.Type === "bind");
      const expected = new Map<string, { writable: boolean; source: string }>([["/work", { writable: spec.workspaceWritable === true, source: spec.workspaceDir }]]);
      for (const m of spec.mounts ?? []) expected.set(m.target, { writable: false, source: m.source });
      if (spec.writable !== undefined) { expected.set("/out", { writable: true, source: spec.writable.out }); expected.set("/scratch", { writable: true, source: spec.writable.scratch }); }
      exactWorkspaceMount = binds.length === expected.size && [...expected].every(([destination, expectedMount]) => {
        const hits = binds.filter((m) => m.Destination === destination);
        return hits.length === 1 && hits[0]!.Type === "bind" && hits[0]!.RW === expectedMount.writable && sameHostPath(hits[0]!.Source, expectedMount.source);
      });
    } catch (e) { logSwallowed("sandbox.stop_failed", e, {}, "INFO");  exactWorkspaceMount = false; }
  }
  const approvedContainer = exactApprovedImage && exactWorkspaceMount;
  logger.event("runner.sandbox.container_verified", { image: c.image, container: name, image_digest: createdImage?.stdout.trim() || undefined, image_inspect_ok: createdImage?.ok, image_inspect_code: createdImage?.code, image_inspect_timed_out: createdImage?.timedOut, image_inspect_error: createdImage?.stderr.slice(-300) || undefined, image_match: exactApprovedImage, workspace_host_path: spec.workspaceDir, workspace_target: "/work", workspace_expected_access: workspaceMode, workspace_snapshot_sha256: spec.workspaceManifestSha256, mount_inspect_ok: mountInspection?.ok, mount_inspect_code: mountInspection?.code, mount_inspect_timed_out: mountInspection?.timedOut, mount_inspect_error: mountInspection?.stderr.slice(-300) || undefined, mount_inspected: mountInspection?.ok ? mountInspection.stdout.slice(0, 1800) : undefined, host_mounts_exact_match: exactWorkspaceMount, workload_start_authorized: false }, made.ok && approvedContainer ? "INFO" : "ERROR");
  let accessResults: Array<{ path: string; ok: boolean; detail: string }> = [];
  let mountAccessOk = false;
  if (made.ok && approvedContainer) {
    const accessInterpreter = environment?.interpreter === "windows" ? null : environment?.interpreter ?? imageInterpreter(environment?.base_image ?? c.image);
    if (accessInterpreter === null) {
      accessResults = [{ path: "/", ok: false, detail: "no supported interpreter for workload-identity mount probe" }];
    } else {
      const targets = [{ path: "/work", writable: spec.workspaceWritable === true }, ...(spec.mounts ?? []).map((m) => ({ path: m.target, writable: false })),
        ...(spec.writable === undefined ? [] : [{ path: "/out", writable: true }, { path: "/scratch", writable: true }])];
      const accessName = containerName();
      const accessScript = accessInterpreter === "python" ? mountAccessScript(targets) : nodeMountAccessScript(targets);
      const accessArgs = ["create", ...limitArgs(c, accessName, "mount-access-probe", sharedWith), "-v", `${spec.workspaceDir}:/work:${workspaceMode}`,
        ...mountArgs, "-w", "/work", "--entrypoint", accessInterpreter === "python" ? "python3" : "node", c.image,
        ...(accessInterpreter === "python" ? ["-I", "-S", "-c", accessScript] : ["-e", accessScript])];
      logger.event("runner.sandbox.mount_access_probe_started", { image: c.image, container: accessName, workload_user: c.user, resources: targets.map((r) => ({ path: r.path, access: r.writable ? "read-write" : "read-only" })) });
      const probeMade = await dockerExec(cli, accessArgs, CREATE_TIMEOUT_MS);
      const probeRun = probeMade.ok ? await dockerExec(cli, ["start", "-a", accessName], 60_000) : probeMade;
      const probeGone = await removeVerified(cli, accessName);
      if (probeRun.ok && probeGone) {
        try {
          const parsed: unknown = JSON.parse(probeRun.stdout.trim().split(/\r?\n/).pop() ?? "");
          if (Array.isArray(parsed)) accessResults = parsed.filter((x): x is { path: string; ok: boolean; detail: string } => typeof x === "object" && x !== null && typeof x.path === "string" && typeof x.ok === "boolean" && typeof x.detail === "string");
        } catch (e) { logSwallowed("sandbox.mount_access_parse_failed", e, {}, "INFO"); }
      }
      mountAccessOk = probeRun.ok && probeGone && accessResults.length === targets.length && accessResults.every((r) => r.ok);
      logger.event(mountAccessOk ? "runner.sandbox.mount_access_verified" : "runner.sandbox.mount_access_failed", { image: c.image, container: accessName, workload_user: c.user, probe_create_ok: probeMade.ok, probe_run_ok: probeRun.ok, cleanup_verified: probeGone, resources: accessResults, error: !probeRun.ok ? firstLine(probeRun.stderr) : undefined }, mountAccessOk ? "INFO" : "ERROR");
    }
  }
  const started = made.ok && approvedContainer && mountAccessOk;
  if (started) logger.event("runner.sandbox.container_starting", { image: c.image, container: name, argv: spec.argv.join(" ").slice(0, 350), timeout_ms: spec.timeoutMs, workspace_manifest_sha256: spec.workspaceManifestSha256, host_workspace_path: spec.workspaceDir, container_workspace_path: "/work" });
  if (sessionBody && started) {
    let active = false, busy = false, sequence = 0;
    let invalidReason = "";
    let cleanup = false;
    const immutable = (value: SandboxRunSpec) => hashJson({ config: value.config, permit: value.environmentPermit === spec.environmentPermit, workspace: value.workspaceDir, manifest: value.workspaceManifestSha256, writable: value.workspaceWritable, mounts: value.mounts ?? [], extraWritable: value.writable ?? null });
    const binding = immutable(spec);
    let identity = { id: "", startedAt: "" };
    const invalidate = () => { active = false; invalidReason = spec.signal?.aborted ? "Worker session cancelled" : "Worker lifetime budget exhausted"; void stop().catch(error => logSwallowed("sandbox.session_stop_failed", error, {}, "ERROR")); };
    let lifetime: ReturnType<typeof setTimeout> | undefined;
    const inspect = async () => {
      const result = await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .}}", name], 20_000);
      if (!result.ok) throw new Error("Worker session identity unavailable");
      const value = JSON.parse(result.stdout) as { Id?: string; Image?: string; State?: { Running?: boolean; StartedAt?: string } };
      if (!value.Id || !value.State?.Running || !value.State.StartedAt || (environment && value.Image !== environment.image_digest)) throw new Error("Worker session is stopped or image changed");
      return { id: value.Id, startedAt: value.State.StartedAt };
    };
    const processIds = async () => {
      const result = await dockerExec(cli, ["top", name, "-eo", "pid"], 15_000);
      const rows = result.stdout.trim().split(/\r?\n/).slice(1).map(row => row.trim());
      if (!result.ok || !rows.length || rows.some(row => !/^\d+$/.test(row))) throw new Error("Worker process inventory unavailable");
      return rows.sort();
    };
    try {
      if (spec.signal?.aborted) throw new Error("Worker session cancelled before start");
      const start = await dockerExec(cli, ["start", name], 30_000);
      if (!start.ok) throw new Error("Worker session could not start");
      identity = await inspect();
      const baselineProcesses = await processIds();
      active = true;
      lifetime = setTimeout(invalidate, lifetimeMs ?? spec.timeoutMs);
      lifetime.unref();
      spec.signal?.addEventListener("abort", invalidate, { once: true });
      if (spec.signal?.aborted) invalidate();
      logger.event("runner.session.started", { container: identity.id, image: c.image, workspace_manifest_sha256: spec.workspaceManifestSha256 });
      await sessionBody(identity.id, async action => {
        if (!active || busy) throw new Error("Worker session is closed, invalidated or already executing an action");
        if (immutable(action) !== binding || !action.environmentPermit || action.beforeCreate || action.whileRunning || !Number.isFinite(action.timeoutMs) || action.timeoutMs <= 0 || action.timeoutMs > spec.timeoutMs || action.maxOutputBytes <= 0 || action.maxOutputBytes > spec.maxOutputBytes || !action.argv.length) throw new Error("Action differs from worker session authority or limits");
        if (action.signal?.aborted || spec.signal?.aborted) { active = false; invalidReason = "Worker session cancelled"; await stop(); throw new Error(invalidReason); }
        busy = true;
        try {
          await companions?.check(cli);
          const observed = await inspect();
          if (observed.id !== identity.id || observed.startedAt !== identity.startedAt) throw new Error("Worker restarted; session prerequisites are invalid");
          const env = Object.keys(action.env).sort().flatMap(key => ["--env", `${key}=${action.env[key]!}`]);
          const supervisor = environment?.interpreter === "python"
            ? ["python3", "-I", "-S", "-c", "import os,signal,subprocess,sys\np=subprocess.Popen(sys.argv[1:],start_new_session=True)\ntry:\n c=p.wait()\nfinally:\n try: os.killpg(p.pid,signal.SIGKILL)\n except ProcessLookupError: pass\nsys.exit(c if c>=0 else 128-c)"]
            : ["node", "-e", "const cp=require('node:child_process'),os=require('node:os');const p=cp.spawn(process.argv[1],process.argv.slice(2),{detached:true,stdio:'inherit'});p.on('error',()=>process.exit(127));p.on('exit',(code,signal)=>{try{process.kill(-p.pid,'SIGKILL')}catch(e){if(e.code!=='ESRCH')process.exit(125)}process.exit(code===null?128+(os.constants.signals[signal]||0):code)});", "--"];
          // A timeout/output/cancellation kills the entire worker, including orphan processes.
          const run = await dockerStream(cli, ["exec", "--user", c.user, "--workdir", "/work", ...env, identity.id, ...supervisor, ...action.argv], action.timeoutMs, action.maxOutputBytes, async () => { active = false; invalidReason = "Worker action interrupted"; await stop(); }, action.signal ?? spec.signal);
          if (run.outcome !== "EXITED") { active = false; invalidReason ||= "Worker action did not exit normally"; await stop(); }
          if (active && hashJson(await processIds()) !== hashJson(baselineProcesses)) throw new Error("Unowned background processes remain; worker invalidated");
          const proof = { ...evidence(probe.checks, false, accessResults), argv: [...action.argv], limits: { ...evidence(probe.checks, false).limits, timeout_ms: action.timeoutMs, max_output_bytes: action.maxOutputBytes }, env_names: Object.keys(action.env).sort(), env_sha256: hashJson(action.env), session: { container_id: identity.id, started_at: identity.startedAt, action: sequence++ } };
          logger.event("runner.session.action", { container: identity.id, action: proof.session.action, outcome: run.outcome, exit_code: run.exit_code, invalidated: !active });
          return { outcome: run.outcome, exit_code: run.exit_code, exit_signal_hint: run.outcome === "EXITED" && run.exit_code !== null && run.exit_code > 128 ? run.exit_code - 128 : null, stdout: run.stdout, stderr: run.stderr, reasons: run.outcome === "SPAWN_ERROR" ? [run.error ?? "session exec failed"] : [], evidence: proof, config_sha256: hashJson(proof) };
        } catch (error) {
          active = false;
          invalidReason ||= error instanceof Error ? error.message : "Worker action failed";
          await stop();
          throw error;
        } finally { busy = false; }
      });
    } finally {
      active = false;
      if (lifetime) clearTimeout(lifetime);
      spec.signal?.removeEventListener("abort", invalidate);
      cleanup = await cleanupContainer();
      logger.event("runner.session.closed", { container: identity.id || name, actions: sequence, cleanup_verified: cleanup }, cleanup ? "INFO" : "ERROR");
    }
    const proof = { ...evidence(probe.checks, cleanup, accessResults), session: { container_id: identity.id, started_at: identity.startedAt, action: sequence } };
    return { outcome: cleanup && !invalidReason ? "EXITED" : "SANDBOX_UNAVAILABLE", exit_code: cleanup && !invalidReason ? 0 : null, exit_signal_hint: null, stdout: "", stderr: "", reasons: [...(cleanup ? [] : ["Worker cleanup could not be verified"]), ...(invalidReason ? [invalidReason] : [])], evidence: proof, config_sha256: hashJson(proof) };
  }
  const run = started
    ? spec.whileRunning
      ? await withDockerAction(() => withCompanionDockerLease(async () => {
        const streamed = dockerStream(cli, ["start", "-a", name], spec.timeoutMs, spec.maxOutputBytes, stop, spec.signal);
        // Stage 16a: companions run while the container does under the same held lease; the hook records its own results and never fails the run.
        await spec.whileRunning!(name, cli).catch((e: unknown) => { logSwallowed("sandbox.while_running_failed", e, {}); return undefined; });
        return await streamed;
      }), spec.signal, dockerActionIdleVerifier(cli))
      : await dockerStream(cli, ["start", "-a", name], spec.timeoutMs, spec.maxOutputBytes, stop, spec.signal)
    : { outcome: "SPAWN_ERROR" as const, exit_code: null, stdout: "", stderr: made.ok ? (createdImage?.stderr ?? "created container image identity mismatch") : made.stderr,
      error: !made.ok ? `container could not be created: ${firstLine(made.stderr) || (made.timedOut ? "timed out" : `exit ${String(made.code)}`)}` : !exactApprovedImage ? `container image was not the approved digest ${environment?.image_digest ?? ""}; it was never started` : !exactWorkspaceMount ? "container host mounts did not match the requested source, destination, and access mode; workload was never started" : "container could not access every requested mount as its workload identity; workload was never started" };

  // Verified cleanup: whatever the outcome, the container must not exist afterwards.
  // Removal can be in progress (--rm racing the kill, a loaded daemon): retry remove + check for a bounded time, and
  // report unverified only if the container is still listed (or the daemon cannot be asked) at the end.
  const cleanup = await cleanupContainer();
  logger.event("runner.sandbox.container_finished", { image: c.image, container: name, outcome: run.outcome, exit_code: run.exit_code, elapsed_timeout_ms: spec.timeoutMs, output_bytes: run.stdout.length + run.stderr.length, cleanup_verified: cleanup, stdout_tail: run.stdout.slice(-500) || undefined, stderr_tail: run.stderr.slice(-500) || undefined }, run.outcome === "EXITED" && run.exit_code === 0 && cleanup ? "INFO" : "WARN");
  const reasons: string[] = [];
  if (!cleanup) { reasons.push(`${SANDBOX_UNAVAILABLE}: container cleanup could not be verified`); logger.event("runner.sandbox.cleanup_unverified", { image: c.image, container: name }, "ERROR"); }
  if (run.outcome === "SPAWN_ERROR") { reasons.push(`docker CLI spawn error: ${run.error ?? "unknown"}`); logger.event("runner.sandbox.spawn_error", { image: c.image, error: run.error ?? "unknown" }, "ERROR"); }
  if (run.outcome !== "EXITED") logger.event("runner.sandbox.result", { image: c.image, outcome: run.outcome, exit_code: run.exit_code }, "WARN");
  return {
    outcome: run.outcome, exit_code: run.exit_code, exit_signal_hint: run.outcome === "EXITED" && run.exit_code !== null && run.exit_code > 128 ? run.exit_code - 128 : null, stdout: run.stdout, stderr: run.stderr, reasons,
    evidence: evidence(probe.checks, cleanup, accessResults), config_sha256: sha256Hex(JSON.stringify(evidence(probe.checks, cleanup, accessResults))),
  };
  } finally { await cleanupContainer(); }
}
