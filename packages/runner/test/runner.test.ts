import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { sha256Hex } from "@cdas/core";
import { treeDigest } from "../src/tree-digest.js";
import {
  DEFAULT_SANDBOX, SANDBOX_UNAVAILABLE, diagnoseExit, clearProbeCache, createWorkspace, discoverDocker, dockerExec, probeSandbox, runInSandbox,
  validateConfig, type SandboxConfig, type Workspace,
} from "../src/index.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CFG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "runner-tests");
mkdirSync(SCRATCH, { recursive: true });

const cli = discoverDocker();
let docker = false;
let seq = 0;
const made: Workspace[] = [];

function tree(withGit: boolean): { root: string; files: { path: string; sha256: string }[] } {
  const root = mkdtempSync(join(SCRATCH, "tree-"));
  const files = { "src/a.js": "console.log('a')\n", "package.json": "{\"name\":\"x\"}\n" };
  const out: { path: string; sha256: string }[] = [];
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(join(root, p, ".."), { recursive: true });
    writeFileSync(join(root, p), c);
    out.push({ path: p, sha256: sha256Hex(Buffer.from(c)) });
  }
  if (withGit) { mkdirSync(join(root, ".git")); writeFileSync(join(root, ".git", "HEAD"), "ref: refs/heads/main\n"); }
  return { root, files: out };
}

function ws(t = tree(false)): Workspace {
  const w = createWorkspace({ root: t.root, files: t.files, parent: SCRATCH, name: `ws-${process.pid}-${seq++}` });
  made.push(w);
  return w;
}

const run = (w: Workspace, argv: string[], over: Partial<{ timeoutMs: number; maxOutputBytes: number; config: SandboxConfig }> = {}) =>
  runInSandbox({ config: over.config ?? CFG, workspaceDir: w.dir, workspaceManifestSha256: w.manifest_sha256, argv, env: { NODE_ENV: "test" },
    timeoutMs: over.timeoutMs ?? 20_000, maxOutputBytes: over.maxOutputBytes ?? 64 * 1024 }, cli);

async function containers(): Promise<string> {
  return (await dockerExec(cli, ["ps", "-a", "--filter", "label=cdas.run", "--filter", `name=cdas-${process.pid}-`, "--format", "{{.Names}}"])).stdout.trim();
}

// Real-container tests are an explicit SKIP (never green) when the daemon or pinned image is unavailable.
const p0 = await probeSandbox(CFG, cli);
docker = p0.available;
const dockerIt = it.skipIf(!docker);
if (!docker) console.warn(`DOCKER SANDBOX TESTS SKIPPED: ${p0.reasons.join("; ")}`);
afterAll(() => { for (const w of made) w.destroy(); });

describe("configuration (no Docker needed)", () => {
  it("refuses tag-pinned images, root user, network, and out-of-range limits", () => {
    expect(validateConfig({ ...CFG, image: "node:22" })).toHaveLength(1);
    expect(validateConfig({ ...CFG, user: "0:0" })).toHaveLength(1);
    expect(validateConfig({ ...CFG, network: "bridge" as "none" })).toHaveLength(1);
    expect(validateConfig({ ...CFG, memory_mb: 1 })).toHaveLength(1);
    expect(validateConfig(CFG)).toEqual([]);
  });

  it("fails closed with SANDBOX_UNAVAILABLE when the image digest is a tag", async () => {
    clearProbeCache();
    const w = ws();
    const r = await run(w, ["node", "-e", "console.log(1)"], { config: { ...CFG, image: "node:22" } });
    expect(r.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(r.stdout).toBe("");
    expect(r.reasons[0]).toContain(SANDBOX_UNAVAILABLE);
  });

  it("fails closed when the docker CLI cannot be started (no host fallback)", async () => {
    clearProbeCache();
    const w = ws();
    const r = await runInSandbox({ config: { ...CFG, dockerBin: testTempPath(import.meta.url, "no-such-docker.exe") }, workspaceDir: w.dir,
      workspaceManifestSha256: w.manifest_sha256, argv: ["node", "-e", "1"], env: {}, timeoutMs: 5000, maxOutputBytes: 1000 });
    expect(r.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(r.exit_code).toBeNull();
  });

});

describe("workspace copy (local and Git-backed identical)", () => {
  it("is byte-identical for a non-Git tree and a Git-backed tree, and never copies .git", () => {
    const a = ws(tree(false));
    const b = ws(tree(true));
    expect(b.manifest_sha256).toBe(a.manifest_sha256);
    expect(b.file_count).toBe(2);
  });

  it("refuses a file that differs from the bound hash", () => {
    const t = tree(false);
    writeFileSync(join(t.root, "src/a.js"), "tampered\n");
    expect(() => createWorkspace({ root: t.root, files: t.files, parent: SCRATCH, name: `bad-${process.pid}-${seq++}` })).toThrow(/HASH_MISMATCH/);
  });

  it("refuses a bound path that escapes the root or names Git metadata", () => {
    const t = tree(true);
    const mk = (path: string) => () => createWorkspace({ root: t.root, files: [{ path, sha256: "0".repeat(64) }], parent: SCRATCH, name: `esc-${process.pid}-${seq++}` });
    expect(mk("../outside.txt")).toThrow(/PATH_ESCAPE/);
    expect(mk(".git/HEAD")).toThrow(/GIT_METADATA/);
  });

  it("refuses symlinks inside copied directories", () => {
    const t = tree(false);
    mkdirSync(join(t.root, "lib"));
    writeFileSync(join(t.root, "lib", "x.js"), "1");
    try { symlinkSync(join(t.root, "lib", "x.js"), join(t.root, "lib", "link.js")); } catch { return; /* symlink creation not permitted here */ }
    expect(() => createWorkspace({ root: t.root, files: t.files, dirs: ["lib"], parent: SCRATCH, name: `sym-${process.pid}-${seq++}` })).toThrow(/SYMLINK/);
  });
});

describe("real Docker sandbox (explicitly skipped when the daemon is unavailable)", () => {
  dockerIt("probe verifies every isolation limit", () => {
    return probeSandbox(CFG, cli).then((p) => {
      expect(p.available).toBe(true);
      expect(p.checks.map((c) => c.name).sort()).toEqual(["capabilities-dropped", "memory-limit", "network-isolated", "no-new-privileges", "non-root", "pids-limit", "root-read-only", "tmpfs-writable"]);
      expect(p.checks.every((c) => c.ok)).toBe(true);
    });
  }, 60_000);

  dockerIt("runs a command, reads the workspace, and produces deterministic evidence", async () => {
    const w = ws();
    const a = await run(w, ["node", "-e", "console.log(require('fs').readFileSync('/work/src/a.js','utf8').trim())"]);
    const b = await run(w, ["node", "-e", "console.log(require('fs').readFileSync('/work/src/a.js','utf8').trim())"]);
    expect(a.outcome, JSON.stringify({ reasons: a.reasons, stderr: a.stderr, evidence: a.evidence })).toBe("EXITED");
    expect(a.exit_code).toBe(0);
    expect(a.stdout.trim()).toBe("console.log('a')");
    expect(a.evidence.cleanup_verified).toBe(true);
    expect(a.config_sha256).toBe(b.config_sha256);
    expect(JSON.stringify(a.evidence)).toBe(JSON.stringify(b.evidence));
    expect(a.evidence.env_names).toEqual(["NODE_ENV"]);
  }, 90_000);

  dockerIt("probes an auxiliary bind as the workload identity before starting the workload", async () => {
    const w = ws();
    const resource = join(SCRATCH, `mount-${process.pid}-${seq++}`);
    mkdirSync(resource);
    writeFileSync(join(resource, "config.json"), "{\"ready\":true}\n");
    const digest = treeDigest(resource);
    expect(digest.ok).toBe(true);
    const r = await runInSandbox({ config: CFG, workspaceDir: w.dir, workspaceManifestSha256: w.manifest_sha256,
      mounts: [{ source: resource, target: "/opt/cdas-config", sha256: digest.ok ? digest.sha256 : "" }],
      argv: ["node", "-e", "console.log(require('fs').readFileSync('/opt/cdas-config/config.json','utf8').trim())"],
      env: {}, timeoutMs: 20_000, maxOutputBytes: 64 * 1024,
    }, cli);
    expect(r.outcome, JSON.stringify({ reasons: r.reasons, stderr: r.stderr })).toBe("EXITED");
    expect(r.stdout.trim()).toBe("{\"ready\":true}");
    expect(r.evidence.mount_access).toEqual(expect.arrayContaining([
      expect.objectContaining({ path: "/work", ok: true }),
      expect.objectContaining({ path: "/opt/cdas-config", ok: true }),
    ]));
  }, 90_000);

  dockerIt("beforeCreate: the run joins the network namespace of a companion that is already running on --network none", async () => {
    const w = ws();
    const companion = `cdas-db-companion-${process.pid}-rt`;
    const up = await dockerExec(cli, ["run", "-d", "--rm", "--name", companion, "--network", "none", "--entrypoint", "node", CFG.image, "-e",
      "require('net').createServer((s)=>s.end('pong')).listen(4555,'127.0.0.1');setTimeout(()=>{},60000)"], 60_000);
    expect(up.ok).toBe(true);
    try {
      await new Promise((res) => setTimeout(res, 1500));
      const r = await runInSandbox({ config: CFG, workspaceDir: w.dir, workspaceManifestSha256: w.manifest_sha256,
        argv: ["node", "-e", "require('net').connect(4555,'127.0.0.1').on('data',(d)=>{console.log(String(d));process.exit()}).on('error',(e)=>{console.log('ERR '+e.code);process.exit()})"],
        env: {}, timeoutMs: 20_000, maxOutputBytes: 64 * 1024, beforeCreate: async () => companion,
      }, cli);
      expect(r.outcome).toBe("EXITED");
      expect(r.stdout.trim()).toBe("pong");
    } finally { await dockerExec(cli, ["kill", companion], 15_000); }
  }, 90_000);

  dockerIt("a beforeCreate hook that throws, returns null or returns an unrelated container name never fails the run or shares a namespace", async () => {
    const w = ws();
    for (const hook of [async () => { throw new Error("companion could not be provisioned"); }, async () => null, async () => "some-other-container"]) {
      const r = await runInSandbox({ config: CFG, workspaceDir: w.dir, workspaceManifestSha256: w.manifest_sha256,
        argv: ["node", "-e", "console.log('still ran')"], env: {}, timeoutMs: 20_000, maxOutputBytes: 64 * 1024, beforeCreate: hook,
      }, cli);
      expect(r.outcome).toBe("EXITED");
      expect(r.stdout.trim()).toBe("still ran");
    }
  }, 120_000);

  dockerIt("blocks network, root-filesystem writes and workspace writes from inside", async () => {
    const w = ws();
    const script = "const fs=require('fs');const r={};" +
      "try{fs.writeFileSync('/work/x','1');r.work=true}catch(e){r.work=false}" +
      "try{fs.writeFileSync('/etc/x','1');r.root=true}catch(e){r.root=false}" +
      "require('net').connect({host:'1.1.1.1',port:53,timeout:1500}).on('connect',()=>{r.net=true;console.log(JSON.stringify(r));process.exit()})" +
      ".on('error',()=>{r.net=false;console.log(JSON.stringify(r));process.exit()}).on('timeout',()=>{r.net=false;console.log(JSON.stringify(r));process.exit()})";
    const r = await run(w, ["node", "-e", script]);
    expect(JSON.parse(r.stdout.trim())).toEqual({ work: false, root: false, net: false });
  }, 90_000);

  dockerIt("kills on timeout and verifies the container is gone", async () => {
    const w = ws();
    const r = await run(w, ["node", "-e", "setInterval(()=>{},1000)"], { timeoutMs: 4000 });
    expect(r.outcome).toBe("TIMEOUT");
    expect(r.evidence.cleanup_verified).toBe(true);
    expect(await containers()).toBe("");
  }, 90_000);

  dockerIt("a flooder that honours backpressure is stopped with OUTPUT_LIMIT, on the first and only attempt", async () => {
    const r = await run(ws(), ["node", "-e", "const c='x'.repeat(65536);(function p(){while(process.stdout.write(c));process.stdout.once('drain',p)})()"], { maxOutputBytes: 100_000 });
    expect(r.outcome).toBe("OUTPUT_LIMIT");
    expect(r.exit_signal_hint).toBeNull();
    expect(diagnoseExit(r)).toBe("NOT_EXITED");
    expect(r.evidence.cleanup_verified).toBe(true);
    expect(await containers()).toBe("");
  }, 90_000);

  dockerIt("a tight synchronous flood is OUTPUT_LIMIT or a diagnosed target crash, never a clean exit; one attempt, no retry", async () => {
    // This workload never yields to the event loop, so Node queues the writes in its own heap and aborts with a V8 heap-exhaustion
    // (exit 139) before CDAS has received the cap. That is the target's crash, evidenced by its own stderr, and is reported as EXITED.
    const r = await run(ws(), ["node", "-e", "for(;;)process.stdout.write('x'.repeat(65536))"], { maxOutputBytes: 100_000 });
    expect(r.evidence.cleanup_verified).toBe(true);
    expect(await containers()).toBe("");
    if (r.outcome === "OUTPUT_LIMIT") return;
    expect(r.outcome).toBe("EXITED");
    expect(diagnoseExit(r), `exit ${String(r.exit_code)}`).toBe("V8_HEAP_EXHAUSTION");
  }, 90_000);

  dockerIt("an explicit exit(139) is not presented as an observed signal or a crash diagnosis", async () => {
    const r = await run(ws(), ["node", "-e", "process.stderr.write('bye');process.exit(139)"]);
    expect(r.outcome).toBe("EXITED");
    expect(r.exit_code).toBe(139);
    // The field is a hint by the exit-code convention only; there is no `exit_signal` fact, and no evidence to diagnose a crash.
    expect(r.exit_signal_hint).toBe(11);
    expect("exit_signal" in r).toBe(false);
    expect(diagnoseExit(r)).toBe("EXIT_ABOVE_128_UNCORROBORATED");
    expect(r.evidence.cleanup_verified).toBe(true);
  }, 90_000);

  it("diagnoseExit names only corroborated conditions (no Docker needed)", () => {
    const base = { outcome: "EXITED" as const, stderr: "" };
    expect(diagnoseExit({ ...base, exit_code: 0 })).toBe("CLEAN_EXIT");
    expect(diagnoseExit({ ...base, exit_code: 3 })).toBe("NONZERO_EXIT");
    expect(diagnoseExit({ ...base, exit_code: 139 })).toBe("EXIT_ABOVE_128_UNCORROBORATED");
    expect(diagnoseExit({ ...base, exit_code: 139, stderr: "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory" })).toBe("V8_HEAP_EXHAUSTION");
    expect(diagnoseExit({ outcome: "TIMEOUT", exit_code: null, stderr: "" })).toBe("NOT_EXITED");
    // heap text without a high exit code is not a heap-exhaustion diagnosis
    expect(diagnoseExit({ ...base, exit_code: 1, stderr: "JavaScript heap out of memory" })).toBe("NONZERO_EXIT");
  });

  dockerIt("contains a fork bomb with the pids limit and a memory bomb with the memory limit", async () => {
    const w = ws();
    const fork = await run(w, ["node", "-e",
      "const cp=require('child_process');let n=0,f=0;for(let i=0;i<400;i++){const c=cp.spawn('sleep',['5']);c.on('error',()=>{f++});if(c.pid)n++}" +
      "setTimeout(()=>{console.log(JSON.stringify({n,f}));process.exit(0)},1500)"]);
    expect(fork.outcome).toBe("EXITED");
    const counts = JSON.parse(fork.stdout.trim()) as { n: number; f: number };
    expect(counts.n).toBeLessThan(400);
    const mem = await run(w, ["node", "--max-old-space-size=4096", "-e", "const a=[];for(;;)a.push(Buffer.alloc(8*1024*1024,1))"]);
    expect(mem.outcome).toBe("EXITED");
    expect(mem.exit_code).not.toBe(0);
    expect(await containers()).toBe("");
  }, 120_000);
});
