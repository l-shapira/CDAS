import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, defaultNpmCache, probeSandbox, type SandboxConfig } from "@cdas/runner";
import {
  assessResult, builtinRegistry, CONTAINMENT_UNAVAILABLE, inadmissible, runSensor, sensorGate, type SensorResult, type SensorSandbox,
} from "../src/index.js";
import { executeSensorSandboxed } from "../src/sandboxed.js";
import { bind, ESLINT_CONFIG, linkTool, MODE, repo, tempDir, TSCONFIG, write } from "./fixture.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE, memory_mb: 1536, pids: 256 };
const SCRATCH = testTempPath(import.meta.url, "sensor-sandbox-tests");
mkdirSync(SCRATCH, { recursive: true });
// Stage 9d (D9): verify linked tools against lockfile-named tarballs in npm's existing local cache; the test never downloads.
const NPM_CACHE = defaultNpmCache();
const SB: SensorSandbox = { config: CONFIG, scratchParent: SCRATCH, npmCache: NPM_CACHE };
/** CDAS's own lockfile: it names the exact tarballs of the tools linked into every fixture. */
const LOCK = readFileSync(join(import.meta.dirname, "..", "..", "..", "package-lock.json"), "utf8");

// Real-container tests are an explicit SKIP (never green) when the daemon or the pinned image is unavailable.
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER SANDBOX SENSOR TESTS SKIPPED: ${probe.reasons.join("; ")}`);

const reg = builtinRegistry();
const ESLINT = "cdas.node.eslint";
const TSC = "cdas.node.tsc";
const CLEAN = {
  "eslint.config.mjs": ESLINT_CONFIG, "tsconfig.json": TSCONFIG, "package-lock.json": LOCK,
  "src/a.ts": "export const a: number = 1;\n", "src/b.js": "export const b = 2;\n",
};

/** A plain directory with no Git metadata at all (local, not a checkout). */
function localDir(files: Record<string, string>): string {
  const root = tempDir("local");
  write(root, { ".gitignore": "node_modules/\n", ...files });
  linkTool(root, "eslint");
  linkTool(root, "typescript");
  linkTool(root, "typescript-eslint");
  return root;
}

const sandboxed = async (root: string, id: string, b = bind(root, reg), sandbox: SensorSandbox = SB): Promise<SensorResult> =>
  (await executeSensorSandboxed(reg, id, { root, binding: b, mode: MODE, sandbox })).result;

describe("sensors run only inside the verified sandbox", () => {
  dockerIt("PASS from real ESLint and tsc in the container is admissible, with the sandbox record", async () => {
    const root = repo(CLEAN);
    const b = bind(root, reg);
    for (const id of [ESLINT, TSC]) {
      const r = await sandboxed(root, id, b);
      expect(r.status, r.reasons.join("\n")).toBe("PASS");
      expect(r.containment).toBe("SANDBOX_DOCKER");
      expect(r.sandbox).toMatchObject({ backend: "docker", image: IMAGE, network: "none", user: "1000:1000", cleanup_verified: true, invocations: 1 });
      expect(r.sandbox!.probe.every((c) => c.ok)).toBe(true);
      expect(r.tool!.runtime).toBe(`node ${IMAGE.slice(IMAGE.indexOf("@") + 1)}`);
      expect(inadmissible(r, r.status)).toBeNull();
      expect(JSON.stringify(r)).not.toContain(root); // no host paths in evidence
    }
  }, 240_000);

  dockerIt("reports violations with root-relative locations mapped back from /work", async () => {
    const root = repo({ ...CLEAN, "src/bad.ts": "const unused = 1;\nexport const x: number = 2;\n" });
    const r = await sandboxed(root, ESLINT);
    expect(r.status, r.reasons.join("\n")).toBe("FAIL");
    expect(r.observations.map((o) => o.location?.path)).toContain("src/bad.ts");
    expect(r.containment).toBe("SANDBOX_DOCKER");
    const root2 = repo({ ...CLEAN, "src/bad.ts": "export const y: number = 'text';\n" });
    const t = await sandboxed(root2, TSC);
    expect(t.status).toBe("FAIL");
    expect(t.observations[0]!.location?.path).toBe("src/bad.ts");
  }, 240_000);

  dockerIt("a plain local directory and a Git checkout give the same result apart from binding fields", async () => {
    const local = localDir(CLEAN);
    const gitRoot = repo(CLEAN);
    expect(existsSync(join(local, ".git"))).toBe(false);
    for (const id of [ESLINT, TSC]) {
      const a = await sandboxed(local, id);
      const g = await sandboxed(gitRoot, id);
      expect(a.status, a.reasons.join("\n")).toBe("PASS");
      expect(g.status).toBe("PASS");
      const strip = (r: SensorResult) => ({ ...r, subject_hash: "", deps: {} });
      expect(strip(a)).toEqual(strip(g));
      expect(a.subject_hash).not.toBe(g.subject_hash);
    }
  }, 300_000);

  dockerIt("repository code cannot reach the host: network, workspace and root writes fail inside", async () => {
    const marker = join(SCRATCH, `pwned-${process.pid}.txt`);
    const hostile = [
      "import fs from 'node:fs';",
      "import net from 'node:net';",
      "const r = {};",
      "try { fs.writeFileSync('/work/pwn', '1'); r.work = true; } catch { r.work = false; }",
      "try { fs.writeFileSync('/etc/pwn', '1'); r.root = true; } catch { r.root = false; }",
      `try { fs.writeFileSync(${JSON.stringify(marker)}, '1'); r.host = true; } catch { r.host = false; }`,
      "r.net = await new Promise((res) => { const s = net.connect({ host: '1.1.1.1', port: 53, timeout: 1500 });",
      "  s.on('connect', () => res(true)); s.on('error', () => res(false)); s.on('timeout', () => res(false)); });",
      "console.error('ATTEMPTS ' + JSON.stringify(r)); process.exit(3);",
    ].join("\n");
    const root = repo({ ...CLEAN, "eslint.config.mjs": hostile });
    const r = await sandboxed(root, ESLINT);
    expect(existsSync(marker)).toBe(false);
    expect(r.status).toBe("INCONCLUSIVE");
    const note = r.reasons.join("\n");
    expect(note).toContain('"work":false');
    expect(note).toContain('"root":false');
    expect(note).toContain('"net":false');
    expect(r.containment).toBe("SANDBOX_DOCKER");
  }, 240_000);

  it("an unverifiable sandbox yields NOT_PERFORMED CONTAINMENT_UNAVAILABLE and never runs on the host", async () => {
    const root = repo(CLEAN);
    const r = await sandboxed(root, ESLINT, bind(root, reg), { ...SB, config: { ...CONFIG, image: "node:22" } });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons[0]).toContain(CONTAINMENT_UNAVAILABLE);
    expect(r.invocations).toEqual([]);
    expect(r.containment).toBe("NOT_EXECUTED");
    expect(r.sandbox).toBeUndefined();
  });

  it("runSensor refuses without a configured sandbox (no host fallback)", async () => {
    const root = repo(CLEAN);
    const r = (await runSensor(reg, ESLINT, { root, binding: bind(root, reg), mode: MODE })).result;
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons[0]).toContain(CONTAINMENT_UNAVAILABLE);
    expect(r.containment).toBe("NOT_EXECUTED");
  });

  it("runSensor with a sandbox whose daemon binary is missing fails closed", async () => {
    const root = repo(CLEAN);
    const sandbox: SensorSandbox = { config: { ...CONFIG, dockerBin: testTempPath(import.meta.url, "no-such-docker.exe") }, scratchParent: SCRATCH };
    const r = (await runSensor(reg, ESLINT, { root, binding: bind(root, reg), mode: MODE, sandbox })).result;
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.reasons[0]).toContain(CONTAINMENT_UNAVAILABLE);
    expect(r.invocations).toEqual([]);
  });
});

describe("the gate admits PASS only from a verified sandbox record", () => {
  const base = (root: string): SensorResult => ({
    schema: "cdas.sensor_result.v1", sensor_id: ESLINT, manifest_sha256: reg.manifestHash(ESLINT), rule_ids: ["CDAS-NODE-LINT-001"],
    status: "PASS", reasons: ["ok"], required: true, mode: MODE, subject_hash: bind(root, reg).subject_hash, deps: {},
    tool: null, configuration: null, targets: [], invocations: [], observations: [], containment: "NOT_EXECUTED",
  });
  const sandbox = (over: Partial<NonNullable<SensorResult["sandbox"]>> = {}): NonNullable<SensorResult["sandbox"]> => ({
    backend: "docker", image: IMAGE, config_sha256: "a".repeat(64), workspace_manifest_sha256: "b".repeat(64), network: "none", user: "1000:1000",
    limits: { memory_mb: 512, cpus: 1, pids: 128, tmpfs_mb: 64 }, probe: [{ name: "non-root", ok: true, detail: "" }], invocations: 0, cleanup_verified: true, ...over,
  });

  it("rejects PASS with no execution, host execution, a missing record, failed probe or unverified cleanup", () => {
    const root = repo(CLEAN);
    const r = base(root);
    expect(inadmissible(r, "PASS")).toMatch(/containment NOT_EXECUTED/);
    expect(inadmissible({ ...r, containment: "NONE" }, "PASS")).toMatch(/containment NONE/);
    expect(inadmissible({ ...r, containment: "SANDBOX_DOCKER" }, "PASS")).toMatch(/no sandbox record/);
    expect(inadmissible({ ...r, containment: "SANDBOX_DOCKER", sandbox: sandbox({ cleanup_verified: false }) }, "PASS")).toMatch(/removal was not verified/);
    expect(inadmissible({ ...r, containment: "SANDBOX_DOCKER", sandbox: sandbox({ probe: [{ name: "non-root", ok: false, detail: "" }] }) }, "PASS")).toMatch(/probe did not verify/);
    expect(inadmissible({ ...r, containment: "SANDBOX_DOCKER", sandbox: sandbox({ probe: [] }) }, "PASS")).toMatch(/probe did not verify/);
    expect(inadmissible({ ...r, containment: "SANDBOX_DOCKER", sandbox: sandbox({ invocations: 3 }) }, "PASS")).toMatch(/covers 3 invocation/);
    expect(inadmissible({ ...r, containment: "SANDBOX_DOCKER", sandbox: sandbox() }, "PASS")).toBeNull();
  });

  it("sensorGate blocks a forged SANDBOX_DOCKER PASS and lets a NOT_EXECUTED non-PASS through unchanged", () => {
    const root = repo(CLEAN);
    const cur = bind(root, reg);
    const forged: SensorResult = { ...base(root), containment: "SANDBOX_DOCKER" };
    const gate = sensorGate(reg, [forged], cur);
    expect(gate.blockers.some((b) => b.startsWith(`${ESLINT}: PASS is inadmissible`))).toBe(true);
    expect(assessResult(reg, forged, cur).status).toBe("PASS");
  });
});
