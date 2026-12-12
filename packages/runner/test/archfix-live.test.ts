import { mkdtempSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { systemClock, sha256Hex } from "@cdas/core";
import { testTempRoot } from "../../store/test/helpers.js";
import { discoverDocker, dockerExec } from "../src/docker.js";
import { DEFAULT_SANDBOX, runInSandbox, removeVerified, containerName, clearProbeCache } from "../src/sandbox.js";
import { runCompanion } from "../src/companion.js";
import { prepareScannerDb } from "../src/scanner-db.js";
import { CDAS_UNIFIED_SCANNER_IMAGE } from "../src/scanner-provisioning.js";

const injection = vi.hoisted(() => ({ mode: "", streams: 0 }));
vi.mock("../src/docker.js", async (original) => {
  const real = await original<typeof import("../src/docker.js")>();
  return { ...real,
    dockerExec: async (...args: Parameters<typeof real.dockerExec>) => {
      const r = await real.dockerExec(...args);
      if (injection.mode === "platform" && args[1][0] === "image" && args[1].includes("{{.Os}}/{{.Architecture}}")) return { ...r, stdout: "windows/amd64" };
      if (injection.mode && args[1][0] === "inspect" && args[1].includes("{{json .Mounts}}") && r.ok) {
        const mounts = JSON.parse(r.stdout);
        const work = mounts.find((m: { Destination: string }) => m.Destination === "/work");
        if (work && injection.mode === "source") work.Source += "-incorrect";
        if (work && injection.mode === "mode") work.RW = !work.RW;
        return { ...r, stdout: JSON.stringify(mounts) };
      }
      return r;
    },
    dockerStream: (...args: Parameters<typeof real.dockerStream>) => { injection.streams++; return real.dockerStream(...args); },
  };
});
vi.mock("../src/docker-capability.js", async (original) => {
  const real = await original<typeof import("../src/docker-capability.js")>();
  return { ...real, dockerReadiness: (...args: Parameters<typeof real.dockerReadiness>) => injection.mode === "unavailable" ? Promise.resolve({ state: "UNAVAILABLE", ready: false, reason: "controlled unavailable Docker daemon", program: null, waited_ms: 0 }) : real.dockerReadiness(...args) };
});

const root = mkdtempSync(join(testTempRoot(import.meta.url), "archfix-live-"));
const cli = discoverDocker();
const image = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const config = { ...DEFAULT_SANDBOX, image };
const daemon = await dockerExec(cli, ["info", "--format", "{{.OSType}}"]);
const live = process.env.CDAS_INTEGRATION === "1" && daemon.ok && daemon.stdout.trim() === "linux";
afterAll(() => rmSync(root, { recursive: true, force: true }));
const spec = () => ({ config, workspaceDir: root, workspaceManifestSha256: sha256Hex("fixture"), argv: ["node", "-e", "console.log('WORKLOAD_STARTED')"], env: {}, timeoutMs: 20_000, maxOutputBytes: 10000 });

describe.skipIf(!live)("ARCHFIX live Linux resource checks", () => {
  it.each(["source", "mode"])("D02/D03 refuses daemon-reported incorrect %s before workload (controlled inspection fault, real Docker)", async (mode) => {
    injection.mode = mode; injection.streams = 0;
    try {
      const result = await runInSandbox(spec(), cli);
      expect(result.outcome).toBe("SPAWN_ERROR");
      expect(result.reasons.join(" ")).toContain("mounts did not match");
      expect(result.stdout).not.toContain("WORKLOAD_STARTED");
      expect(injection.streams).toBe(0);
      expect(result.evidence.cleanup_verified).toBe(true);
    } finally { injection.mode = ""; }
  }, 120_000);
  it("D04 refuses an inaccessible required resource before the workload", async () => {
    const result = await runInSandbox({ ...spec(), mounts: [{ source: join(root, "missing-resource"), target: "/opt/cdas-db", sha256: "a".repeat(64) }] }, cli);
    expect(result.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(result.stdout).not.toContain("WORKLOAD_STARTED");
    expect(result.reasons.length).toBeGreaterThan(0);
  });
  it("D05 identifies a missing required executable without successful execution", async () => {
    const result = await runInSandbox({ ...spec(), argv: ["cdas-required-program-does-not-exist"] }, cli);
    expect(result.outcome === "EXITED" && result.exit_code === 0).toBe(false);
    expect(`${result.reasons.join(" ")} ${result.stderr}`).toContain("cdas-required-program-does-not-exist");
    expect(result.evidence.cleanup_verified).toBe(true);
  }, 120_000);
  it("D06 records a missing scanner database as UNAVAILABLE", async () => {
    const result = await prepareScannerDb("trivy", { cacheRoot: join(root, "empty-db-cache"), image: CDAS_UNIFIED_SCANNER_IMAGE, clock: systemClock, offline: true });
    expect(result.status).toBe("UNAVAILABLE");
    expect(result.mount).toBeNull();
  });
  it.each(["platform", "unavailable"])("D16/D18 refuses %s without successful execution (controlled fault)", async (mode) => {
    clearProbeCache(); injection.mode = mode;
    try {
      const result = await runInSandbox(spec(), cli);
      expect(result.outcome).toBe("SANDBOX_UNAVAILABLE");
      expect(result.exit_code).toBeNull();
      expect(result.stdout).toBe("");
      expect(result.reasons.join(" ")).toMatch(mode === "platform" ? /windows|platform/ : /unavailable Docker daemon/);
    } finally { injection.mode = ""; clearProbeCache(); }
  });
  it("D09 verifies the real OWASP companion's mount, output and cleanup", async () => {
    const target = containerName();
    const output = join(root, "owasp-output"); mkdirSync(output);
    try {
      expect((await dockerExec(cli, ["run", "-d", "--name", target, "--label", "cdas.run=archfix-companion-target", "--label", `cdas.owner_pid=${process.pid}`, "--network", "none", image, "node", "-e", "setTimeout(()=>{},60000)"])).ok).toBe(true);
      const result = await runCompanion(cli, target, { id: "zap", entrypoint: "sh", argv: ["-c", "printf ARCHFIX_OWASP_OK > /out/result.txt; cat /out/result.txt"], mounts: [{ source: output, target: "/out", mode: "rw" }], tmpfs: ["/tmp"], memory_mb: 512, cpus: 1, pids: 64, timeoutMs: 30_000, maxOutputBytes: 10000 });
      expect(result.outcome, JSON.stringify(result)).toBe("EXITED");
      expect(result.exit_code).toBe(0); expect(result.cleanup_verified).toBe(true);
      expect(result.stdout).toContain("ARCHFIX_OWASP_OK");
      expect(readFileSync(join(output, "result.txt"), "utf8")).toBe("ARCHFIX_OWASP_OK");
    } finally { expect(await removeVerified(cli, target)).toBe(true); }
  }, 120_000);
  it("D10 runs the actual scanner updater and verifies its database output", async () => {
    const result = await prepareScannerDb("trivy", { cacheRoot: join(root, "live-db-cache"), image: CDAS_UNIFIED_SCANNER_IMAGE, clock: systemClock, cli });
    expect(result.status, JSON.stringify(result)).toBe("CURRENT");
    expect(result.mount?.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(result.record).not.toBeNull();
  }, 600_000);
  it("D13 cancels an active Docker workload and verifies its cleanup", async () => {
    const controller = new AbortController();
    const result = await runInSandbox({ ...spec(), signal: controller.signal, argv: ["node", "-e", "console.log('ACTIVE');setTimeout(()=>{},60000)"], whileRunning: async (name) => {
      // Observe actual container startup, then cancel the command through the production AbortSignal path.
      for (let n = 0; n < 100; n++) {
        const state = await dockerExec(cli, ["inspect", "--format", "{{.State.Running}}", name]);
        if (state.stdout.trim() === "true") { controller.abort(); return; }
        await new Promise((r) => setTimeout(r, 100));
      }
      throw new Error("workload never became active");
    } }, cli);
    expect(controller.signal.aborted).toBe(true);
    expect(result.outcome).toBe("SPAWN_ERROR");
    expect(result.reasons.join(" ")).toContain("cancelled");
    expect(result.evidence.cleanup_verified).toBe(true);
  }, 120_000);
});
