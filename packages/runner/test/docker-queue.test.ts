import { describe, expect, it } from "vitest";
import { existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import { DockerActionGate, DockerActionUnverified, withDockerAction, withDockerActionRoot, withDockerCleanup } from "../src/docker-queue.js";
import { dockerExec, dockerStream } from "../src/docker.js";

const lease = () => join(mkdtempSync(join(process.env.CDAS_TEST_TEMP_ROOT!, "queue-")), "docker.lock");

describe("exclusive Docker actions (no Docker required)", () => {
  it("retains the lease when daemon-side work cannot be verified stopped", async () => {
    const path = lease();
    const gate = new DockerActionGate(path);
    await expect(gate.run(async () => { throw new DockerActionUnverified("cleanup failed"); })).rejects.toThrow("cleanup failed");
    await expect(gate.run(async () => { throw new Error("Unexpected Docker call"); })).rejects.toThrow("retained lease");
    expect(existsSync(path)).toBe(true);
  });

  it("recovers a retained lease only after an explicit daemon-idle verification", async () => {
    const path = lease();
    const gate = new DockerActionGate(path);
    await expect(gate.run(async () => { throw new DockerActionUnverified("cleanup failed"); })).rejects.toThrow("cleanup failed");
    let ran = false;
    await expect(gate.run(async () => { ran = true; }, undefined, async () => false)).rejects.toThrow("daemon-idle verification failed");
    expect(ran).toBe(false);
    expect(existsSync(path)).toBe(true);
    await gate.run(async () => { ran = true; }, undefined, async () => true);
    expect(ran).toBe(true);
    expect(existsSync(path)).toBe(false);
  });

  it("recovers a dead process lease only when daemon-idle verification succeeds", async () => {
    const path = lease();
    const child = spawn(process.execPath, ["-e", "process.exit(0)"], { windowsHide: true, stdio: "ignore" });
    const ended = new Promise<void>((resolve, reject) => { child.once("error", reject); child.once("close", () => resolve()); });
    await ended;
    if (!child.pid) throw new Error("child process did not receive a pid");
    writeFileSync(path, JSON.stringify({ pid: child.pid, started: new Date().toISOString() }));
    let ran = false;
    await new DockerActionGate(path).run(async () => { ran = true; }, undefined, async () => true);
    expect(ran).toBe(true);
    expect(existsSync(path)).toBe(false);
  });

  it("finishes timeout cleanup before releasing a streaming action", async () => {
    const cli = { bin: process.execPath, env: process.env as Record<string, string> };
    let cleaned = false;
    const result = await dockerStream(cli, ["-e", "setInterval(()=>{},1000)"], 100, 1024, async () => {
      const stopped = await dockerExec(cli, ["-e", "process.exit(0)"]);
      expect(stopped.ok).toBe(true);
      cleaned = true;
    });
    expect(result.outcome).toBe("TIMEOUT");
    expect(cleaned).toBe(true);
  });
  it("serializes callers using separate gate instances and releases failures", async () => {
    const path = lease();
    let active = 0; let maximum = 0;
    const jobs = Array.from({ length: 4 }, (_, i) => new DockerActionGate(path).run(async () => {
      maximum = Math.max(maximum, ++active);
      try { await delay(20); if (i === 1) throw new Error("expected"); }
      finally { active--; }
    }));
    const results = await Promise.allSettled(jobs);
    expect(maximum).toBe(1);
    expect(results.filter(r => r.status === "rejected")).toHaveLength(1);
    expect(existsSync(path)).toBe(false);
  });

  it("stores the live Docker lease under the MCP-selected temp root", async () => {
    const root = mkdtempSync(join(process.env.CDAS_TEST_TEMP_ROOT!, "configured-docker-root-"));
    const lock = join(root, "locks", "docker-action.lock");
    await withDockerActionRoot(root, () => withDockerAction(async () => {
      expect(existsSync(lock)).toBe(true);
      expect(lock).not.toContain("AppData\\Local\\CDAS");
    }));
    expect(existsSync(lock)).toBe(false);
  });

  it("cancels a waiting action without running it or deleting the owner's lease", async () => {
    const path = lease();
    writeFileSync(path, JSON.stringify({ pid: process.pid }));
    const abort = new AbortController(); let ran = false;
    const pending = new DockerActionGate(path).run(async () => { ran = true; }, abort.signal);
    abort.abort();
    await expect(pending).rejects.toThrow();
    expect(ran).toBe(false);
    expect(existsSync(path)).toBe(true);
  });

  it("ends lease waiting at the caller's run deadline without disturbing the active owner", async () => {
    const path = lease();
    writeFileSync(path, JSON.stringify({ pid: process.pid }));
    let ran = false;
    const started = Date.now();
    await expect(new DockerActionGate(path).run(async () => { ran = true; }, undefined, undefined, started + 40)).rejects.toMatchObject({ code: "RUN_BUDGET_EXHAUSTED" });
    expect(Date.now() - started).toBeLessThan(1000);
    expect(ran).toBe(false);
    expect(existsSync(path)).toBe(true);
  });

  it("holds the lease across processes", async () => {
    const path = lease();
    const moduleUrl = pathToFileURL(join(process.cwd(), "packages/runner/dist/docker-queue.js")).href;
    const child = spawn(process.execPath, ["--input-type=module", "-e",
      `import {DockerActionGate} from ${JSON.stringify(moduleUrl)}; await new DockerActionGate(${JSON.stringify(path)}).run(async()=>{console.log('acquired');await new Promise(r=>setTimeout(r,500));});`], { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const ended = new Promise<number | null>((resolve, reject) => { child.on("error", reject); child.on("close", resolve); });
    await new Promise<void>((resolve, reject) => { child.stdout.once("data", () => resolve()); child.once("error", reject); child.once("exit", code => { if (code !== 0) reject(new Error(`child failed ${code}`)); }); });
    const start = Date.now();
    await new DockerActionGate(path).run(async () => { expect(Date.now() - start).toBeGreaterThanOrEqual(350); });
    expect(await ended).toBe(0);
  });

  it("serializes cleanup commands without reacquiring the held global lease", async () => {
    let active = 0; let maximum = 0;
    await withDockerCleanup(() => Promise.all([1, 2, 3].map(() => withDockerAction(async () => {
      maximum = Math.max(maximum, ++active); await delay(10); active--;
    }))));
    expect(maximum).toBe(1);
  });
});
