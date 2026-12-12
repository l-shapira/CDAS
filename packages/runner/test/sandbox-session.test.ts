import { beforeEach, describe, expect, it, vi } from "vitest";
import { resolve } from "node:path";
import { mintLocalReviewPermit } from "../src/env-approval.js";
import { discoverEnvironment } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { planEnvironmentRecipe } from "../src/env-recipe.js";
import { DockerActionUnverified } from "../src/docker-queue.js";
import { clearProbeCache, DEFAULT_SANDBOX, openSandboxSession, removeVerified, type SandboxRunSpec } from "../src/sandbox.js";

const fake = vi.hoisted(() => ({ exec: vi.fn(), stream: vi.fn(), calls: [] as string[][], names: new Map<string, string>(), restarted: false, rejectMount: false, leaked: false }));
vi.mock("../src/docker-capability.js", () => ({ dockerReadiness: async () => ({ state: "AVAILABLE", ready: true }) }));
vi.mock("../src/docker.js", () => ({ discoverDocker: () => ({ bin: "test-docker", env: {} }), sameExecutable: () => false, dockerActionIdleVerifier: () => undefined, dockerExec: (...args: unknown[]) => fake.exec(...args), dockerStream: (...args: unknown[]) => fake.stream(...args) }));

const imageDigest = `sha256:${"b".repeat(64)}`;
function spec(): SandboxRunSpec {
  const read = (path: string) => path === "package.json" ? '{"name":"fixture"}' : "";
  const plan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: ["package.json"], read }), read), read);
  return { config: { ...DEFAULT_SANDBOX, image: `cdas-env:${plan.recipe_hash!}` }, environmentPermit: mintLocalReviewPermit(plan.recipe!, plan.recipe_hash!, imageDigest)!, workspaceDir: resolve("session-fixture"), workspaceManifestSha256: "a".repeat(64), workspaceWritable: true, argv: ["node", "build.js"], env: { CI: "true" }, timeoutMs: 30000, maxOutputBytes: 4096 };
}
let input: SandboxRunSpec;
beforeEach(() => {
  clearProbeCache(); fake.calls = []; fake.names.clear(); fake.restarted = false; fake.rejectMount = false; fake.leaked = false;
  input = spec();
  fake.exec.mockImplementation(async (_cli: unknown, args: string[]) => {
    fake.calls.push(args);
    let stdout = "";
    if (args[0] === "top") stdout = fake.leaked ? "PID\n1\n2\n999\n" : "PID\n1\n2\n";
    if (args[0] === "image") stdout = args.at(-1) === "{{.Id}}" ? imageDigest : "linux/amd64";
    if (args[0] === "create") { const name = args[args.indexOf("--name") + 1]!; fake.names.set(name, args.includes("cdas.run=mount-access-probe") ? "access" : args.includes("cdas.run=probe") ? "control" : "worker"); stdout = "created"; }
    if (args[0] === "start" && args[1] === "-a") {
      const kind = fake.names.get(args[2]!);
      stdout = kind === "access" ? JSON.stringify([{ path: "/work", ok: true, detail: "verified" }]) : JSON.stringify({ uid: 1000, nonewprivs: "NoNewPrivs: 1", capeff: "CapEff: 0000000000000000", memmax: String(DEFAULT_SANDBOX.memory_mb * 1024 * 1024), pidsmax: String(DEFAULT_SANDBOX.pids), rootwrite: false, tmpwrite: true, ifaces: [], netconnect: "FAILED:ENETUNREACH" });
    }
    if (args[0] === "inspect") {
      const format = args[args.indexOf("--format") + 1];
      stdout = format === "{{.Image}}" ? imageDigest : format === "{{json .Mounts}}" ? JSON.stringify(fake.rejectMount ? [] : [{ Type: "bind", Source: input.workspaceDir, Destination: "/work", RW: true }]) : JSON.stringify({ Id: "worker-id", Image: imageDigest, State: { Running: true, StartedAt: fake.restarted ? "restart" : "original" } });
    }
    return { ok: true, code: 0, stdout, stderr: "", timedOut: false };
  });
  fake.stream.mockImplementation(async (_cli: unknown, args: string[]) => { fake.calls.push(args); return { outcome: "EXITED", exit_code: 0, stdout: "ok", stderr: "" }; });
});

describe("review worker session (injected Docker transport, no real container claims)", () => {
  it("verifies a timed-out removal inside the original lease without repeating the mutation", async () => {
    fake.exec.mockRejectedValueOnce(new DockerActionUnverified("remove timed out"));
    await expect(removeVerified({ bin: "test-docker", env: {} }, "fixture-worker")).resolves.toBe(true);
    expect(fake.calls.map(call => call[0])).toEqual(["ps", "ps"]);
  });
  it("owns companions once, checks them before actions, and removes them after the worker", async () => {
    const companions = { start: vi.fn(async () => "cdas-db-companion-123-session"), check: vi.fn(async () => {}), close: vi.fn(async () => { expect(fake.calls.some(c => c[0] === "rm")).toBe(true); return true; }) };
    const session = await openSandboxSession(input, undefined, undefined, 30000, companions);
    await session.run(input);
    await session.run(input);
    expect(companions.start).toHaveBeenCalledTimes(1);
    expect(companions.check).toHaveBeenCalledTimes(3);
    expect(fake.calls.find(c => c[0] === "create" && c.includes("--init"))).toContain("container:cdas-db-companion-123-session");
    expect((await session.close()).evidence.cleanup_verified).toBe(true);
    await session.close();
    expect(companions.close).toHaveBeenCalledTimes(1);
  });
  it("fails closed on service startup failure and cleans partial companions", async () => {
    const companions = { start: vi.fn(async (): Promise<string> => { throw new Error("service failed readiness"); }), check: vi.fn(async () => {}), close: vi.fn(async () => true) };
    await expect(openSandboxSession(input, undefined, undefined, 30000, companions)).rejects.toThrow("readiness");
    expect(fake.calls.filter(c => c[0] === "exec")).toHaveLength(0);
    expect(companions.close).toHaveBeenCalledTimes(1);
  });
  it("invalidates the worker when a service changes and retains unverified cleanup", async () => {
    const companions = { start: vi.fn(async () => "cdas-db-companion-123-session"), check: vi.fn(async () => {}), close: vi.fn(async () => false) };
    const session = await openSandboxSession(input, undefined, undefined, 30000, companions);
    companions.check.mockRejectedValueOnce(new Error("companion restarted"));
    await expect(session.run(input)).rejects.toThrow("companion restarted");
    await expect(session.run(input)).rejects.toThrow("invalidated");
    expect(fake.calls.filter(c => c[0] === "exec")).toHaveLength(0);
    const closed = await session.close();
    expect(closed.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(closed.evidence.cleanup_verified).toBe(false);
    expect(closed.reasons).toContain("Companion cleanup could not be verified");
  });
  it("creates/starts one worker and runs multiple exact argv in the same observed container", async () => {
    const session = await openSandboxSession(input);
    try {
      const a = await session.run(input), b = await session.run({ ...input, argv: ["python3", "test.py"] });
      expect(a.evidence.session?.container_id).toBe("worker-id");
      expect(b.evidence.session).toEqual({ container_id: "worker-id", started_at: "original", action: 1 });
      expect(b.evidence.cleanup_verified).toBe(false);
      expect(fake.calls.filter(c => c[0] === "exec").every(c => c.includes("worker-id"))).toBe(true);
      expect(fake.calls.filter(c => c[0] === "exec").map(c => c.slice(-2))).toContainEqual(["python3", "test.py"]);
      expect(fake.calls.filter(c => c[0] === "create" && !c.some(a => a === "cdas.run=probe" || a === "cdas.run=mount-access-probe"))).toHaveLength(1);
      expect(fake.calls.filter(c => c[0] === "start" && c[1] !== "-a")).toHaveLength(1);
    } finally { expect((await session.close()).evidence.cleanup_verified).toBe(true); }
    await expect(session.run(input)).rejects.toThrow("closed");
  });
  it("refuses changed permits, workspace identity and action limits before exec", async () => {
    const session = await openSandboxSession(input);
    try {
      for (const changed of [{ ...input, environmentPermit: {} }, { ...input, workspaceManifestSha256: "changed" }, { ...input, timeoutMs: 30001 }]) await expect(session.run(changed)).rejects.toThrow("authority or limits");
      expect(fake.calls.filter(c => c[0] === "exec")).toHaveLength(0);
    } finally { await session.close(); }
  });
  it("invalidates a restarted worker and never dispatches the next action", async () => {
    const session = await openSandboxSession(input);
    try {
      fake.restarted = true;
      await expect(session.run(input)).rejects.toThrow("restarted");
      await expect(session.run(input)).rejects.toThrow("invalidated");
      expect(fake.calls.filter(c => c[0] === "exec")).toHaveLength(0);
    } finally { await session.close(); }
  });
  it("kills the worker after timeout and refuses later work", async () => {
    const session = await openSandboxSession(input);
    try {
      fake.stream.mockImplementationOnce(async (_cli: unknown, _args: unknown, _timeout: unknown, _cap: unknown, stop: () => Promise<void>) => { await stop(); return { outcome: "TIMEOUT", exit_code: null, stdout: "", stderr: "" }; });
      expect((await session.run(input)).outcome).toBe("TIMEOUT");
      await expect(session.run(input)).rejects.toThrow("invalidated");
      expect(fake.calls.some(c => c[0] === "kill")).toBe(true);
    } finally { await session.close(); }
  });
  it("rejects missing permit and unsupported service hooks before creating a worker", async () => {
    await expect(openSandboxSession({ ...input, environmentPermit: {} })).rejects.toThrow("permit");
    await expect(openSandboxSession({ ...input, beforeCreate: async () => null })).rejects.toThrow("lifecycle adapter");
    expect(fake.calls).toHaveLength(0);
  });
  it("invalidates the worker if an action leaves an unowned background process", async () => {
    const session = await openSandboxSession(input);
    try {
      fake.leaked = true;
      await expect(session.run(input)).rejects.toThrow("background processes");
      await expect(session.run(input)).rejects.toThrow("invalidated");
    } finally { expect((await session.close()).outcome).toBe("SANDBOX_UNAVAILABLE"); }
  });
  it("kills a cancelled worker before another application action can start", async () => {
    const controller = new AbortController();
    const session = await openSandboxSession({ ...input, signal: controller.signal });
    try {
      controller.abort();
      await expect(session.run(input)).rejects.toThrow();
      expect(fake.calls.filter(c => c[0] === "exec")).toHaveLength(0);
    } finally { expect((await session.close()).evidence.cleanup_verified).toBe(true); }
  });
  it("stops an idle session when its shared lifetime budget expires", async () => {
    const session = await openSandboxSession(input, undefined, undefined, 10);
    await new Promise(resolve => setTimeout(resolve, 30));
    await expect(session.run(input)).rejects.toThrow("invalidated");
    const closed = await session.close();
    expect(closed.reasons).toContain("Worker lifetime budget exhausted");
    expect(closed.evidence.cleanup_verified).toBe(true);
  });
  it("does not start application code when mount identity is wrong", async () => {
    fake.rejectMount = true;
    await expect(openSandboxSession(input)).rejects.toThrow("mounts");
    expect(fake.calls.filter(c => c[0] === "exec")).toHaveLength(0);
  });
  it("verifies removal if an infrastructure exception interrupts container verification", async () => {
    const previous = fake.exec.getMockImplementation()!;
    fake.exec.mockImplementation(async (...args: unknown[]) => {
      const command = args[1] as string[];
      if (command[0] === "inspect" && command.includes("{{.Image}}")) throw new Error("injected inspect failure");
      return previous(...args);
    });
    await expect(openSandboxSession(input)).rejects.toThrow("inspect failure");
    expect(fake.calls.some(c => c[0] === "rm")).toBe(true);
    expect(fake.calls.filter(c => c[0] === "exec")).toHaveLength(0);
  });
});
