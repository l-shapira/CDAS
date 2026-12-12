import { expect, it, vi } from "vitest";
import { systemClock } from "@cdas/core";
import { startDbCompanion, type DbCompanionHandle, type DbCompanionSpec } from "../src/db-companion.js";
const transport = vi.hoisted(() => ({ exec: vi.fn() }));
vi.mock("../src/docker.js", async importOriginal => ({ ...await importOriginal<typeof import("../src/docker.js")>(), dockerExec: transport.exec }));
const cli = { bin: "injected", env: {} };
const id = "a".repeat(64);
const spec: DbCompanionSpec = { image: { requestedRef: "redis:7", digestRef: "redis@sha256:abc", resolution: "repo-named" }, env: {}, tmpfs: ["/data"], memory_mb: 512, cpus: 1, pids: 128, readyProbe: ["redis-cli", "ping"], readyTimeoutMs: 1000 };
it("registers ownership before creating, then probes only the returned instance ID", async () => {
  const owned: DbCompanionHandle[] = [];
  transport.exec.mockReset().mockImplementation(async (_cli, args) => {
    if (args[0] === "run") { expect(owned).toHaveLength(1); return { ok: true, stdout: id }; }
    return { ok: true, stdout: "PONG" };
  });
  const handle = await startDbCompanion(cli, null, spec, systemClock, h => owned.push(h));
  expect(handle.ready).toBe(true);
  expect(handle.container_id).toBe(id);
  expect(handle.ownership_token).toBe(owned[0]!.ownership_token);
  expect(transport.exec.mock.calls[0]![1]).toContain(`cdas.session_owner=${handle.ownership_token}`);
  expect(transport.exec.mock.calls[1]![1]).toEqual(["exec", id, "redis-cli", "ping"]);
});
it("preserves instance ownership when readiness transport throws", async () => {
  const owned: DbCompanionHandle[] = [];
  transport.exec.mockReset().mockImplementation(async (_cli, args) => { if (args[0] === "run") return { ok: true, stdout: id }; throw new Error("transport interrupted"); });
  await expect(startDbCompanion(cli, null, spec, systemClock, h => owned.push(h))).rejects.toThrow("transport interrupted");
  expect(owned.at(-1)?.container_id).toBe(id);
  expect(owned.at(-1)?.ownership_token).toBeTruthy();
});
