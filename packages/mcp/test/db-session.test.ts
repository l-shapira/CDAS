import { beforeEach, expect, it, vi } from "vitest";
import { systemClock } from "@cdas/core";
import type { DbCandidate } from "@cdas/repo-intel";
import type { DbCompanionSpec, DockerCli } from "@cdas/runner";
import { createDbSessionCompanions, type DbProvisionOutcome } from "../src/db-provision.js";

const transport = vi.hoisted(() => ({ resolve: vi.fn(), start: vi.fn(), stop: vi.fn(), exec: vi.fn() }));
vi.mock("@cdas/runner", async importOriginal => ({ ...await importOriginal<typeof import("@cdas/runner")>(), resolveDbImage: transport.resolve, startDbCompanion: transport.start, stopDbCompanion: transport.stop, dockerExec: transport.exec }));
const cli: DockerCli = { bin: "injected", env: {} };
const candidate: DbCandidate = { engine: "redis", versionHint: "7", signals: [] };
let state: { Id: string; Config: { Image: string }; State: { Running: boolean; StartedAt: string }; HostConfig: { NetworkMode: string }; NetworkSettings: { Ports: Record<string, unknown> } };
beforeEach(() => {
  vi.resetAllMocks();
  state = { Id: "owned-id", Config: { Image: "redis@sha256:abc" }, State: { Running: true, StartedAt: "initial" }, HostConfig: { NetworkMode: "none" }, NetworkSettings: { Ports: { "6379/tcp": null } } };
  transport.resolve.mockResolvedValue({ requestedRef: "redis:7", digestRef: state.Config.Image, resolution: "repo-named" });
  transport.start.mockImplementation(async (_cli: DockerCli, _target: string | null, spec: DbCompanionSpec) => ({ name: "cdas-db-companion-123-redis", image: spec.image.digestRef, ready: true, reasons: [] }));
  transport.stop.mockResolvedValue(true);
  transport.exec.mockImplementation(async (_cli: DockerCli, args: string[]) => ({ ok: true, code: 0, stdout: args[0] === "inspect" ? JSON.stringify(state) : "PONG", stderr: "", timedOut: false }));
});
function session(candidates = [candidate]) {
  const outcomes: { value: DbProvisionOutcome[] } = { value: [] };
  return { owner: createDbSessionCompanions(candidates, systemClock, [], outcomes), outcomes };
}
it("reuses one companion and probes its exact instance before each action", async () => {
  const { owner } = session();
  await owner.start(cli); await owner.check(cli); await owner.check(cli);
  expect(transport.start).toHaveBeenCalledTimes(1);
  expect(transport.exec.mock.calls.filter(call => call[1][0] === "exec").map(call => call[1])).toEqual(Array(2).fill(["exec", "owned-id", "redis-cli", "ping"]));
  await expect(owner.start(cli)).rejects.toThrow("again");
  expect(await owner.close(cli)).toBe(true);
});
it.each(["restart", "replacement", "network", "ports", "image", "stopped"])("rejects changed companion %s before application dispatch", async change => {
  const { owner } = session(); await owner.start(cli);
  if (change === "restart") state.State.StartedAt = "later";
  if (change === "replacement") state.Id = "replacement";
  if (change === "network") state.HostConfig.NetworkMode = "bridge";
  if (change === "ports") state.NetworkSettings.Ports["6379/tcp"] = [{ HostPort: "6379" }];
  if (change === "image") state.Config.Image = "other";
  if (change === "stopped") state.State.Running = false;
  await expect(owner.check(cli)).rejects.toThrow(/companion/);
  expect(transport.exec.mock.calls.some(call => call[1][0] === "exec")).toBe(false);
  await owner.close(cli);
  expect(transport.stop).toHaveBeenCalledWith(cli, "owned-id");
});
it("rejects readiness loss and retains cleanup failure", async () => {
  const { owner, outcomes } = session(); await owner.start(cli);
  transport.exec.mockImplementation(async (_cli: DockerCli, args: string[]) => ({ ok: args[0] === "inspect", stdout: JSON.stringify(state) }));
  await expect(owner.check(cli)).rejects.toThrow("lost readiness");
  expect(outcomes.value[0]!.handle.ready).toBe(false);
  transport.stop.mockResolvedValue(false);
  expect(await owner.close(cli)).toBe(false);
});
it("reuses the vendor-specific MariaDB readiness query selected during provisioning", async () => {
  const { owner } = session([{ engine: "mysql", imageRepo: "mariadb", versionHint: "11", signals: [] }]);
  await owner.start(cli); await owner.check(cli);
  expect(transport.start.mock.calls[0]![2].readyProbe.join(" ")).toContain("mariadb --protocol=TCP");
  expect(transport.exec.mock.calls.find(call => call[1][0] === "exec")![1].join(" ")).toContain("mariadb --protocol=TCP");
  await owner.close(cli);
});
it("retains cleanup ownership when startup throws after container creation", async () => {
  const { owner } = session();
  transport.start.mockImplementation(async (_cli, _target, _spec, _clock, onOwned) => {
    onOwned({ name: "cdas-db-companion-123-partial", image: state.Config.Image, ready: false, reasons: [], container_id: "partial-owned-id" });
    throw new Error("readiness transport lost");
  });
  await expect(owner.start(cli)).rejects.toThrow("transport lost");
  expect(await owner.close(cli)).toBe(true);
  expect(transport.stop).toHaveBeenCalledWith(cli, "partial-owned-id");
  transport.stop.mockClear();
  expect(await owner.close(cli)).toBe(true);
  expect(transport.stop).not.toHaveBeenCalled();
});
it("retries removal of an unready companion whose initial cleanup failed", async () => {
  const { owner, outcomes } = session();
  transport.start.mockResolvedValue({ name: "cdas-db-companion-123-unready", image: state.Config.Image, ready: false, reasons: ["not ready"] });
  transport.stop.mockResolvedValue(false);
  await expect(owner.start(cli)).rejects.toThrow("Not all required");
  expect(outcomes.value).toEqual([]);
  expect(await owner.close(cli)).toBe(false);
  transport.stop.mockResolvedValue(true);
  expect(await owner.close(cli)).toBe(true);
  expect(transport.stop.mock.calls.every(call => call[1] === "cdas-db-companion-123-unready")).toBe(true);
});
it("joins later engines to the owned anchor and cleans their instances in reverse order", async () => {
  const { owner } = session([candidate, { engine: "postgres", versionHint: "16", signals: [] }]);
  let count = 0;
  transport.start.mockImplementation(async (_cli, _target, spec) => ({ name: `cdas-db-companion-123-${count++}`, image: spec.image.digestRef, ready: true, reasons: [] }));
  transport.exec.mockImplementation(async (_cli, args) => ({ ok: true, stdout: args[0] === "inspect" ? JSON.stringify({ ...state, Id: args.at(-1) === "cdas-db-companion-123-0" ? "anchor-id" : "second-id", HostConfig: { NetworkMode: args.at(-1) === "cdas-db-companion-123-0" ? "none" : "container:anchor-id" } }) : "ready" }));
  expect(await owner.start(cli)).toBe("cdas-db-companion-123-0");
  expect(transport.start.mock.calls[1]![1]).toBe("cdas-db-companion-123-0");
  await owner.check(cli);
  expect(await owner.close(cli)).toBe(true);
  expect(transport.stop.mock.calls.map(call => call[1])).toEqual(["second-id", "anchor-id"]);
});
it.each(["ours", "foreign", "absent", "unknown"])("checks ownership of a partial start before cleanup: %s", async identity => {
  const { owner } = session();
  transport.start.mockImplementation(async (_cli, _target, _spec, _clock, onOwned) => {
    onOwned({ name: "cdas-db-companion-123-partial", image: state.Config.Image, ready: false, reasons: [], ownership_token: "private-token" });
    throw new Error("Docker lost startup result");
  });
  await expect(owner.start(cli)).rejects.toThrow("startup result");
  transport.exec.mockResolvedValue(identity === "absent" ? { ok: false, code: 1, stderr: "Error: No such object: cdas-db-companion-123-partial" } : identity === "unknown" ? { ok: false, code: 1, stderr: "daemon unavailable" } : { ok: true, stdout: JSON.stringify({ Id: "partial-id", Config: { Labels: { "cdas.session_owner": identity === "ours" ? "private-token" : "foreign-token" } } }) });
  expect(await owner.close(cli)).toBe(["ours", "absent"].includes(identity));
  if (identity === "ours") expect(transport.stop).toHaveBeenCalledWith(cli, "partial-id");
  else expect(transport.stop).not.toHaveBeenCalled();
});
