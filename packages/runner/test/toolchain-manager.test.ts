import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ToolchainManager, type ToolchainAdapter, type ToolchainVersion } from "../src/toolchain-manager.js";

const roots: string[] = [];
const root = (): string => {
  const path = mkdtempSync(join(tmpdir(), "cdas-toolchain-manager-"));
  roots.push(path);
  return path;
};
afterEach(() => { for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true }); });

function fixture() {
  const statePath = join(root(), "cache", "toolchains", "state.json");
  const events: Array<{ name: string; fields: Record<string, unknown>; level?: string }> = [];
  const installed: ToolchainVersion[] = [
    { id: "fixture-runtime", version: "1.0.0", source: "fixture", platform: "test", identity: "sha256:old" },
  ];
  const available: ToolchainVersion[] = [
    ...installed,
    { id: "fixture-runtime", version: "2.0.0", source: "fixture", platform: "test", identity: "sha256:new" },
  ];
  let failVerification = false;
  let updateFailure: string | null = null;
  let installs = 0;
  const adapter: ToolchainAdapter = {
    id: "fixture-runtime",
    discoverInstalled: async () => [...installed],
    discoverAvailable: async () => [...available],
    install: async (version) => {
      installs++;
      const selected = available.find((item) => item.version === version);
      if (!selected) throw new Error("not available");
      if (!installed.some((item) => item.version === version)) installed.push(selected);
      return { ...selected };
    },
    verify: async (tool) => ({ identityVerified: true, functional: failVerification ? "FAIL" : "PASS", checkedAt: "2026-11-14T00:00:00.000Z", details: `verified ${tool.version}` }),
    checkUpdates: async (tool) => { if (updateFailure) throw new Error(updateFailure); return { status: tool.version === "2.0.0" ? "CURRENT" : "UPDATE_AVAILABLE", available: available.filter((item) => item.version !== tool.version), checkedAt: "2026-11-14T00:00:00.000Z" }; },
    checkVulnerabilities: async () => ({ status: "INCOMPLETE", checkedAt: "2026-11-14T00:00:00.000Z", findings: [], reason: "fixture has no advisory source" }),
  };
  const manager = new ToolchainManager({
    statePath,
    adapters: [adapter],
    logger: { event: (name, fields, level) => { events.push({ name, fields, level }); } },
  });
  return { manager, events, installed, available, statePath, setFailVerification: (value: boolean) => { failVerification = value; }, setUpdateFailure: (value: string | null) => { updateFailure = value; }, getInstalls: () => installs };
}

describe("Toolchain Manager service", () => {
  it("keeps baseline, installed, selected, available, update, and vulnerability facts separate", async () => {
    const f = fixture();
    await f.manager.select("fixture-runtime", "1.0.0");
    const result = await f.manager.inventory({ checkUpdates: true, checkVulnerabilities: true });
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value).toHaveLength(1);
    expect(result.value[0]).toMatchObject({
      component_id: "fixture-runtime",
      baseline: null,
      selected: f.installed[0],
      available: f.available,
      update: { status: "UPDATE_AVAILABLE" },
      vulnerability: { status: "INCOMPLETE" },
      verification: { identityVerified: true, functional: "PASS" },
      error: null,
    });
    expect(f.events.map((event) => event.name)).toContain("toolchain.inventory.completed");
    expect(f.events.some((event) => event.level === "DEBUG")).toBe(true);
  });

  it("checks for updates without installing or changing the selected version", async () => {
    const f = fixture();
    await f.manager.select("fixture-runtime", "1.0.0");
    const stateBefore = readFileSync(f.statePath, "utf8");
    const result = await f.manager.checkUpdates("fixture-runtime");
    expect(result.ok).toBe(true);
    expect(f.getInstalls()).toBe(0);
    expect(f.installed.map((item) => item.version)).toEqual(["1.0.0"]);
    expect(readFileSync(f.statePath, "utf8")).toBe(stateBefore);
  });

  it("installs only the exact request, verifies it, and leaves selection unchanged", async () => {
    const f = fixture();
    const result = await f.manager.install("fixture-runtime", "2.0.0");
    expect(result).toMatchObject({ ok: true, value: { installed: { version: "2.0.0" }, verification: { functional: "PASS", identityVerified: true } } });
    expect(f.installed.map((item) => item.version)).toEqual(["1.0.0", "2.0.0"]);
    expect(f.events.some((event) => event.name === "toolchain.install.started" && event.fields.requested_version === "2.0.0")).toBe(true);
  });

  it("does not report an installation as successful when verification fails", async () => {
    const f = fixture();
    f.setFailVerification(true);
    const result = await f.manager.install("fixture-runtime", "2.0.0");
    expect(result).toMatchObject({ ok: false, error: { code: "TOOLCHAIN_INSTALL_VERIFICATION_FAILED" } });
    expect(f.installed.map((item) => item.version)).toEqual(["1.0.0", "2.0.0"]);
    expect(f.events.some((event) => event.name === "toolchain.operation.failed" && event.level === "ERROR")).toBe(true);
  });

  it("selects and reverts verified installed versions while preserving both installations", async () => {
    const f = fixture();
    await f.manager.select("fixture-runtime", "1.0.0");
    await f.manager.install("fixture-runtime", "2.0.0");
    const selected = await f.manager.select("fixture-runtime", "2.0.0");
    expect(selected).toMatchObject({ ok: true, value: { selected: { version: "2.0.0" }, previous_version: "1.0.0" } });
    expect(JSON.parse(readFileSync(f.statePath, "utf8"))).toMatchObject({ schema: "cdas.toolchain_state.v1", selected: { "fixture-runtime": { version: "2.0.0", previousWorkingVersion: "1.0.0" } } });
    const reverted = await f.manager.revert("fixture-runtime");
    expect(reverted).toMatchObject({ ok: true, value: { selected: { version: "1.0.0" }, reverted_from: "2.0.0", verification: { functional: "PASS" } } });
    expect(f.installed.map((item) => item.version)).toEqual(["1.0.0", "2.0.0"]);
    expect(f.events.some((event) => event.name === "toolchain.revert.completed")).toBe(true);
  });

  it("refuses selection of an uninstalled release and does not persist it", async () => {
    const f = fixture();
    const result = await f.manager.select("fixture-runtime", "2.0.0");
    expect(result).toMatchObject({ ok: false, error: { code: "TOOLCHAIN_VERSION_NOT_INSTALLED" } });
    expect(f.events.some((event) => event.name === "toolchain.version_select.completed")).toBe(false);
  });

  it("returns an exact verified version snapshot that remains stable across later selections", async () => {
    const f = fixture();
    await f.manager.select("fixture-runtime", "1.0.0");
    const resolved = await f.manager.resolve("fixture-runtime", "1.0.0");
    expect(resolved).toMatchObject({ ok: true, value: { requested_version: "1.0.0", version: { version: "1.0.0", identity: "sha256:old" }, relationship: "EXACT_REQUEST", verification: { identityVerified: true, functional: "PASS" } } });
    await f.manager.install("fixture-runtime", "2.0.0");
    await f.manager.select("fixture-runtime", "2.0.0");
    if (resolved.ok) expect(resolved.value.version).toMatchObject({ version: "1.0.0", identity: "sha256:old" });
    expect(f.events.some((event) => event.name === "toolchain.resolve.completed" && event.fields.identity_present === true)).toBe(true);
  });

  it("does not silently install a missing requested version during resolution", async () => {
    const f = fixture();
    const result = await f.manager.resolve("fixture-runtime", "2.0.0");
    expect(result).toMatchObject({ ok: false, error: { code: "TOOLCHAIN_VERSION_NOT_INSTALLED" } });
    expect(f.getInstalls()).toBe(0);
    expect(f.installed.map((item) => item.version)).toEqual(["1.0.0"]);
  });

  it("keeps adapter error text out of structured logs while returning a failure", async () => {
    const f = fixture();
    await f.manager.select("fixture-runtime", "1.0.0");
    f.setUpdateFailure("authorization=fixture-secret");
    const result = await f.manager.checkUpdates("fixture-runtime");
    expect(result).toMatchObject({ ok: false, error: { code: "TOOLCHAIN_UPDATE_CHECK_FAILED", message: "authorization=fixture-secret" } });
    expect(JSON.stringify(f.events)).not.toContain("fixture-secret");
    expect(f.events.some((event) => event.name === "toolchain.adapter.call.failed")).toBe(true);
  });
});
