import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { testTempRoot } from "../../store/test/helpers.js";
import { dockerToolchainAdapters } from "../src/toolchain-docker.js";
import { baselineToolchainInventory, ToolchainManager } from "../src/toolchain-manager.js";
import { fixedClock } from "@cdas/core";
import type { AdvisoryTransport } from "../src/advisory-verifier.js";
import { dockerCheckedRunAsync } from "../src/docker-run.js";

const root = mkdtempSync(join(testTempRoot(import.meta.url), "adapter-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

function fixture() {
  const installed = new Set<string>();
  const calls: string[][] = [];
  let failInstall = false;
  let failVersion = false;
  const catalog = baselineToolchainInventory().filter((b) => b.name === "Node.js");
  const command = async (args: readonly string[]) => {
    calls.push([...args]);
    if (args[0] === "info") return { stdout: "linux", stderr: "" };
    if (args[0] === "manifest") return { stdout: '{"schemaVersion":2}', stderr: "" };
    if (args[0] === "pull") { if (failInstall) throw new Error("interrupted installation"); installed.add(args.at(-1)!); }
    if (args[0] === "image") {
      const image = args[2]!;
      if (!installed.has(image)) throw new Error("no such image");
      return { stdout: JSON.stringify({ Id: image.split("@")[1], Os: "linux", Architecture: "amd64", RepoDigests: [image] }), stderr: "" };
    }
    if (args[0] === "run") {
      const source = catalog.find((b) => b.image!.endsWith(args.at(-2)!));
      return { stdout: failVersion ? "v0.0.0" : `v${source!.version}`, stderr: "" };
    }
    return { stdout: "", stderr: "" };
  };
  const adapter = dockerToolchainAdapters(root, command).find((a) => a.id === catalog[0]!.id)!;
  const manager = new ToolchainManager({ statePath: join(root, `state-${Math.random()}.json`), adapters: [adapter] });
  return { adapter, manager, calls, catalog, setFailInstall: () => { failInstall = true; }, setFailVersion: () => { failVersion = true; } };
}

describe("production Docker Toolchain adapter (controlled Docker transport)", () => {
  it("T01/T02 provisions and verifies a missing exact baseline image through the manager", async () => {
    const f = fixture();
    const baseline = f.catalog[0]!;
    expect(await f.manager.ensure(baseline.id, baseline.version, true)).toMatchObject({ ok: true, value: { version: { version: baseline.version }, verification: { functional: "PASS" } } });
    expect(f.calls.some((a) => a[0] === "pull" && a.at(-1) === baseline.image)).toBe(true);
    expect(f.calls.some((a) => a[0] === "run" && a.at(-2) === baseline.image!.split("@")[1])).toBe(true);
  });
  it("T03/T04/T06/T11 selects alternate versions, retains both and reselects the earlier one", async () => {
    const f = fixture(); const [current, earlier] = f.catalog;
    for (const v of [current!, earlier!]) expect((await f.manager.install(current!.id, v.version)).ok).toBe(true);
    expect((await f.manager.select(current!.id, earlier!.version)).ok).toBe(true);
    expect(await f.manager.resolve(current!.id)).toMatchObject({ ok: true, value: { version: { version: earlier!.version } } });
    expect((await f.adapter.discoverInstalled()).length).toBe(2);
    expect((await f.manager.select(current!.id, current!.version)).ok).toBe(true);
    expect((await f.manager.revert(current!.id)).ok).toBe(true);
  });
  it("T05 rejects an unavailable version without substituting or pulling", async () => {
    const f = fixture();
    expect(await f.manager.install(f.adapter.id, "0.0.0")).toMatchObject({ ok: false, error: { code: "TOOLCHAIN_VERSION_UNAVAILABLE" } });
    expect(f.calls.some((a) => a[0] === "pull")).toBe(false);
  });
  it("T07/T08/T09 checks upstream and installs an update only when enabled", async () => {
    const f = fixture(); const [current, earlier] = f.catalog;
    await f.manager.install(f.adapter.id, earlier!.version); await f.manager.select(f.adapter.id, earlier!.version);
    const pulls = f.calls.filter((a) => a[0] === "pull").length;
    expect((await f.manager.update(f.adapter.id, false)).ok).toBe(true);
    expect(f.calls.filter((a) => a[0] === "pull")).toHaveLength(pulls);
    expect((await f.manager.update(f.adapter.id, true)).ok).toBe(true);
    expect(await f.manager.resolve(f.adapter.id)).toMatchObject({ ok: true, value: { version: { version: current!.version } } });
  });
  it("T10 retains the previous working selection after an interrupted installation", async () => {
    const f = fixture(); const [current, earlier] = f.catalog;
    await f.manager.install(f.adapter.id, earlier!.version); await f.manager.select(f.adapter.id, earlier!.version);
    f.setFailInstall(); expect((await f.manager.install(f.adapter.id, current!.version)).ok).toBe(false);
    expect(await f.manager.resolve(f.adapter.id)).toMatchObject({ ok: true, value: { version: { version: earlier!.version } } });
  });
  it("refuses an image whose executed runtime version differs from its catalog identity", async () => {
    const f = fixture(); f.setFailVersion();
    expect(await f.manager.install(f.adapter.id, f.catalog[0]!.version)).toMatchObject({ ok: false, error: { code: "TOOLCHAIN_INSTALL_VERIFICATION_FAILED" } });
  });
  it("T13 matches the exact scanner version through the real advisory adapter with recorded upstream responses", async () => {
    const exchanges = JSON.parse(readFileSync(join(import.meta.dirname, "fixtures", "advisory", "scanners-2026-10-21.json"), "utf8")) as Array<{ method: string; url: string; body: string | null; status: number; response: string }>;
    const transport: AdvisoryTransport = async (request) => {
      const exchange = exchanges.find((e) => e.method === request.method && e.url === request.url && (e.body ?? "") === (request.body ?? ""));
      if (!exchange) throw new Error("unmatched recorded advisory request");
      return { status: exchange.status, body: exchange.response };
    };
    const adapter = dockerToolchainAdapters(join(root, "advisory-replay"), undefined, { transport, clock: fixedClock("2026-10-21T15:00:00.000Z"), sleep: async () => {} }).find((a) => a.id === "cdas.supply_chain.trivy")!;
    const baseline = baselineToolchainInventory().find((b) => b.id === adapter.id)!;
    const result = await adapter.checkVulnerabilities!({ id: adapter.id, version: baseline.version, source: baseline.image!, identity: "", platform: baseline.platform });
    expect(result.status).toBe("FINDINGS");
    expect(result.findings).toEqual(expect.arrayContaining([expect.objectContaining({ subject: adapter.id, version: "0.76.0", id: "CVE-2026-33634" })]));
  });
  it("T14 reports unavailable advisory sources as INCOMPLETE", async () => {
    const adapter = dockerToolchainAdapters(join(root, "advisory-down"), undefined, { transport: async () => { throw new Error("controlled source outage"); }, sleep: async () => {}, timeoutMs: 100 }).find((a) => a.id === "cdas.supply_chain.trivy")!;
    const result = await adapter.checkVulnerabilities!({ id: adapter.id, version: "v0.76.0", source: "fixture", identity: "", platform: "linux/amd64" });
    expect(result.status).toBe("INCOMPLETE");
    expect(result.findings).toEqual([]);
  });
});

it.skipIf(process.env.CDAS_TOOLCHAIN_WINDOWS_INTEGRATION !== "1")("T07 real MCR discovery, exact provisioning and runtime verification", async () => {
  const adapter = dockerToolchainAdapters(root).find((a) => a.id === "dotnet-sdk-8.0.426-windows-ltsc2019")!;
  expect((await adapter.discoverAvailable()).map((t) => t.version)).toContain("8.0.426");
  const installed = await adapter.install("8.0.426");
  expect(await adapter.verify(installed)).toMatchObject({ identityVerified: true, functional: "PASS" });
}, 300_000);

it.skipIf(process.env.CDAS_INTEGRATION !== "1")("T01/T04 real upstream provisioning after controlled missing-local-image discovery", async () => {
  const id = "node-26.12.1";
  const catalog = baselineToolchainInventory().filter((b) => b.name === "Node.js");
  for (const requested of catalog) {
    let missing = catalog.length; let pulls = 0;
    const command = async (args: readonly string[]) => {
      if (args[0] === "image" && missing > 0) { missing--; throw new Error("controlled fresh local installation"); }
      if (args[0] === "pull") pulls++;
      return dockerCheckedRunAsync(args);
    };
    const adapter = dockerToolchainAdapters(root, command).find((a) => a.id === id)!;
    expect((await adapter.discoverAvailable()).map((t) => t.version)).toContain(requested.version);
    const manager = new ToolchainManager({ statePath: join(root, `live-${requested.version}.json`), adapters: [adapter] });
    const result = await manager.ensure(id, requested.version, true);
    expect(result, JSON.stringify(result)).toMatchObject({ ok: true, value: { requested_version: requested.version, version: { version: requested.version }, verification: { functional: "PASS", identityVerified: true } } });
    expect(pulls).toBe(1);
  }
}, 300_000);
