import { describe, expect, it } from "vitest";
import { mkdirSync, utimesSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tempDir } from "./fixtures.js";

/**
 * scripts/build-roslyn.mjs checks that the pinned packages are already on disk before it lets NuGet fetch anything.
 * These tests build small fixture folders and check the answer; nothing here runs dotnet or touches the network.
 */

type Status = { complete: true; pinned: number } | { complete: false; why: string };
const modulePath = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "scripts", "restore-status.mjs");
const load = async (): Promise<(proj: string) => Status> => (await import(pathToFileURL(modulePath).href) as { restoreStatus: (proj: string) => Status }).restoreStatus;

const LOCK = { version: 1, dependencies: { "net8.0": { "Some.Package": { type: "Direct", resolved: "1.2.3" }, "Other.Package": { type: "Transitive", resolved: "4.5.6" } } } };

/** Builds a project folder, a package folder, and the three files a restore leaves. */
function fixture(opts: { missing?: string; stale?: "lock" | "csproj"; assets?: string } = {}) {
  const proj = tempDir("restore-proj");
  const packages = tempDir("restore-pkgs");
  mkdirSync(join(proj, "obj"), { recursive: true });
  writeFileSync(join(proj, "CdasRoslyn.csproj"), "<Project />");
  writeFileSync(join(proj, "packages.lock.json"), JSON.stringify(LOCK));
  const libs: Record<string, unknown> = {};
  for (const [name, version] of [["Some.Package", "1.2.3"], ["Other.Package", "4.5.6"]] as const) {
    libs[`${name}/${version}`] = { type: "package", path: `${name.toLowerCase()}/${version}` };
    if (opts.missing !== name) mkdirSync(join(packages, name.toLowerCase(), version), { recursive: true });
  }
  writeFileSync(join(proj, "obj", "project.assets.json"), opts.assets ?? JSON.stringify({ version: 3, libraries: libs, packageFolders: { [packages]: {} } }));
  const old = new Date(Date.now() - 60_000);
  const recent = new Date();
  utimesSync(join(proj, "CdasRoslyn.csproj"), opts.stale === "csproj" ? recent : old, opts.stale === "csproj" ? recent : old);
  utimesSync(join(proj, "packages.lock.json"), opts.stale === "lock" ? new Date(Date.now() + 60_000) : old, opts.stale === "lock" ? new Date(Date.now() + 60_000) : old);
  utimesSync(join(proj, "obj", "project.assets.json"), new Date(Date.now() - 30_000), new Date(Date.now() - 30_000));
  return proj;
}

describe("restoreStatus: check what is on disk before anything is fetched", () => {
  it("is complete when every pinned package is in a package folder the restore file names", async () => {
    expect(await load().then((f) => f(fixture()))).toEqual({ complete: true, pinned: 2 });
  });

  it("is not complete when one pinned package folder is missing, and names it", async () => {
    const r = (await load())(fixture({ missing: "Other.Package" }));
    expect(r.complete).toBe(false);
    expect(!r.complete && r.why).toMatch(/1 pinned package\(s\) are not on disk: Other\.Package\/4\.5\.6/);
  });

  it("is not complete when no restore has been done", async () => {
    const r = (await load())(tempDir("restore-empty"));
    expect(r).toMatchObject({ complete: false });
    expect(!r.complete && r.why).toMatch(/no restore has been done/);
  });

  it("is not complete when the lock or the project changed after the restore", async () => {
    const f = await load();
    expect((f(fixture({ stale: "lock" })) as { why: string }).why).toMatch(/packages\.lock\.json is newer/);
    expect((f(fixture({ stale: "csproj" })) as { why: string }).why).toMatch(/CdasRoslyn\.csproj is newer/);
  });

  it("does not trust a restore file that is damaged or in an unexpected shape", async () => {
    const f = await load();
    expect((f(fixture({ assets: "{ not json" })) as { why: string }).why).toMatch(/could not be read/);
    expect((f(fixture({ assets: JSON.stringify({ libraries: [] }) })) as { why: string }).why).toMatch(/not in the expected format/);
  });
});
