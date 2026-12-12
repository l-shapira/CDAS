import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fixedClock } from "@cdas/core";
import { testTempRoot } from "../../store/test/helpers.js";
import {
  OSV_DB_ECOSYSTEMS, OSV_SEED_FILES, SCANNER_DB_MOUNT, dependencyCheckScanArgv, prepareScannerDb, scannerDbScanConfig, scannerUpdateContainerDiagnostic, scannerUpdateContainerState, updateContainerArgs, verifyScannerUpdateMounts,
  type ScannerDbOptions, type ScannerDbTool, type UpdateOutcome, type UpdateRun,
} from "../src/scanner-db.js";

const IMAGE = `cdas-scanners@sha256:${"a".repeat(64)}`;
const T0 = "2026-10-21T15:00:00.000Z";
const at = (hours: number): string => new Date(Date.parse(T0) + hours * 3_600_000).toISOString();
const TEMP_ROOT = testTempRoot(import.meta.url);
mkdirSync(TEMP_ROOT, { recursive: true });

/** A fake updater that writes plausible database files, recording every run and what it could see. */
function fakeUpdater(behaviour: Partial<Record<ScannerDbTool, (r: UpdateRun) => Partial<UpdateOutcome>>> = {}) {
  const runs: { run: UpdateRun; scratch: Record<string, string>; seed: string[] }[] = [];
  const runUpdate = async (r: UpdateRun): Promise<UpdateOutcome> => {
    const scratch = Object.fromEntries(readdirSync(r.scratchDir).map((n) => [n, readFileSync(join(r.scratchDir, n), "utf8")]));
    runs.push({ run: r, scratch, seed: r.seedDir === null ? [] : readdirSync(r.seedDir).sort() });
    const over = behaviour[r.tool]?.(r) ?? {};
    if (over.outcome === undefined || over.outcome === "EXITED") {
      if (r.tool === "trivy") {
        mkdirSync(join(r.dbDir, "db"), { recursive: true });
        writeFileSync(join(r.dbDir, "db", "trivy.db"), `bolt ${runs.length}`);
        writeFileSync(join(r.dbDir, "db", "metadata.json"), JSON.stringify({ Version: 2, UpdatedAt: "2026-10-21T13:15:34Z", NextUpdate: "2026-10-22T13:15:34Z" }));
      } else if (r.tool === "osv-scanner") {
        for (const e of OSV_DB_ECOSYSTEMS) { mkdirSync(join(r.dbDir, "osv-scanner", e), { recursive: true }); writeFileSync(join(r.dbDir, "osv-scanner", e, "all.zip"), `zip ${e}`); }
      } else writeFileSync(join(r.dbDir, "odc.mv.db"), `h2 ${runs.length}`);
    }
    return { outcome: "EXITED", exit_code: 0, stdout: "ok", stderr: "", cleanup_verified: true, error: null, ...over };
  };
  return { runs, runUpdate };
}

let root: string;
beforeEach(() => { root = mkdtempSync(join(TEMP_ROOT, "cdas-scanner-db-")); vi.stubEnv("NVD_API_KEY", ""); });
afterEach(() => { vi.unstubAllEnvs(); });

const opts = (iso: string, u: ReturnType<typeof fakeUpdater>, extra: Partial<ScannerDbOptions> = {}): ScannerDbOptions =>
  ({ cacheRoot: root, image: IMAGE, clock: fixedClock(iso), runUpdate: u.runUpdate, ...extra });

describe("prepareScannerDb — fresh database per review", () => {
  it("downloads, records and mounts the database read-only at /opt/cdas-db, bound to its tree digest", async () => {
    const u = fakeUpdater();
    const r = await prepareScannerDb("trivy", opts(T0, u));
    expect(r.status).toBe("CURRENT");
    expect(r.reused).toBe(false);
    expect(r.mount?.target).toBe(SCANNER_DB_MOUNT);
    expect(r.mount?.sha256).toBe(r.record?.tree_sha256);
    expect(r.record).toMatchObject({ schema: "cdas.scanner_db.v1", tool: "trivy", image: IMAGE, downloaded_at: T0, exit_code: 0, nvd_api_key_used: false,
      upstream: { trivy_db_updated_at: "2026-10-21T13:15:34Z" }, source_hosts: ["mirror.gcr.io", "ghcr.io"], files: 2 });
    expect(u.runs).toHaveLength(1);
  });

  it("downloads again even when an earlier review left a valid database and record", async () => {
    const u = fakeUpdater();
    const first = await prepareScannerDb("trivy", opts(T0, u));
    const again = await prepareScannerDb("trivy", opts(at(23.9), u));
    expect(again).toMatchObject({ status: "CURRENT", reused: false });
    expect(again.mount?.source).not.toBe(first.mount?.source);
    expect(u.runs).toHaveLength(2);
  });

  it("does not reuse old-generation databases", async () => {
    const u = fakeUpdater();
    const first = await prepareScannerDb("trivy", opts(T0, u));
    const later = await prepareScannerDb("trivy", opts(at(24.1), u));
    expect(later).toMatchObject({ status: "CURRENT", reused: false });
    expect(later.record?.generation).not.toBe(first.record?.generation);
    expect(u.runs).toHaveLength(2);
    expect(existsSync(first.mount!.source)).toBe(true);
  });

  it("offline ignores an earlier downloaded database and mounts nothing", async () => {
    const u = fakeUpdater();
    await prepareScannerDb("trivy", opts(T0, u));
    const r = await prepareScannerDb("trivy", opts(at(25), u, { offline: true }));
    expect(r).toMatchObject({ status: "UNAVAILABLE", mount: null });
    expect(r.reasons.join("\n")).toMatch(/prior-review scanner databases are never reused/);
    expect(u.runs).toHaveLength(1);
  });

  it("offline with no database is UNAVAILABLE", async () => {
    const r = await prepareScannerDb("osv-scanner", opts(T0, fakeUpdater(), { offline: true }));
    expect(r).toMatchObject({ status: "UNAVAILABLE", mount: null, record: null });
    expect(r.reasons[0]).toMatch(/prior-review scanner databases are never reused/);
  });

  it("a failed fresh download is unavailable and an old database is never mounted", async () => {
    const good = fakeUpdater();
    await prepareScannerDb("trivy", opts(T0, good));
    const failing = fakeUpdater({ trivy: () => ({ exit_code: 1, stderr: "FATAL failed to download vulnerability DB" }) });
    const r = await prepareScannerDb("trivy", opts(at(30), failing));
    expect(r).toMatchObject({ status: "UNAVAILABLE", mount: null });
    expect(r.reasons.join("\n")).toMatch(/the updater exited 1: FATAL failed to download vulnerability DB/);
  });

  it("prior records are not persisted for later reuse", async () => {
    const u = fakeUpdater();
    await prepareScannerDb("trivy", opts(T0, u));
    expect(existsSync(join(root, "scanner-db", "trivy", "current.json"))).toBe(false);
    expect(u.runs).toHaveLength(1);
  });
});

describe("prepareScannerDb — tampering and malformed state", () => {
  it("a modified old database is ignored and a fresh database is downloaded", async () => {
    const u = fakeUpdater();
    const first = await prepareScannerDb("trivy", opts(T0, u));
    writeFileSync(join(first.mount!.source, "trivy.db"), "tampered");
    const offline = await prepareScannerDb("trivy", opts(at(1), u, { offline: true }));
    expect(offline.status).toBe("UNAVAILABLE");
    expect(offline.reasons.join("\n")).toMatch(/prior-review scanner databases are never reused/);
    const online = await prepareScannerDb("trivy", opts(at(1), u));
    expect(online).toMatchObject({ status: "CURRENT", reused: false });
    expect(online.mount?.source).not.toBe(first.mount?.source);
    expect(u.runs).toHaveLength(2);
  });

  it.each([["not JSON", "{"], ["wrong shape", '{"schema":"x"}']])("an old %s record is ignored", async (_n, text) => {
    mkdirSync(join(root, "scanner-db", "trivy"), { recursive: true });
    writeFileSync(join(root, "scanner-db", "trivy", "current.json"), text);
    const r = await prepareScannerDb("trivy", opts(T0, fakeUpdater(), { offline: true }));
    expect(r.status).toBe("UNAVAILABLE");
    expect(r.reasons.join("\n")).toMatch(/prior-review scanner databases are never reused/);
  });
});

describe("prepareScannerDb — updater failures never yield a database", () => {
  it.each<[string, Partial<UpdateOutcome>, RegExp]>([
    ["non-zero exit", { exit_code: 2, stderr: "boom" }, /the updater exited 2: boom/],
    ["timeout", { outcome: "TIMEOUT", exit_code: null }, /the updater TIMEOUT/],
    ["spawn error", { outcome: "SPAWN_ERROR", exit_code: null, error: "no docker" }, /the updater SPAWN_ERROR \(no docker\)/],
    ["out-of-memory kill", { exit_code: 137, stderr: "Killed" }, /exited 137/],
    ["unverified container removal", { cleanup_verified: false }, /removal could not be verified/],
  ])("%s -> UNAVAILABLE", async (_n, over, re) => {
    const r = await prepareScannerDb("trivy", opts(T0, fakeUpdater({ trivy: () => over })));
    expect(r).toMatchObject({ status: "UNAVAILABLE", mount: null });
    expect(r.reasons.join("\n")).toMatch(re);
    expect(existsSync(join(root, "scanner-db", "trivy", "current.json"))).toBe(false);
  });

  it("dependency-check never downloads the full NVD database: the updater is not called, with or without a key", async () => {
    const u = fakeUpdater();
    for (const k of [undefined, "a-key"]) {
      const r = await prepareScannerDb("dependency-check", opts(T0, u, k === undefined ? {} : { nvdApiKey: k }));
      expect(r).toMatchObject({ status: "UNAVAILABLE", mount: null });
      expect(r.reasons.join("\n")).toMatch(/never downloaded/);
    }
    expect(u.runs).toHaveLength(0);
  });

  it("osv-scanner: a missing ecosystem database is UNAVAILABLE (exit 1 alone is accepted: the seed packages have advisories)", async () => {
    const ok = await prepareScannerDb("osv-scanner", opts(T0, fakeUpdater({ "osv-scanner": () => ({ exit_code: 1 }) })));
    expect(ok.status).toBe("CURRENT");
    const partial = await prepareScannerDb("osv-scanner", opts(at(30), {
      runs: [], runUpdate: async (r) => {
        mkdirSync(join(r.dbDir, "osv-scanner", "npm"), { recursive: true }); writeFileSync(join(r.dbDir, "osv-scanner", "npm", "all.zip"), "z");
        return { outcome: "EXITED", exit_code: 1, stdout: "", stderr: "", cleanup_verified: true, error: null };
      },
    }));
    expect(partial.status).toBe("UNAVAILABLE");
    expect(partial.reasons.join("\n")).toMatch(/did not download a database for: Go, Maven, NuGet, Packagist, PyPI, RubyGems, crates\.io/);
  });

  it("only trivy exit 0 counts; exit 1 from trivy is a failure", async () => {
    const r = await prepareScannerDb("trivy", opts(T0, fakeUpdater({ trivy: () => ({ exit_code: 1 }) })));
    expect(r.status).toBe("UNAVAILABLE");
  });
});

describe("the update boundary: network, but nothing from the reviewed repository", () => {
  it("preserves Docker OOM and external-kill evidence for updater failures", () => {
    const oom = scannerUpdateContainerState(JSON.stringify({ Status: "exited", ExitCode: 137, OOMKilled: true, Error: "", FinishedAt: "2026-11-30T13:48:21Z" }));
    expect(oom).toMatchObject({ status: "exited", exitCode: 137, oomKilled: true });
    expect(scannerUpdateContainerDiagnostic(oom, 137)).toMatch(/OOMKilled=true/);
    const externalKill = scannerUpdateContainerState(JSON.stringify({ Status: "exited", ExitCode: 137, OOMKilled: false }));
    expect(scannerUpdateContainerDiagnostic(externalKill, 137)).toMatch(/OOMKilled=false.*SIGKILL/);
    expect(scannerUpdateContainerState("not json")).toBeNull();
    expect(scannerUpdateContainerDiagnostic(null, 137)).toBeNull();
  });

  it("osv-scanner's updater sees only CDAS's fixed seed lockfiles", async () => {
    const u = fakeUpdater();
    await prepareScannerDb("osv-scanner", opts(T0, u));
    expect(u.runs[0]!.seed).toEqual(Object.keys(OSV_SEED_FILES).sort());
    expect(u.runs[0]!.run.argv).toContain("/seed");
  });

  it("the update container mounts /db and /scratch (and /seed read-only), never /work, and uses the bridge network", () => {
    const args = updateContainerArgs("n", { tool: "osv-scanner", image: IMAGE, argv: ["osv-scanner", "scan"], env: { B: "2", A: "1" }, dbDir: "D", scratchDir: "S", seedDir: "E", timeoutMs: 1, memoryMb: 4096 });
    const mounts = args.flatMap((a, i) => (a === "-v" ? [args[i + 1]] : []));
    expect(mounts).toEqual(["D:/db:rw", "S:/scratch:rw", "E:/seed:ro"]);
    expect(args.join(" ")).not.toMatch(/\/work/);
    expect(args.slice(args.indexOf("--network"), args.indexOf("--network") + 2)).toEqual(["--network", "bridge"]);
    for (const f of ["--read-only", "--cap-drop", "no-new-privileges", "--pids-limit"]) expect(args).toContain(f);
    expect(args.slice(args.indexOf("--user"), args.indexOf("--user") + 2)).toEqual(["--user", "1000:1000"]);
    expect(args.filter((a) => a.startsWith("A=") || a.startsWith("B="))).toEqual(["A=1", "B=2"]);
  });

  it("accepts only the exact scanner-update host binds and access modes; seed is optional and read-only", () => {
    const run = { dbDir: join(root, "db"), scratchDir: join(root, "scratch"), seedDir: join(root, "seed") };
    const actual = JSON.stringify([
      { Type: "bind", Source: run.dbDir, Destination: "/db", RW: true },
      { Type: "bind", Source: run.scratchDir, Destination: "/scratch", RW: true },
      { Type: "bind", Source: run.seedDir, Destination: "/seed", RW: false },
      { Type: "tmpfs", Source: "", Destination: "/tmp", RW: true },
    ]);
    expect(verifyScannerUpdateMounts(actual, run)).toBe(true);
    expect(verifyScannerUpdateMounts(JSON.stringify([
      { Type: "bind", Source: "C:\\wrong", Destination: "/db", RW: true },
      { Type: "bind", Source: run.scratchDir, Destination: "/scratch", RW: true },
      { Type: "bind", Source: run.seedDir, Destination: "/seed", RW: false },
    ]), run)).toBe(false);
    expect(verifyScannerUpdateMounts(JSON.stringify([
      { Type: "bind", Source: run.dbDir, Destination: "/db", RW: false },
      { Type: "bind", Source: run.scratchDir, Destination: "/scratch", RW: true },
      { Type: "bind", Source: run.seedDir, Destination: "/seed", RW: false },
    ]), run)).toBe(false);
    expect(verifyScannerUpdateMounts(JSON.stringify([
      { Type: "bind", Source: run.dbDir, Destination: "/db", RW: true },
      { Type: "bind", Source: run.scratchDir, Destination: "/scratch", RW: true },
    ]), { ...run, seedDir: null })).toBe(true);
    expect(verifyScannerUpdateMounts("not json", run)).toBe(false);
  });

  it("the key is never given to trivy or osv-scanner", async () => {
    const u = fakeUpdater();
    await prepareScannerDb("trivy", opts(T0, u, { nvdApiKey: "k" }));
    expect(u.runs[0]!.scratch).toEqual({});
  });

  it("refuses a relative cache root and a tag-only image before running anything", async () => {
    const u = fakeUpdater();
    expect((await prepareScannerDb("trivy", opts(T0, u, { cacheRoot: "rel" }))).status).toBe("UNAVAILABLE");
    expect((await prepareScannerDb("trivy", opts(T0, u, { image: "cdas-scanners:latest" }))).reasons[0]).toMatch(/not digest-pinned/);
    expect(u.runs).toHaveLength(0);
  });
});

describe("dependency-check offline scan command", () => {
  it("links the read-only database into a tmpfs data directory, disables online analyzers, and prints only the report on stdout", () => {
    const [sh, c, script] = dependencyCheckScanArgv(["/work", "/work/src/app"]);
    expect([sh, c]).toEqual(["/bin/sh", "-c"]);
    expect(script).toContain("for f in /opt/cdas-db/*; do ln -s \"$f\" /tmp/dc/ || exit 90; done");
    expect(script).toContain("--scan '/work' --scan '/work/src/app' --format JSON --out /tmp/out --data /tmp/dc --noupdate --disableOssIndex --disableNodeAudit --disableYarnAudit --disablePnpmAudit --disableCentral >&2");
    expect(script).toContain("[ -f /tmp/out/dependency-check-report.json ] || exit 91");
    expect(script).not.toContain("--data /opt/cdas-db");
  });

  it.each(["/etc", "/work/../etc", "/work/a b", "/work/'x", "/work;rm"])("refuses the target %s", (t) => {
    expect(() => dependencyCheckScanArgv([t])).toThrow(/unsafe dependency-check scan target/);
  });
});

describe("offline scan configuration", () => {
  it("every scanner reads the mounted database and is told not to update it", () => {
    expect(scannerDbScanConfig("trivy").args).toEqual(["--cache-dir", "/opt/cdas-db", "--skip-db-update", "--skip-java-db-update", "--offline-scan", "--cache-backend", "memory"]);
    expect(scannerDbScanConfig("osv-scanner")).toEqual({ args: ["--experimental-offline", "--experimental-all-packages"], env: { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: "/opt/cdas-db" } });
    expect(scannerDbScanConfig("dependency-check").args).toEqual(expect.arrayContaining(["--noupdate", "--disableOssIndex"]));
  });
});
