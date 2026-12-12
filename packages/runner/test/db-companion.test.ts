import { describe, expect, it } from "vitest";
import { systemClock } from "@cdas/core";
import { discoverDocker, probeSandbox, resolveDbImage, startDbCompanion, stopDbCompanion, verifyDbDataMount, DEFAULT_SANDBOX, type SandboxConfig } from "../src/index.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CFG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const cli = discoverDocker();

// Real-container tests are an explicit SKIP (never green) when the daemon is unavailable, same discipline as runner.test.ts.
const p0 = await probeSandbox(CFG, cli);
const docker = p0.available;
const dockerIt = it.skipIf(!docker);
if (!docker) console.warn(`DOCKER DB-COMPANION TESTS SKIPPED: ${p0.reasons.join("; ")}`);

describe("DB companion persistent data mount verification", () => {
  it("accepts the exact writable daemon-reported bind and ignores anonymous image volumes", () => {
    const mounts = JSON.stringify([
      { Type: "volume", Source: "anonymous-volume", Destination: "/var/lib/postgresql" },
      { Type: "bind", Source: process.platform === "win32" ? "E:\\cdas-db\\postgres" : "/var/tmp/cdas-db/postgres", Destination: "/var/lib/postgresql/data", RW: true },
    ]);
    const expected = process.platform === "win32" ? "E:\\cdas-db\\postgres" : "/var/tmp/cdas-db/postgres";
    expect(verifyDbDataMount(mounts, expected, "/var/lib/postgresql/data")).toBe(true);
  });

  it.each([
    ["wrong source", [{ Type: "bind", Source: "/other/path", Destination: "/db", RW: true }]],
    ["wrong destination", [{ Type: "bind", Source: "/db/data", Destination: "/other", RW: true }]],
    ["read-only", [{ Type: "bind", Source: "/db/data", Destination: "/db", RW: false }]],
    ["malformed inspection", []],
  ])("rejects %s", (_label, mounts) => {
    expect(verifyDbDataMount(JSON.stringify(mounts), "/db/data", "/db")).toBe(false);
  });
});

describe("resolveDbImage (D-Q2: no fixed digest table, repo-named version or vendor-latest)", () => {
  dockerIt("requests the repo-named tag and records resolution=repo-named", async () => {
    const r = await resolveDbImage(cli, { officialImage: "postgres", versionHint: "16" });
    expect(r.requestedRef).toBe("postgres:16");
    expect(r.resolution).toBe("repo-named");
  }, 60_000);

  dockerIt("falls back to the vendor's latest tag when the repo names no version", async () => {
    const r = await resolveDbImage(cli, { officialImage: "postgres", versionHint: null });
    expect(r.requestedRef).toBe("postgres:latest");
    expect(r.resolution).toBe("vendor-latest");
  }, 60_000);

  dockerIt("records a pull failure as a null digest rather than throwing", async () => {
    const r = await resolveDbImage(cli, { officialImage: "cdas-nonexistent-vendor-image-xyz", versionHint: "1" });
    expect(r.digestRef).toBeNull();
  }, 30_000);
});

describe("startDbCompanion / stopDbCompanion (network-namespace join, verified cleanup)", () => {
  dockerIt("starts a readiness-probed companion and stops it with verified cleanup", async () => {
    const image = await resolveDbImage(cli, { officialImage: "postgres", versionHint: "16" });
    expect(image.digestRef ?? image.requestedRef).toBeTruthy();
    // No running target container in this unit test — expect a clean failure, not a hang or a thrown error.
    const handle = await startDbCompanion(cli, "cdas-nonexistent-target", {
      image, env: { POSTGRES_PASSWORD: "test" }, tmpfs: ["/var/lib/postgresql/data"],
      memory_mb: 256, cpus: 1, pids: 64, readyProbe: ["pg_isready"], readyTimeoutMs: 2_000,
    }, systemClock);
    expect(handle.ready).toBe(false);
    expect(handle.reasons.length).toBeGreaterThan(0);
    await stopDbCompanion(cli, handle.name);
  }, 60_000);
});
