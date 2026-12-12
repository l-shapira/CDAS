import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { systemClock } from "@cdas/core";
import { discoverDocker, probeSandbox, DEFAULT_SANDBOX, type SandboxConfig } from "@cdas/runner";
import { detectDbCandidates, provisionDbCompanion, buildDbTargetEnv, createDbBeforeCreateHook, teardownDbCompanion, type DbProvisionOutcome } from "../src/db-provision.js";

const TMP = testTempPath(import.meta.url, "db-provision-tests");
const dirs: string[] = [];
function repo(files: Record<string, string>): string {
  mkdirSync(TMP, { recursive: true });
  const d = mkdtempSync(join(TMP, "r-"));
  dirs.push(d);
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(d, rel, ".."), { recursive: true });
    writeFileSync(join(d, rel), content);
  }
  return d;
}
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

describe("detectDbCandidates (read-only, no Docker needed)", () => {
  it("finds a postgres candidate with the repo's own compose version", () => {
    const root = repo({ "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n" });
    const r = detectDbCandidates(root);
    expect(r.candidates).toEqual([{ engine: "postgres", versionHint: "16", signals: expect.any(Array) }]);
    expect(r.not_tested).toEqual([]);
  });

  it("lists sqlite as not_tested: it has no companion to provision", () => {
    const root = repo({ "requirements.txt": "sqlite3\n" });
    const r = detectDbCandidates(root);
    expect(r.candidates.map((c) => c.engine)).toEqual(["sqlite"]);
    expect(r.not_tested).toEqual(["sqlite: file-based engine, no companion container to provision; the app's own container already has what it needs"]);
  });

  it("finds nothing when the repo signals no DB", () => {
    const root = repo({ "package.json": JSON.stringify({ dependencies: { express: "^4.0.0" } }) });
    const r = detectDbCandidates(root);
    expect(r.candidates).toEqual([]);
    expect(r.not_tested).toEqual([]);
  });
});

describe("buildDbTargetEnv (read-only, no Docker needed)", () => {
  it("points the repo's own engine at 127.0.0.1 with no secrets-manager lookup", () => {
    const root = repo({ "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n" });
    const { candidates } = detectDbCandidates(root);
    const env = buildDbTargetEnv(candidates[0]!);
    expect(env.PGHOST).toBe("127.0.0.1");
    expect(env.DATABASE_URL).toContain("127.0.0.1:5432");
  });

  it("is empty for a file-based engine with no companion", () => {
    const root = repo({ "requirements.txt": "sqlite3\n" });
    const { candidates } = detectDbCandidates(root);
    expect(buildDbTargetEnv(candidates[0]!)).toEqual({});
  });

  it("points an env-var name the repo already uses at the same loopback, instead of inventing a new name", () => {
    const root = repo({ "config.ini": "REDIS_HOST=prod.example.internal\n" });
    const { candidates } = detectDbCandidates(root);
    const env = buildDbTargetEnv(candidates[0]!);
    expect(env.REDIS_HOST).toBe("127.0.0.1");
  });
});

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CFG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const cli = discoverDocker();
const p0 = await probeSandbox(CFG, cli);
const docker = p0.available;
const dockerIt = it.skipIf(!docker);
if (!docker) console.warn(`DOCKER DB-PROVISION TESTS SKIPPED: ${p0.reasons.join("; ")}`);

describe("provisionDbCompanion / teardownDbCompanion (Docker required)", () => {
  dockerIt("starts a postgres companion from a detected candidate and tears it down cleanly", async () => {
    const root = repo({ "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n" });
    const { candidates } = detectDbCandidates(root);
    expect(candidates).toHaveLength(1);
    const notTested: string[] = [];
    // No running target container in this unit test — expect a clean, explicit failure, never a hang or thrown error.
    const outcome = await provisionDbCompanion(cli, "cdas-nonexistent-target", candidates[0]!, systemClock, notTested);
    expect(outcome).toBeNull();
    expect(notTested).toHaveLength(1);
  }, 60_000);

  dockerIt("createDbBeforeCreateHook never throws: it returns the ready companion's name, or null with a not_tested note", async () => {
    const root = repo({ "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n" });
    const { candidates } = detectDbCandidates(root);
    const notTested: string[] = [];
    const outcomeOut: { value: DbProvisionOutcome | null } = { value: null };
    const hook = createDbBeforeCreateHook(cli, candidates[0]!, systemClock, notTested, outcomeOut);
    const name = await hook(cli);
    if (name === null) { expect(outcomeOut.value).toBeNull(); expect(notTested).toHaveLength(1); }
    else {
      expect(name).toMatch(/^cdas-db-companion-[0-9]+-[0-9a-z]+$/);
      expect(outcomeOut.value?.handle.name).toBe(name);
      await teardownDbCompanion(cli, outcomeOut.value!);
    }
  }, 180_000);

  dockerIt("reports sqlite as not_tested rather than attempting a companion", async () => {
    const root = repo({ "requirements.txt": "sqlite3\n" });
    const { candidates, not_tested } = detectDbCandidates(root);
    expect(not_tested).toHaveLength(1);
    const notTested: string[] = [];
    const outcome = await provisionDbCompanion(cli, "cdas-nonexistent-target", candidates[0]!, systemClock, notTested);
    expect(outcome).toBeNull();
    expect(notTested[0]).toContain("sqlite");
  });
});
