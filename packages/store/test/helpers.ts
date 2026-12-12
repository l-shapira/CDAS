import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "../../mcp/src/config.js";

/** Test scratch lives under the configured CDAS data root; fixture trees stay separate from the checkout and OS temp. */
export const TEMP_ROOT = testTempRoot(import.meta.url);

/** Resolve fixtures from test overrides, then the selected CDAS config, then CDAS_TEMP_DIR, then the per-user app default. */
export function testTempRoot(fromUrl: string): string {
  const runRoot = process.env.CDAS_TEST_TEMP_ROOT;
  if (runRoot !== undefined && runRoot !== "") {
    if (!isAbsolute(runRoot)) throw new Error("CDAS_TEST_TEMP_ROOT must be absolute; refusing to fall back to another temp directory");
    return runRoot;
  }
  const testTemp = process.env.CDAS_TEST_TEMP;
  if (testTemp !== undefined && testTemp !== "") {
    if (!isAbsolute(testTemp)) throw new Error("CDAS_TEST_TEMP must be absolute; refusing to fall back to another temp directory");
    return join(testTemp, "vitest");
  }
  const config = loadConfig([], process.env);
  if (config.temp_dir) return join(config.temp_dir, "vitest");
  const repo = join(dirname(fileURLToPath(fromUrl)), "..", "..", "..");
  throw new Error(`selected CDAS configuration did not resolve temp storage for '${basename(repo)}'`);
}

/** A stable, repository-specific path in the external test scratch area. */
export function testTempPath(fromUrl: string, path: string): string {
  return join(testTempRoot(fromUrl), ...path.split(/[\\/]/).filter(Boolean));
}

export function tempDir(prefix: string): string {
  mkdirSync(TEMP_ROOT, { recursive: true });
  return mkdtempSync(join(TEMP_ROOT, `${prefix}-`));
}

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: "fixture", GIT_AUTHOR_EMAIL: "fixture@example", GIT_AUTHOR_DATE: "2026-01-01T00:00:00Z",
  GIT_COMMITTER_NAME: "fixture", GIT_COMMITTER_EMAIL: "fixture@example", GIT_COMMITTER_DATE: "2026-01-01T00:00:00Z",
};

export function git(cwd: string, ...args: string[]): string {
  return execFileSync("git", ["-c", "core.autocrlf=false", "-c", "init.defaultBranch=main", ...args],
    { cwd, env: GIT_ENV, encoding: "utf8", windowsHide: true });
}

export function write(root: string, files: Record<string, string>): void {
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(dirname(join(root, p)), { recursive: true });
    writeFileSync(join(root, p), c);
  }
}

/** Committed fixture repo with deterministic commit ids. */
export function fixtureRepo(files: Record<string, string>): string {
  const root = tempDir("repo");
  git(root, "init", "-q");
  write(root, files);
  git(root, "add", "-A");
  git(root, "commit", "-q", "-m", "fixture");
  return root;
}
