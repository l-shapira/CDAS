import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { logEvent } from "./run-log.js";

/**
 * Build identity: which compiled code is this server actually running? SHA-256 over the sorted (path, content hash) of every
 * compiled `.js` file under `packages/<pkg>/dist`, first 16 hex characters. A report that names its build id can be tied to the
 * build that produced it, so a result written by an older build is never mistaken for a result of the current one. If the build
 * cannot be read the id is `UNKNOWN` and a WARN is logged; this never fails a call.
 */

const MAX_FILES = 20000;
const MAX_FILE_BYTES = 32 * 1024 * 1024;

function jsFiles(dir: string, out: string[]): void {
  let names: string[];
  try { names = readdirSync(dir).sort(); } catch (e) { logEvent("build_id.unreadable_dir", { dir, error: e instanceof Error ? e.message : String(e) }, "WARN"); return; }
  for (const name of names) {
    if (out.length >= MAX_FILES) return;
    const p = join(dir, name);
    let st;
    try { st = statSync(p); } catch (e) { logEvent("build_id.unreadable_file", { path: p, error: e instanceof Error ? e.message : String(e) }, "WARN"); continue; }
    if (st.isDirectory()) jsFiles(p, out);
    else if (st.isFile() && name.endsWith(".js") && st.size <= MAX_FILE_BYTES) out.push(p);
  }
}

/** Depends only on the files under each package's dist folder. Returns `UNKNOWN` when there are none or they cannot be read. */
export function computeBuildId(packagesDir: string): string {
  try {
    const files: string[] = [];
    for (const pkg of readdirSync(packagesDir).sort()) {
      const dist = join(packagesDir, pkg, "dist");
      if (existsSync(dist)) jsFiles(dist, files);
    }
    if (files.length === 0) { logEvent("build_id.no_dist", { packagesDir }, "WARN"); return "UNKNOWN"; }
    const h = createHash("sha256");
    for (const f of files.map((p) => p.replace(/\\/g, "/")).sort()) {
      h.update(`${relative(packagesDir, f).replace(/\\/g, "/")}:${createHash("sha256").update(readFileSync(f)).digest("hex")}\n`);
    }
    return h.digest("hex").slice(0, 16);
  } catch (e) {
    logEvent("build_id.failed", { packagesDir, error: e instanceof Error ? e.message : String(e) }, "WARN");
    return "UNKNOWN";
  }
}

let cached: string | undefined;
/** The build id of the running server, computed once. Both `src/` and `dist/` sit two levels under `packages/`. */
export function buildId(): string {
  if (cached === undefined) cached = computeBuildId(join(dirname(fileURLToPath(import.meta.url)), "..", ".."));
  return cached;
}
/** Test hook: forget the cached value. */
export function resetBuildIdForTests(): void { cached = undefined; }

export interface DedeArtifactIdentity { version: string; distribution_sha256: string }
let dedeArtifact: DedeArtifactIdentity | null | undefined;

/** Hash the installed distribution next to the entry point this service imports. */
export function loadedDedeArtifact(): DedeArtifactIdentity | null {
  if (dedeArtifact !== undefined) return dedeArtifact;
  try {
    const dist = dirname(fileURLToPath(import.meta.resolve("@cdas/dede")));
    const metadata = JSON.parse(readFileSync(join(dist, "..", "package.json"), "utf8")) as { name?: string; version?: string };
    if (metadata.name !== "@cdas/dede" || !metadata.version) throw new Error("Invalid DEDE package metadata");
    const files = readdirSync(dist, { recursive: true, withFileTypes: true })
      .filter(entry => entry.isFile()).map(entry => join(entry.parentPath, entry.name));
    if (!files.length) throw new Error("Empty DEDE distribution");
    const hash = createHash("sha256");
    for (const file of files.map(file => relative(dist, file).replaceAll("\\", "/")).sort()) {
      hash.update(`${file}:${createHash("sha256").update(readFileSync(join(dist, file))).digest("hex")}\n`);
    }
    dedeArtifact = { version: metadata.version, distribution_sha256: hash.digest("hex") };
  } catch (error) {
    logEvent("build_id.dede_artifact_unavailable", { error: String(error) }, "WARN");
    dedeArtifact = null;
  }
  return dedeArtifact;
}
