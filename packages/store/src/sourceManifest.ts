import { createHash } from "node:crypto";
import { existsSync, lstatSync, openSync, readdirSync, readFileSync, readlinkSync, readSync, closeSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { z } from "zod";
import { canonicalJson, DEFAULT_LIMITS, enforceCodebaseFileLimit, enforceLimit, isCodebaseEntry, /* unused: isCodebaseFile, */ sha256Hex, type Limits } from "@cdas/core";

function streamSha256(absPath: string): string {
  const hash = createHash("sha256");
  const fd = openSync(absPath, "r");
  const buf = Buffer.alloc(128 * 1024);
  let bytesRead = 0;
  try {
    while ((bytesRead = readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, bytesRead));
    }
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

/**
 * Canonical Non-Git Source Manifest (Stage 12, §6.2 & §21).
 * Schema: cdas.source_manifest.v1
 * Deterministic source identity for local non-git workspaces with two-pass concurrency detection.
 */

export const SOURCE_MANIFEST_SCHEMA = "cdas.source_manifest.v1";

export const SourceManifestEntrySchema = z.discriminatedUnion("entryType", [
  z.strictObject({
    path: z.string().min(1),
    entryType: z.literal("FILE"),
    mode: z.string().regex(/^0[0-7]{3}$/),
    contentDigest: z.string().regex(/^[0-9a-f]{64}$/),
  }),
  z.strictObject({
    path: z.string().min(1),
    entryType: z.literal("SYMLINK"),
    target: z.string().min(1),
  }),
]);
export type SourceManifestEntry = z.infer<typeof SourceManifestEntrySchema>;

export const SourceManifestSchema = z.strictObject({
  schemaVersion: z.literal(SOURCE_MANIFEST_SCHEMA),
  sourceMode: z.literal("LOCAL_SNAPSHOT"),
  rootIdentity: z.string().min(1),
  entries: z.array(SourceManifestEntrySchema),
});
export type SourceManifest = z.infer<typeof SourceManifestSchema>;

export class SourceManifestError extends Error {
  constructor(readonly code: "SNAPSHOT_MUTATION_DETECTED" | "SOURCE_MANIFEST_ESCAPE" | "INVALID_PATH" | "UNSUPPORTED_ENTRY", message: string) {
    super(`${code}: ${message}`);
    this.name = "SourceManifestError";
  }
}

export const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function normalizeMode(mode: number): string {
  const perm = (mode & 0o777).toString(8).padStart(4, "0");
  return perm;
}

export interface BuildManifestOptions {
  limits?: Limits;
  deny?: readonly string[];
  maxRetries?: number;
  _testHook?: (pass: 1 | 2) => void;
}

/**
 * Normalizes relative path to forward slashes and verifies it stays inside root.
 */
export function normalizeRelativePath(rel: string): string {
  const norm = rel.replace(/\\/g, "/").replace(/^\.\//, "");
  if (norm.startsWith("../") || norm === ".." || isAbsolute(norm) || norm.includes("/../") || norm.endsWith("/..")) {
    throw new SourceManifestError("INVALID_PATH", `Path traversal detected: '${rel}'`);
  }
  return norm;
}

/**
 * Checks whether a symlink target escapes root.
 */
function checkSymlinkSafety(root: string, relPath: string, target: string): void {
  const absDir = join(root, relPath, "..");
  const resolvedTarget = resolve(absDir, target);
  const resolvedRoot = resolve(root);
  const relFromRoot = relative(resolvedRoot, resolvedTarget);
  if (relFromRoot.startsWith("..") || isAbsolute(relFromRoot)) {
    throw new SourceManifestError("SOURCE_MANIFEST_ESCAPE", `Symlink '${relPath}' -> '${target}' escapes source root '${root}'`);
  }
}

interface WalkRecord {
  relPath: string;
  entryType: "FILE" | "SYMLINK";
  mode: string;
  size: number;
  mtimeMs: number;
  contentDigest: string;
  target?: string;
}

function scanTree(root: string, limits: Limits, denyPatterns: readonly string[]): Map<string, WalkRecord> {
  const records = new Map<string, WalkRecord>();
  const isDenied = (path: string) => denyPatterns.some((pattern) => path === pattern || path.startsWith(`${pattern}/`));

  function walk(relDir: string): void {
    const absDir = join(root, relDir);
    const items = readdirSync(absDir).sort(byCodeUnit);
    for (const name of items) {
      if (name === ".git") continue;
      const rel = relDir ? `${relDir}/${name}` : name;
      const normalizedRel = normalizeRelativePath(rel);

      if (isDenied(normalizedRel)) continue;

      const abs = join(root, normalizedRel);
      const st = lstatSync(abs);

      enforceLimit(limits, "maxPathLength", normalizedRel.length, `manifest path ${normalizedRel.slice(0, 80)}`);

      if (st.isDirectory()) {
        walk(normalizedRel);
      } else if (st.isSymbolicLink()) {
        // The allowlist applies to paths regardless of entry type. Do not bind links named
        // like artifacts or data just because their targets are safe to inspect.
        if (!isCodebaseEntry(root, normalizedRel)) continue;
        const rawTarget = readlinkSync(abs);
        checkSymlinkSafety(root, normalizedRel, rawTarget);
        records.set(normalizedRel, {
          relPath: normalizedRel,
          entryType: "SYMLINK",
          mode: normalizeMode(st.mode),
          size: 0,
          mtimeMs: st.mtimeMs,
          contentDigest: sha256Hex(`symlink:${rawTarget}`),
          target: rawTarget.replace(/\\/g, "/"),
        });
      } else if (st.isFile()) {
        // Bind only accepted source, build, project, and configuration files. Artifacts and data files
        // are outside the review subject and must not be read, hashed, or copied into analysis workspaces.
        if (!isCodebaseEntry(root, normalizedRel)) continue;
        enforceCodebaseFileLimit(limits, normalizedRel, st.size, `manifest file ${normalizedRel}`);
        const contentDigest = st.size > 32 * 1024 * 1024 ? streamSha256(abs) : sha256Hex(readFileSync(abs));
        records.set(normalizedRel, {
          relPath: normalizedRel,
          entryType: "FILE",
          mode: normalizeMode(st.mode),
          size: st.size,
          mtimeMs: st.mtimeMs,
          contentDigest,
        });
      } else {
        throw new SourceManifestError("UNSUPPORTED_ENTRY", `Unsupported special file type at '${normalizedRel}'`);
      }
      enforceLimit(limits, "maxFiles", records.size, `source manifest ${root}`);
    }
  }

  walk("");
  return records;
}

/**
 * Builds a deterministic canonical source manifest with a two-pass stability check.
 * If concurrent modification occurs during snapshot creation, throws SNAPSHOT_MUTATION_DETECTED.
 */
export function buildSourceManifest(root: string, opts: BuildManifestOptions = {}): { manifest: SourceManifest; sourceDigest: string } {
  if (!isAbsolute(root)) {
    throw new SourceManifestError("INVALID_PATH", `root must be an absolute path, got '${root}'`);
  }
  if (!existsSync(root)) {
    throw new SourceManifestError("INVALID_PATH", `root directory '${root}' does not exist`);
  }

  const limits = opts.limits ?? DEFAULT_LIMITS;
  const deny = opts.deny ?? ["node_modules"];

  // Pass 1: Walk directory and capture records
  opts._testHook?.(1);
  const pass1 = scanTree(root, limits, deny);

  // Pass 2: Immediately re-scan to detect concurrent modifications, additions, or deletions
  opts._testHook?.(2);
  const pass2 = scanTree(root, limits, deny);

  if (pass1.size !== pass2.size) {
    throw new SourceManifestError("SNAPSHOT_MUTATION_DETECTED", `File count changed during snapshot creation (pass1=${pass1.size}, pass2=${pass2.size})`);
  }

  for (const [path, r1] of pass1.entries()) {
    const r2 = pass2.get(path);
    if (!r2) {
      throw new SourceManifestError("SNAPSHOT_MUTATION_DETECTED", `File '${path}' was deleted during snapshot creation`);
    }
    if (
      r1.entryType !== r2.entryType ||
      r1.contentDigest !== r2.contentDigest ||
      r1.size !== r2.size ||
      r1.target !== r2.target ||
      r1.mode !== r2.mode
    ) {
      throw new SourceManifestError("SNAPSHOT_MUTATION_DETECTED", `File '${path}' mutated during snapshot creation`);
    }
  }

  // Construct canonical sorted entries
  const sortedPaths = [...pass1.keys()].sort(byCodeUnit);
  const entries: SourceManifestEntry[] = sortedPaths.map((p) => {
    const rec = pass1.get(p)!;
    if (rec.entryType === "SYMLINK") {
      return {
        path: rec.relPath,
        entryType: "SYMLINK",
        target: rec.target!,
      };
    }
    return {
      path: rec.relPath,
      entryType: "FILE",
      mode: rec.mode,
      contentDigest: rec.contentDigest,
    };
  });

  const rootIdentity = sha256Hex(resolve(root).replace(/\\/g, "/").toLowerCase());
  const manifest: SourceManifest = {
    schemaVersion: SOURCE_MANIFEST_SCHEMA,
    sourceMode: "LOCAL_SNAPSHOT",
    rootIdentity,
    entries,
  };

  const parsed = SourceManifestSchema.parse(manifest);
  const sourceDigest = sha256Hex(canonicalJson(parsed));

  return { manifest: parsed, sourceDigest };
}

/**
 * Verifies that the on-disk state of root still matches the provided manifest and digest.
 */
export function verifySourceManifest(root: string, expectedManifest: SourceManifest, expectedDigest: string, opts: BuildManifestOptions = {}): boolean {
  const current = buildSourceManifest(root, opts);
  if (current.sourceDigest !== expectedDigest) return false;
  return canonicalJson(current.manifest) === canonicalJson(expectedManifest);
}

/**
 * Asserts that the on-disk source digest of root has not mutated from expectedDigest.
 * Throws SNAPSHOT_MUTATION_DETECTED if mutated.
 */
export function assertSourceDigestUnchanged(root: string, expectedDigest: string, opts: BuildManifestOptions = {}): void {
  const current = buildSourceManifest(root, opts);
  if (current.sourceDigest !== expectedDigest) {
    throw new SourceManifestError(
      "SNAPSHOT_MUTATION_DETECTED",
      `Source mutated during execution: current digest '${current.sourceDigest}' != expected '${expectedDigest}'`,
    );
  }
}
