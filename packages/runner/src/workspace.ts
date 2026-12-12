import { lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { DEFAULT_LIMITS, defaultLogger, enforceCodebaseFileLimit, enforceLimit, isCodebaseFile, sha256Hex, type Limits, logSwallowed, systemClockNowMs } from "@cdas/core";
import { integrityAllowsExecution, type IntegrityResult } from "./integrity.js";

/**
 * Ephemeral sandbox workspace: a COPY of the bound working tree, identical for Git and non-Git subjects.
 * Nothing Git-specific is used (no worktree, no clone); `.git` is never copied. Bound files are re-hashed as they
 * are copied, so a tree that changed since binding is refused rather than sandboxed. Symlinks and junctions are
 * refused (fail closed), never followed.
 */

export interface BoundFile { path: string; sha256: string }

export interface WorkspaceSpec {
  /** Absolute root of the reviewed tree. */
  root: string;
  /** Allowlisted codebase files that must match the subject binding byte for byte. Other file types are omitted. */
  files: readonly BoundFile[];
  /** Explicit manifest-declared build assets (e.g. .csproj <Content Include="..." />) copied with SHA-256 verification. */
  assets?: readonly BoundFile[];
  /** Explicit auxiliary runtime directories (e.g. `node_modules/eslint`); copied recursively, not codebase-bound. */
  dirs?: readonly string[];
  /**
   * Explicit auxiliary runtime directories outside the tree copied to a root-relative destination (e.g. a built test app
   * or a hoisted dependency). `from` must be an absolute real path; symlinks inside it are refused. Not codebase-bound.
   */
  externalDirs?: readonly { from: string; to: string }[];
  /**
   * CDAS-owned files written into the workspace (e.g. the adversary driver and its plan). Root-relative paths that must
   * not collide with copied files; included in the manifest hash. Content is data produced by CDAS, never by the repo.
   */
  inject?: readonly { path: string; content: string }[];
  /**
   * Stage 9d pre-execution integrity gate: every copied file with a `node_modules` path segment (from `files`, `dirs` or
   * `externalDirs`) must be covered, with the same hash, by a VERIFIED / VERIFIED_EMPTY record from `verifyDependencyIntegrity`.
   * Without one, any dependency file is refused (fail closed). There is no option to skip this.
   */
  dependencyIntegrity?: IntegrityResult;
  /** Absolute, existing parent directory (must be under the CDAS scratch root, never the system temp). */
  parent: string;
  /** Unique, caller-supplied directory name (not part of evidence). */
  name: string;
  limits?: Limits;
}

export interface Workspace {
  dir: string;
  /** SHA-256 over the sorted `path\0sha256\n` lines of everything copied. Deterministic. */
  manifest_sha256: string;
  file_count: number;
  total_bytes: number;
  destroy(): void;
}

export class WorkspaceError extends Error {
  constructor(readonly code: "PATH_ESCAPE" | "HASH_MISMATCH" | "MISSING" | "SYMLINK" | "GIT_METADATA" | "PARENT_INVALID" | "INTEGRITY", message: string) {
    super(`${code}: ${message}`);
    defaultLogger.event("workspace.validation_failed", { code, detail: message }, "ERROR");
  }
}

function safeRel(p: string): string {
  const norm = p.replace(/\\/g, "/");
  if (norm === "" || norm.startsWith("/") || /^[A-Za-z]:/.test(norm) || norm.split("/").some((s) => s === ".." || s === "." || s === ""))
    throw new WorkspaceError("PATH_ESCAPE", `path is not a clean root-relative path: ${JSON.stringify(p)}`);
  if (norm.split("/").includes(".git")) throw new WorkspaceError("GIT_METADATA", `refusing to copy Git metadata: ${p}`);
  return norm;
}

/** Checking only the leaf misses a directory junction in a bound file's parent path. */
function refuseSourceLinks(root: string, rel: string): void {
  let source = root;
  for (const segment of rel.split("/")) {
    source = join(source, segment);
    let st;
    try { st = lstatSync(source); } catch { throw new WorkspaceError("MISSING", `bound source not found: ${rel}`); }
    if (st.isSymbolicLink()) throw new WorkspaceError("SYMLINK", `symlink/junction in bound source path refused: ${rel}`);
  }
}

/** Lists regular files under `abs` as paths relative to it (prefixed with `rel`). Symlinks/junctions are refused. */
function listDir(abs: string, rel: string, out: string[]): void {
  for (const name of readdirSync(abs).sort()) {
    if (name === ".git") continue;
    const childRel = `${rel}/${name}`;
    const childAbs = join(abs, name);
    const st = lstatSync(childAbs);
    if (st.isSymbolicLink()) throw new WorkspaceError("SYMLINK", `symlink/junction refused: ${childRel}`);
    if (st.isDirectory()) listDir(childAbs, childRel, out);
    else if (st.isFile()) out.push(childRel);
  }
}

const sameOrInside = (inner: string, outer: string): boolean => {
  const a = process.platform === "win32" ? inner.toLowerCase() : inner;
  const b = process.platform === "win32" ? outer.toLowerCase() : outer;
  const rel = relative(b, a);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
};

/**
 * The scratch parent is operator configuration (CDAS server config or the portable CDAS cache-root fallback), never repository content. It is still
 * validated on the REAL filesystem: it must exist as a real directory (not a symlink or junction), and its canonical path must
 * not be the reviewed tree or inside it, so no link, short name or case difference can put the workspace into the subject.
 */
function assertScratchParent(root: string, parent: string): void {
  let st;
  try { st = lstatSync(parent); } catch { throw new WorkspaceError("PARENT_INVALID", "scratch parent does not exist"); }
  if (st.isSymbolicLink()) throw new WorkspaceError("PARENT_INVALID", "scratch parent is a symlink or junction; refused");
  if (!st.isDirectory()) throw new WorkspaceError("PARENT_INVALID", "scratch parent is not a directory");
  let realParent: string, realRoot: string;
  try { realParent = realpathSync.native(parent); realRoot = realpathSync.native(root); } catch { throw new WorkspaceError("PARENT_INVALID", "scratch parent or reviewed root could not be canonicalised"); }
  if (sameOrInside(realParent, realRoot)) throw new WorkspaceError("PARENT_INVALID", "scratch parent resolves inside the reviewed tree; refused");
}

/**
 * Re-verification after creation, closing the gap between validating the parent and using it: the new directory must be a real
 * directory (not a link), its canonical path must be exactly <canonical parent>/<name>, and it must not be inside the reviewed tree.
 */
function assertCreatedWorkspace(root: string, parent: string, dir: string): void {
  let st;
  try { st = lstatSync(dir); } catch { throw new WorkspaceError("PARENT_INVALID", "workspace directory vanished after creation"); }
  if (st.isSymbolicLink() || !st.isDirectory()) throw new WorkspaceError("PARENT_INVALID", "workspace directory is not a real directory; refused");
  let realDir: string, realParent: string, realRoot: string;
  try { realDir = realpathSync.native(dir); realParent = realpathSync.native(parent); realRoot = realpathSync.native(root); } catch { throw new WorkspaceError("PARENT_INVALID", "workspace could not be canonicalised"); }
  const expected = join(realParent, dir.slice(dir.lastIndexOf(sep) + 1));
  const norm = (x: string): string => (process.platform === "win32" ? x.toLowerCase() : x);
  if (norm(realDir) !== norm(expected)) throw new WorkspaceError("PARENT_INVALID", "workspace resolved to a different location than its parent; refused");
  if (sameOrInside(realDir, realRoot)) throw new WorkspaceError("PARENT_INVALID", "workspace resolves inside the reviewed tree; refused");
}

export function createWorkspace(spec: WorkspaceSpec): Workspace {
  const copyStartedAt = systemClockNowMs();
  // Reject invalid bound paths even when their file type would be excluded from the copy.
  for (const file of spec.files) safeRel(file.path);
  const codebaseFiles = spec.files.filter((f) => isCodebaseFile(f.path));
  defaultLogger.event("workspace.copy.start", { source_root: resolve(spec.root), external_parent: resolve(spec.parent), destination: join(resolve(spec.parent), spec.name), bound_file_count: codebaseFiles.length, file_type_excluded_count: spec.files.length - codebaseFiles.length, extra_directory_count: (spec.dirs?.length ?? 0) + (spec.externalDirs?.length ?? 0), injected_file_count: spec.inject?.length ?? 0, staged_manifest_sha256: "computed from files while copying", symlink_policy: "refuse; never follow", access: "local filesystem read and copy to external workspace" });
  const limits = spec.limits ?? DEFAULT_LIMITS;
  if (!isAbsolute(spec.parent)) throw new WorkspaceError("PARENT_INVALID", "workspace parent must be absolute");
  if (!/^[A-Za-z0-9_.-]{1,80}$/.test(spec.name) || spec.name.startsWith(".")) throw new WorkspaceError("PARENT_INVALID", "invalid workspace name");
  const root = resolve(spec.root);
  const dir = join(resolve(spec.parent), spec.name);
  if (sameOrInside(dir, root)) throw new WorkspaceError("PARENT_INVALID", "workspace must not be inside the reviewed tree");
  assertScratchParent(root, resolve(spec.parent));

  // rel path -> source (absolute), expected sha256 ("" when not binding-checked), and whether it is a declared build asset
  const entries = new Map<string, { src: string; want: string; asset?: boolean }>();
  for (const f of codebaseFiles) { const rel = safeRel(f.path); refuseSourceLinks(root, rel); entries.set(rel, { src: join(root, ...rel.split("/")), want: f.sha256 }); }
  for (const f of spec.assets ?? []) { const rel = safeRel(f.path); refuseSourceLinks(root, rel); if (!entries.has(rel)) entries.set(rel, { src: join(root, ...rel.split("/")), want: f.sha256, asset: true }); }
  for (const d of spec.dirs ?? []) {
    const rel = safeRel(d);
    refuseSourceLinks(root, rel);
    const abs = join(root, ...rel.split("/"));
    let st;
    try { st = lstatSync(abs); } catch { throw new WorkspaceError("MISSING", `directory not found: ${rel}`); }
    if (st.isSymbolicLink()) throw new WorkspaceError("SYMLINK", `symlink/junction refused: ${rel}`);
    const found: string[] = [];
    listDir(abs, rel, found);
    for (const p of found) if (!entries.has(p)) entries.set(p, { src: join(root, ...p.split("/")), want: "" });
  }
  for (const d of spec.externalDirs ?? []) {
    const to = safeRel(d.to);
    if (!isAbsolute(d.from)) throw new WorkspaceError("PATH_ESCAPE", `external directory must be absolute: ${d.from}`);
    let st;
    try { st = lstatSync(d.from); } catch { throw new WorkspaceError("MISSING", `directory not found: ${d.from}`); }
    if (st.isSymbolicLink() || !st.isDirectory()) throw new WorkspaceError("SYMLINK", `external directory must be a real directory: ${d.from}`);
    const found: string[] = [];
    listDir(d.from, to, found);
    for (const p of found) if (!entries.has(p)) entries.set(p, { src: join(d.from, ...p.slice(to.length + 1).split("/")), want: "" });
  }
  const injected = new Map<string, string>();
  for (const f of spec.inject ?? []) {
    const rel = safeRel(f.path);
    if (entries.has(rel) || injected.has(rel)) throw new WorkspaceError("PATH_ESCAPE", `injected file collides with another workspace file: ${rel}`);
    enforceLimit(limits, "maxFileBytes", Buffer.byteLength(f.content), rel);
    injected.set(rel, f.content);
  }
  enforceLimit(limits, "maxFiles", entries.size + injected.size, "sandbox workspace files");

  const sorted = [...entries.keys()].sort();
  const lines: string[] = [];
  let total = 0;
  let currentPath: string | null = null;
  // The name must not exist at all (a pre-planted link or directory is refused, never adopted); mkdir is non-recursive so a
  // concurrent creation fails instead of being reused. The directory is then re-verified on the real filesystem.
  let preexisting = true;
  try { lstatSync(dir); } catch (e) { logSwallowed("workspace.create_workspace_failed", e, {}, "INFO");  preexisting = false; }
  if (preexisting) throw new WorkspaceError("PARENT_INVALID", "workspace path already exists; refused");
  mkdirSync(dir, { recursive: false });
  try {
    assertCreatedWorkspace(root, resolve(spec.parent), dir);
    for (const rel of sorted) {
      currentPath = rel;
      const { src, want, asset } = entries.get(rel)!;
      let st;
      try { st = lstatSync(src); } catch (e) { defaultLogger.event("workspace.copy.source_missing", { source: src, relative_path: rel, error: e instanceof Error ? e.message : String(e) }, "ERROR"); throw new WorkspaceError("MISSING", `bound file not found: ${rel}`); }
      if (st.isSymbolicLink()) { defaultLogger.event("workspace.copy.source_refused", { source: src, relative_path: rel, reason: "symlink or junction" }, "ERROR"); throw new WorkspaceError("SYMLINK", `symlink/junction refused: ${rel}`); }
      if (!st.isFile()) { defaultLogger.event("workspace.copy.source_refused", { source: src, relative_path: rel, reason: "not a regular file", is_directory: st.isDirectory() }, "ERROR"); throw new WorkspaceError("MISSING", `not a regular file: ${rel}`); }
      if (asset) {
        const MAX_DECLARED_ASSET_BYTES = 64 * 1024 * 1024;
        if (st.size > MAX_DECLARED_ASSET_BYTES) throw new WorkspaceError("PATH_ESCAPE", `declared project asset exceeds 64 MiB limit: ${rel}`);
      } else {
        enforceCodebaseFileLimit(limits, rel, st.size, rel);
      }
      const bytes = readFileSync(src);
      const sha = sha256Hex(bytes);
      if (want !== "" && want !== sha) { defaultLogger.event("workspace.copy.hash_mismatch", { source: src, relative_path: rel, expected_sha256: want, actual_sha256: sha, bytes: bytes.byteLength }, "ERROR"); throw new WorkspaceError("HASH_MISMATCH", `${rel} differs from the bound subject (bound ${want}, on disk ${sha})`); }
      if (rel.split("/").includes("node_modules")) {
        const gate = spec.dependencyIntegrity;
        if (gate === undefined) throw new WorkspaceError("INTEGRITY", `${rel} is dependency code and no dependency integrity record was supplied; refused`);
        if (!integrityAllowsExecution(gate.record)) throw new WorkspaceError("INTEGRITY", `dependency integrity is ${gate.record.status}; ${rel} is refused`);
        const verified = gate.files.get(rel);
        if (verified !== sha) throw new WorkspaceError("INTEGRITY", `${rel} ${verified === undefined ? "is not covered by the verified dependency record" : `changed after verification (verified ${verified}, now ${sha})`}; refused`);
      }
      const dest = join(dir, ...rel.split("/"));
      if (!dest.startsWith(dir + sep)) throw new WorkspaceError("PATH_ESCAPE", rel);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, bytes, { mode: st.mode & 0o777 }); // exactly the bytes that were hashed and checked
      lines.push(`${rel}\0${sha}\n`);
      total += st.size;
    }
    for (const [rel, content] of [...injected.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
      currentPath = rel;
      const dest = join(dir, ...rel.split("/"));
      if (!dest.startsWith(dir + sep)) throw new WorkspaceError("PATH_ESCAPE", rel);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, content);
      lines.push(`${rel}\0${sha256Hex(Buffer.from(content))}\n`);
      total += Buffer.byteLength(content);
    }
  } catch (e) {
    defaultLogger.event("workspace.copy.failed", { source_root: root, destination: dir, current_relative_path: currentPath, copied_files: lines.length, copied_bytes: total, elapsed_ms: systemClockNowMs() - copyStartedAt, error: e instanceof Error ? `${e.name}: ${e.message}` : String(e) }, "ERROR");
    rmSync(dir, { recursive: true, force: true });
    throw e;
  }
  try { assertCreatedWorkspace(root, resolve(spec.parent), dir); } catch (e) { rmSync(dir, { recursive: true, force: true }); throw e; }
  lines.sort();
  const manifestSha = sha256Hex(lines.join(""));
  defaultLogger.event("workspace.copy.complete", { source_root: root, destination: dir, copied_files: sorted.length + injected.size, copied_bytes: total, manifest_sha256: manifestSha, elapsed_ms: systemClockNowMs() - copyStartedAt, container_access: "host workspace bind-mounted at /work; mounted file content is the verified isolated workspace" });
  return {
    dir, manifest_sha256: manifestSha, file_count: sorted.length + injected.size, total_bytes: total,
    destroy: () => rmSync(dir, { recursive: true, force: true }),
  };
}

