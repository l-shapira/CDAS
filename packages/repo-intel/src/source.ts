import { closeSync, lstatSync, openSync, readFileSync, readSync } from "node:fs";
import { join } from "node:path";
import { enforceCodebaseFileLimit, isCodebaseEntry, isCodebaseFile, sha256Hex, type Limits } from "@cdas/core";
import { checkAccess, type SourceBinding } from "@cdas/store";

/**
 * Read-only, binding-verified access to the reviewed repository (Stage 4a).
 * Every read is scope-checked (doc §6) and its bytes must hash to the bound file entry (doc §5, §48.1):
 * a mismatch means the subject changed under the review and is an error, never a silent re-read.
 * Nothing here executes, imports, builds or installs anything from the repository.
 */

/** The scope tool name every inventory read is checked against. */
export const REPO_INTEL_TOOL = "cdas.repo-intel";

export type InventoryErrorCode =
  | "SCOPE_DENIED" | "STALE_SUBJECT" | "NOT_BOUND" | "INPUT_MISMATCH" | "FILE_TYPE_EXCLUDED";

export class InventoryError extends Error {
  constructor(readonly code: InventoryErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "InventoryError";
  }
}

export interface SourceReader {
  readonly root: string;
  readonly binding: SourceBinding;
  /** Bound, in-scope files, sorted by code unit. */
  readonly files: readonly string[];
  has(path: string): boolean;
  /** UTF-8 text (BOM stripped), or null for a symlink (bound by its link text; never followed). */
  read(path: string): string | null;
  /** Exact bound bytes, including a UTF-8 BOM; portable discovery digests bind these bytes. */
  readBytes(path: string): Uint8Array | null;
  /** The first `maxBytes` bytes as UTF-8 text, for classification only (a shebang). Never reads the whole file; any full `read` still verifies the bound hash. */
  head(path: string, maxBytes: number): string | null;
}

export function createReader(root: string, binding: SourceBinding): SourceReader {
  const limits: Limits = binding.limits;
  // Also defend against legacy or caller-constructed bindings that predate the shared allowlist.
  const allowed = binding.files.filter((f) => isCodebaseEntry(root, f.path));
  const hashes = new Map(allowed.map((f) => [f.path, f.sha256]));
  const files = allowed.map((f) => f.path);
  const readBytes = (path: string): Uint8Array | null => {
    if (!isCodebaseEntry(root, path)) throw new InventoryError("FILE_TYPE_EXCLUDED", "Path is outside the accepted codebase file-type allowlist");
    const bound = hashes.get(path);
    if (bound === undefined) throw new InventoryError("NOT_BOUND", "Path is not part of the bound subject");
    const decision = checkAccess(root, binding.scope, path, REPO_INTEL_TOOL, limits);
    if (decision.decision !== "ALLOW") throw new InventoryError("SCOPE_DENIED", "Bound source access denied");
    const abs = join(root, path);
    const st = lstatSync(abs);
    if (st.isSymbolicLink()) return null;
    enforceCodebaseFileLimit(limits, path, st.size, "bound byte read");
    const bytes = readFileSync(abs);
    if (sha256Hex(bytes) !== bound) throw new InventoryError("STALE_SUBJECT", "Source bytes changed after binding");
    return bytes;
  };
  return {
    root, binding, files,
    readBytes,
    has: (p) => hashes.has(p),
    read(path: string): string | null {
      if (!isCodebaseEntry(root, path)) throw new InventoryError("FILE_TYPE_EXCLUDED", `${path} is outside the accepted codebase file-type allowlist`);
      const bound = hashes.get(path);
      if (bound === undefined) throw new InventoryError("NOT_BOUND", `${path} is not part of the bound subject`);
      const d = checkAccess(root, binding.scope, path, REPO_INTEL_TOOL, limits);
      if (d.decision !== "ALLOW") throw new InventoryError("SCOPE_DENIED", `${path}: ${d.rule}: ${d.reason}`);
      const abs = join(root, path);
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) return null;
      enforceCodebaseFileLimit(limits, path, st.size, `inventory read ${path}`);
      // Read once and hash exactly those bytes, so what is analyzed is what is bound (no TOCTOU re-read).
      const bytes = readFileSync(abs);
      if (sha256Hex(bytes) !== bound) throw new InventoryError("STALE_SUBJECT", `${path} changed after the subject was bound`);
      const text = bytes.toString("utf8");
      return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
    },
    head(path: string, maxBytes: number): string | null {
      if (!isCodebaseEntry(root, path)) throw new InventoryError("FILE_TYPE_EXCLUDED", `${path} is outside the accepted codebase file-type allowlist`);
      if (!hashes.has(path)) throw new InventoryError("NOT_BOUND", `${path} is not part of the bound subject`);
      const d = checkAccess(root, binding.scope, path, REPO_INTEL_TOOL, limits);
      if (d.decision !== "ALLOW") throw new InventoryError("SCOPE_DENIED", `${path}: ${d.rule}: ${d.reason}`);
      const abs = join(root, path);
      if (lstatSync(abs).isSymbolicLink()) return null;
      const fd = openSync(abs, "r");
      try {
        const buf = Buffer.alloc(maxBytes);
        const n = readSync(fd, buf, 0, maxBytes, 0);
        return buf.subarray(0, n).toString("utf8");
      } finally { closeSync(fd); }
    },
  };
}

/** Verify that bytes read before binding (declaration/extension files) are the bytes that were bound. */
export function assertBound(binding: SourceBinding, path: string, bytes: Uint8Array | null): void {
  const bound = binding.files.find((f) => f.path === path);
  if (!bound && !isCodebaseFile(path)) throw new InventoryError("FILE_TYPE_EXCLUDED", `${path} is outside the accepted codebase file-type allowlist`);
  if (bytes === null) {
    if (bound) throw new InventoryError("INPUT_MISMATCH", `${path} was absent when loaded but is part of the bound subject`);
    return;
  }
  if (!bound) throw new InventoryError("INPUT_MISMATCH", `${path} was loaded but is not part of the bound subject (out of scope?)`);
  if (sha256Hex(bytes) !== bound.sha256) throw new InventoryError("STALE_SUBJECT", `${path} changed between loading and binding`);
}

export const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Location helper (1-based line/column from a 0-based offset). */
export function lineCol(text: string, offset: number): { line: number; column: number } {
  let line = 1, last = -1;
  for (let i = text.indexOf("\n"); i !== -1 && i < offset; i = text.indexOf("\n", i + 1)) { line++; last = i; }
  return { line, column: offset - last };
}
