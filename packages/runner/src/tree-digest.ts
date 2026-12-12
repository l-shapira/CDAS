import { createHash } from "node:crypto";
import { closeSync, lstatSync, openSync, readdirSync, readSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_LIMITS, hashJson, type Limits, logSwallowed } from "@cdas/core";

/**
 * Content identity of a CDAS-prepared directory tree (a prepared Python environment, the extracted node runtime). The digest
 * covers every relative path, file size, executable bit and SHA-256 of file bytes, so any modification, addition, removal or
 * mode change after preparation changes it. Symlinks and special files are refused, never followed: a prepared tree is plain
 * files and directories only.
 */

export interface TreeEntry { path: string; size: number; exec: boolean; sha256: string }
export type TreeDigest = { ok: true; sha256: string; files: TreeEntry[] } | { ok: false; reason: string };

const CHUNK = 1024 * 1024;

export function fileSha256(abs: string): string {
  const h = createHash("sha256");
  const fd = openSync(abs, "r");
  try {
    const buf = Buffer.allocUnsafe(CHUNK);
    for (let n = readSync(fd, buf, 0, CHUNK, null); n > 0; n = readSync(fd, buf, 0, CHUNK, null)) h.update(buf.subarray(0, n));
  } finally { closeSync(fd); }
  return h.digest("hex");
}

export function treeDigest(root: string, limits: Limits = DEFAULT_LIMITS): TreeDigest {
  const files: TreeEntry[] = [];
  const walk = (rel: string): string | null => {
    let names: string[];
    try { names = readdirSync(join(root, rel)).sort(); } catch (e) { logSwallowed("tree_digest.walk_failed", e);  return `cannot list '${rel || "."}': ${(e as Error).message}`; }
    for (const n of names) {
      const r = rel === "" ? n : `${rel}/${n}`;
      const st = lstatSync(join(root, r));
      if (st.isSymbolicLink()) return `'${r}' is a symbolic link; prepared trees contain plain files only`;
      if (st.isDirectory()) { const e = walk(r); if (e !== null) return e; continue; }
      if (!st.isFile()) return `'${r}' is not a regular file`;
      if (files.length >= limits.maxFiles) return `more than ${limits.maxFiles} files`;
      files.push({ path: r, size: st.size, exec: (st.mode & 0o111) !== 0, sha256: fileSha256(join(root, r)) });
    }
    return null;
  };
  let st;
  try { st = lstatSync(root); } catch (e) { logSwallowed("tree_digest.walk_failed_2", e, {}, "INFO");  return { ok: false, reason: `directory '${root}' does not exist` }; }
  if (st.isSymbolicLink() || !st.isDirectory()) return { ok: false, reason: `'${root}' is not a plain directory` };
  const err = walk("");
  if (err !== null) return { ok: false, reason: err };
  return { ok: true, sha256: hashJson({ schema: "cdas.tree_digest.v1", files }), files };
}
