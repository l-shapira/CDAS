/** Review-authorized storage, owned by CDAS. A published index is written last. */
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import { randomUUID } from "node:crypto";
import { digestBytes, DedeError, type ArtifactReader, type EnvironmentDocument, type LoadContext } from "@cdas/dede";
import { defaultLogger, guardedRename } from "@cdas/core";

export interface ReviewAccess { readonly reviewId: string; readonly storage: string }
export function safeDirectory(path: string, create = false, mode = 0o700): string {
  const absolute = resolve(path), base = parse(absolute).root;
  let cursor = base;
  for (const component of absolute.slice(base.length).split(sep).filter(Boolean)) {
    cursor = join(cursor, component);
    if (create) { try { mkdirSync(cursor, { mode }); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e; } }
    const stat = lstatSync(cursor);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error("DEDE storage directory must not contain a symlink or junction");
  }
  if (realpathSync(absolute).toLowerCase() !== absolute.toLowerCase()) throw new Error("DEDE storage directory changed");
  return absolute;
}
export function reviewDirectory(access: ReviewAccess, create = false): string {
  if (!/^[\w-]{1,100}$/.test(access.reviewId)) throw new Error("Invalid review identity");
  return safeDirectory(join(access.storage, "dede", access.reviewId), create);
}
export function contained(base: string, path: string): string {
  const result = resolve(path), rel = relative(base, result);
  if (!rel || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) throw new Error("DEDE path outside authorized review storage");
  return result;
}
/** Read at most cap+1 bytes through one descriptor; stat alone cannot prevent growth. */
export function readDedeBytes(base: string, path: string, cap: number): Buffer {
  if (!Number.isSafeInteger(cap) || cap < 0) throw new DedeError("INVALID_INPUT", "Invalid DEDE byte limit");
  const absolute = contained(base, path);
  safeDirectory(dirname(absolute));
  const before = lstatSync(absolute);
  if (!before.isFile() || before.isSymbolicLink()) throw new Error("DEDE artifact must be a regular non-symlink file");
  if (before.size > cap) throw new DedeError("INVALID_INPUT", "DEDE artifact exceeds byte limit");
  const fd = openSync(absolute, constants.O_RDONLY);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.dev !== before.dev || stat.ino !== before.ino || stat.size > cap) throw new Error("DEDE artifact changed before read");
    const chunks: Buffer[] = []; let bytes = 0;
    while (true) {
      const chunk = Buffer.alloc(Math.min(64 * 1024, cap + 1 - bytes));
      const count = readSync(fd, chunk, 0, chunk.length, null);
      if (!count) break;
      bytes += count;
      if (bytes > cap) throw new DedeError("INVALID_INPUT", "DEDE artifact exceeds byte limit");
      chunks.push(chunk.subarray(0, count));
    }
    const after = lstatSync(absolute), final = fstatSync(fd);
    if (after.isSymbolicLink() || after.ino !== stat.ino || after.dev !== stat.dev || final.size !== bytes || final.mtimeMs !== stat.mtimeMs) throw new Error("DEDE artifact changed during read");
    return Buffer.concat(chunks, bytes);
  } finally { closeSync(fd); }
}
export function storedArtifacts(base: string, context: LoadContext): ArtifactReader {
  return { scopeIdentity: context.scopeIdentity, async read(path, signal) {
    if (signal?.aborted) return { status: "unreadable", reason: "Cancelled" };
    try { return { status: "available", value: readDedeBytes(base, join(base, path), context.maxArtifactBytes) }; }
    catch (e) { return { status: "unreadable", reason: e instanceof DedeError ? e.message : "Review artifact unavailable or unsafe" }; }
  } };
}
export async function copyDedeArtifacts(document: EnvironmentDocument, dir: string, source: ArtifactReader, context: LoadContext): Promise<void> {
  const descriptors = new Map<string, typeof document.artifacts[number]>();
  for (const artifact of [...document.artifacts, ...document.reconciliation.observations.flatMap(o => o.artifacts)]) {
    const previous = descriptors.get(artifact.path);
    if (previous && (previous.digest !== artifact.digest || previous.bytes !== artifact.bytes || previous.mediaType !== artifact.mediaType)) {
      defaultLogger.event("dede.artifact.path_collision", { path: artifact.path, previous_digest: previous.digest, incoming_digest: artifact.digest, outcome: "rejected" }, "ERROR");
      throw new DedeError("INTEGRITY_MISMATCH", `Conflicting DEDE artifacts claim the same export path: ${artifact.path}`);
    }
    if (!previous) descriptors.set(artifact.path, artifact);
  }
  defaultLogger.event("dede.artifact.paths_validated", { unique_paths: descriptors.size, outcome: "passed" }, "DEBUG");
  for (const artifact of descriptors.values()) {
    const result = await source.read(artifact.path);
    if (result.status !== "available") { if (artifact.required) throw new DedeError("ARTIFACT_UNAVAILABLE", "Required attachment missing"); continue; }
    if (result.value.byteLength !== artifact.bytes || result.value.byteLength > context.maxArtifactBytes || digestBytes(result.value) !== artifact.digest) throw new DedeError("INTEGRITY_MISMATCH", "Attachment changed during publication");
    const target = contained(dir, join(dir, artifact.path));
    // Reserved paths prevent attachments replacing the publication index.
    if (["environment.json", "environment.md"].includes(relative(dir, target))) throw new Error("Reserved DEDE attachment path");
    safeDirectory(dirname(target), true);
    writeFileSync(target, result.value, { flag: "wx", mode: 0o600 });
  }
}
export function publishIndex(dir: string, json: string, markdown: string): string {
  const path = join(dir, "environment.json"), temporary = join(dir, `.index-${randomUUID()}.tmp`);
  writeFileSync(join(dir, "environment.md"), markdown, { flag: "wx", mode: 0o600 });
  writeFileSync(temporary, json, { flag: "wx", mode: 0o600 });
  guardedRename("dede_storage.publish_index", temporary, path);
  return path;
}
