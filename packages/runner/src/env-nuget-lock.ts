import { createHash } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { sha256Hex, logSwallowed } from "@cdas/core";
import type { RecipePackageArtifact } from "./env-recipe.js";

/**
 * Stage 15b NuGet `packages.lock.json` (v1/v2) parser and verifier.
 * Extracts exact package identities, canonical `api.nuget.org` v3 flat-container URLs, and 64-byte SHA-512 content hashes,
 * and verifies that every direct `<PackageReference>` in the project is covered by the lockfile.
 */
export interface ParsedNugetPackageLock {
  ok: true;
  sha256: string;
  lockfileVersion: 1 | 2;
  packages: RecipePackageArtifact[];
}

export interface InvalidNugetPackageLock {
  ok: false;
  reasons: string[];
}

export type NugetPackageLockParseResult = ParsedNugetPackageLock | InvalidNugetPackageLock;

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const SEMVER = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PKG_ID = /^[A-Za-z0-9._-]+$/;

export function nugetFlatContainerUrl(name: string, version: string): string {
  const lowerId = name.toLowerCase();
  const lowerVer = version.toLowerCase();
  return `https://api.nuget.org/v3-flatcontainer/${lowerId}/${lowerVer}/${lowerId}.${lowerVer}.nupkg`;
}

function decodeSha512ContentHash(value: string): string | null {
  if (/^[0-9a-f]{128}$/i.test(value)) return value.toLowerCase();
  const trimmed = value.replace(/^sha512-/i, "").trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) || trimmed.length % 4 !== 0) return null;
  const bytes = Buffer.from(trimmed, "base64");
  if (bytes.byteLength !== 64 || bytes.toString("base64") !== trimmed) return null;
  return bytes.toString("hex");
}

/**
 * Computes NuGet's unsigned ZIP contentHash (SHA-512 of the `.nupkg` after stripping `.signature.p7s` if present),
 * matching `SignedPackageArchiveUtility` in `NuGet.Packaging`. Returns null if the buffer is not a ZIP archive.
 */
export function computeNugetContentHashHex(nupkg: Uint8Array): string | null {
  const buf = Buffer.from(nupkg.buffer, nupkg.byteOffset, nupkg.byteLength);
  return hashNugetZip(buf.length, (offset, length) => buf.subarray(offset, offset + length));
}

export function computeNugetFileContentHashHex(path: string): string | null {
  const fd = openSync(path, "r");
  try {
    return hashNugetZip(fstatSync(fd).size, (offset, length) => {
      const buffer = Buffer.allocUnsafe(length);
      for (let filled = 0; filled < length;) {
        const n = readSync(fd, buffer, filled, length - filled, offset + filled);
        if (!n) throw new Error("NuGet package ended while verifying its content hash");
        filled += n;
      }
      return buffer;
    });
  } finally {
    closeSync(fd);
  }
}

function hashNugetZip(size: number, read: (offset: number, length: number) => Buffer): string | null {
  if (size < 22 || read(0, 4).readUInt32LE(0) !== 0x04034b50) return null;
  const tailOffset = Math.max(0, size - 65557);
  const tail = read(tailOffset, size - tailOffset);
  let eocdOffset = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === 0x06054b50) { eocdOffset = i + tailOffset; break; }
  }
  if (eocdOffset < 0) return null;
  const eocdCopy = Buffer.from(tail.subarray(eocdOffset - tailOffset));
  const totalEntries = eocdCopy.readUInt16LE(10);
  const cdSize = eocdCopy.readUInt32LE(12);
  const cdOffset = eocdCopy.readUInt32LE(16);
  if (cdOffset + cdSize > eocdOffset) return null;

  interface CdEntry { cdPos: number; cdLen: number; localOffset: number; signature: boolean }
  const entries: CdEntry[] = [];
  let pos = cdOffset;
  for (let i = 0; i < totalEntries && pos + 46 <= cdOffset + cdSize; i++) {
    const header = read(pos, 46);
    if (header.readUInt32LE(0) !== 0x02014b50) return null;
    const nameLen = header.readUInt16LE(28);
    const extraLen = header.readUInt16LE(30);
    const commentLen = header.readUInt16LE(32);
    const localOffset = header.readUInt32LE(42);
    const cdLen = 46 + nameLen + extraLen + commentLen;
    if (pos + cdLen > cdOffset + cdSize) return null;
    const signature = nameLen === 14 && read(pos + 46, nameLen).toString("utf8") === ".signature.p7s";
    entries.push({ cdPos: pos, cdLen, localOffset, signature });
    pos += cdLen;
  }
  const hash = createHash("sha512");
  const hashRange = (start: number, end: number): void => {
    for (let offset = start; offset < end; offset += 256 * 1024) hash.update(read(offset, Math.min(256 * 1024, end - offset)));
  };
  const sigIdx = entries.findIndex((e) => e.signature);
  if (sigIdx < 0) {
    hashRange(0, size);
    return hash.digest("hex");
  }

  const sortedByLocal = [...entries].sort((a, b) => a.localOffset - b.localOffset);
  const localRanges = new Map<CdEntry, { start: number; end: number }>();
  for (let i = 0; i < sortedByLocal.length; i++) {
    const cur = sortedByLocal[i]!;
    const nextStart = i + 1 < sortedByLocal.length ? sortedByLocal[i + 1]!.localOffset : cdOffset;
    localRanges.set(cur, { start: cur.localOffset, end: nextStart });
  }
  const sigEntry = entries[sigIdx]!;
  const sigRange = localRanges.get(sigEntry)!;
  const sigLocalLen = sigRange.end - sigRange.start;

  if (sigRange.start > sigRange.end || sigRange.end > cdOffset) return null;
  hashRange(0, sigRange.start);
  hashRange(sigRange.end, cdOffset);
  for (let i = 0; i < entries.length; i++) {
    if (i === sigIdx) continue;
    const e = entries[i]!;
    const cdCopy = Buffer.from(read(e.cdPos, e.cdLen));
    if (e.localOffset > sigRange.start) cdCopy.writeUInt32LE(e.localOffset - sigLocalLen, 42);
    hash.update(cdCopy);
  }
  eocdCopy.writeUInt16LE(totalEntries - 1, 8);
  eocdCopy.writeUInt16LE(totalEntries - 1, 10);
  eocdCopy.writeUInt32LE(cdSize - sigEntry.cdLen, 12);
  eocdCopy.writeUInt32LE(cdOffset - sigLocalLen, 16);
  return hash.update(eocdCopy).digest("hex");
}

function parseCsprojPackageReferences(csprojXml: string): string[] {
  const out = new Set<string>();
  for (const line of csprojXml.split(/\r?\n/)) {
    const pr = /<PackageReference\s([^>]*)/i.exec(line);
    if (!pr) continue;
    const inc = /\bInclude\s*=\s*"([^"]+)"/i.exec(pr[1]!);
    if (inc?.[1] && !inc[1].includes("$(")) out.add(inc[1].trim());
  }
  return [...out].sort();
}

export function parseNugetPackageLock(lockText: string, csprojText?: string): NugetPackageLockParseResult {
  const reasons: string[] = [];
  let raw: unknown;
  try { raw = JSON.parse(lockText); } catch (e) { logSwallowed("env_nuget_lock.parse_nuget_package_lock_failed", e, {}, "INFO");  return { ok: false, reasons: ["packages.lock.json is not valid JSON"] }; }
  if (!isRecord(raw)) return { ok: false, reasons: ["packages.lock.json root must be an object"] };
  const version = raw.version;
  if (version !== 1 && version !== 2) return { ok: false, reasons: ["packages.lock.json version must be 1 or 2"] };
  if (!isRecord(raw.dependencies)) return { ok: false, reasons: ["packages.lock.json dependencies must be an object"] };

  const requiredDirect = csprojText ? parseCsprojPackageReferences(csprojText) : [];
  const directPresent = new Set<string>();
  const byIdentity = new Map<string, RecipePackageArtifact>();

  for (const [tfm, group] of Object.entries(raw.dependencies)) {
    if (!isRecord(group)) {
      reasons.push(`packages.lock.json dependencies['${tfm}'] must be an object`);
      continue;
    }
    for (const [pkgKey, entry] of Object.entries(group)) {
      if (!isRecord(entry)) {
        reasons.push(`packages.lock.json entry '${tfm}/${pkgKey}' must be an object`);
        continue;
      }
      const type = typeof entry.type === "string" ? entry.type : "";
      if (type === "Project") continue;
      const pkgName = pkgKey.includes("/") ? pkgKey.split("/")[0]! : pkgKey;
      if (!PKG_ID.test(pkgName)) {
        reasons.push(`packages.lock.json entry '${tfm}/${pkgKey}' has an invalid package ID`);
        continue;
      }
      if (type === "Direct") directPresent.add(pkgName.toLowerCase());
      const resolved = typeof entry.resolved === "string" ? entry.resolved.trim() : "";
      if (!SEMVER.test(resolved)) {
        reasons.push(`packages.lock.json entry '${tfm}/${pkgKey}' must have an exact resolved version`);
        continue;
      }
      const contentHashRaw = typeof entry.contentHash === "string" ? entry.contentHash : "";
      const sha512 = decodeSha512ContentHash(contentHashRaw);
      if (!sha512) {
        reasons.push(`packages.lock.json entry '${tfm}/${pkgKey}' is missing a valid 64-byte SHA-512 contentHash`);
        continue;
      }
      const url = nugetFlatContainerUrl(pkgName, resolved);
      const idKey = `${pkgName.toLowerCase()}@${resolved.toLowerCase()}`;
      const existing = byIdentity.get(idKey);
      if (existing && existing.sha512 !== sha512) {
        reasons.push(`packages.lock.json package '${pkgName}@${resolved}' has conflicting contentHash digests across target graphs`);
        continue;
      }
      byIdentity.set(idKey, { name: pkgName, version: resolved, url, sha512 });
    }
  }

  for (const direct of requiredDirect) {
    if (!directPresent.has(direct.toLowerCase())) {
      reasons.push(`packages.lock.json does not cover direct PackageReference '${direct}'`);
    }
  }

  if (reasons.length) return { ok: false, reasons };
  const packages = [...byIdentity.values()].sort((a, b) => {
    const ka = `${a.name}\0${a.version}\0${a.url}`;
    const kb = `${b.name}\0${b.version}\0${b.url}`;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
  return { ok: true, sha256: sha256Hex(lockText), lockfileVersion: version, packages };
}
