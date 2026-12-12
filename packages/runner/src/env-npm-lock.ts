import { createHash } from "node:crypto";
import { logSwallowed } from "@cdas/core";

export interface NpmLockedPackage {
  name: string;
  version: string;
  url: string;
  sha512: string;
  /** Every lock-relative location of this exact package (for example "node_modules/ajv-formats/node_modules/ajv"), sorted and unique. */
  paths: string[];
}
export type NpmLockResult =
  | { ok: true; sha256: string; packages: NpmLockedPackage[] }
  | { ok: false; reasons: string[] };

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const sha256 = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");
const cmp = (a: string, b: string): number => a < b ? -1 : a > b ? 1 : 0;

function packageNameFromPath(path: string): string | null {
  const marker = path.lastIndexOf("node_modules/");
  if (marker < 0) return null;
  const tail = path.slice(marker + "node_modules/".length);
  const parts = tail.split("/");
  if (parts[0]?.startsWith("@")) return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : null;
  return parts[0] || null;
}

/**
 * A lock path comes from the reviewed repository, so it is untrusted: it is later joined into the workspace folder.
 * Every segment must be plain characters (never "." or ".."), and the path must end with node_modules/<name>.
 */
export function validLockPath(path: string, name: string): boolean {
  const segments = path.split("/");
  if (segments.some((s) => s === "." || s === ".." || !/^[A-Za-z0-9_.@~+-]+$/.test(s))) return false;
  return path === `node_modules/${name}` || path.endsWith(`/node_modules/${name}`);
}

function integritySha512(value: unknown): string | null {
  if (typeof value !== "string") return null;
  for (const item of value.trim().split(/\s+/)) {
    if (!item.startsWith("sha512-")) continue;
    const encoded = item.slice("sha512-".length);
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) continue;
    const bytes = Buffer.from(encoded, "base64");
    if (bytes.length === 64 && bytes.toString("base64") === encoded) return bytes.toString("hex");
  }
  return null;
}

function npmRegistryUrl(value: unknown): string | null {
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.hostname.toLowerCase() !== "registry.npmjs.org" || url.username || url.password || url.port || url.search || url.hash) return null;
    return url.toString();
  } catch (e) { logSwallowed("env_npm_lock.npm_registry_url_failed", e, {}, "INFO"); return null; }
}

/** Parse npm's native package-lock v2/v3 without running npm or package scripts. */
export function parseNpmPackageLock(text: string, packageManifestText?: string): NpmLockResult {
  let raw: unknown;
  try { raw = JSON.parse(text); } catch (e) { logSwallowed("env_npm_lock.parse_npm_package_lock_failed", e, {}, "INFO");  return { ok: false, reasons: ["package-lock.json is not valid JSON"] }; }
  if (!isRecord(raw)) return { ok: false, reasons: ["package-lock.json root must be an object"] };
  if (raw.lockfileVersion !== 2 && raw.lockfileVersion !== 3) return { ok: false, reasons: ["only npm package-lock format versions 2 and 3 are supported"] };
  if (!isRecord(raw.packages)) return { ok: false, reasons: ["package-lock.json has no packages identity map"] };
  if (packageManifestText !== undefined) {
    let manifest: unknown;
    try { manifest = JSON.parse(packageManifestText); } catch (e) { logSwallowed("env_npm_lock.parse_npm_package_lock_failed_2", e, {}, "INFO");  return { ok: false, reasons: ["bound package.json is not valid JSON"] }; }
    if (!isRecord(manifest) || !isRecord(raw.packages[""])) return { ok: false, reasons: ["package-lock root package metadata or bound package.json is missing"] };
    const lockRoot = raw.packages[""] as Record<string, unknown>;
    for (const field of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const) {
      const declarations = manifest[field] === undefined ? {} : manifest[field];
      const locked = lockRoot[field] === undefined ? {} : lockRoot[field];
      if (!isRecord(declarations) || !isRecord(locked) || Object.keys(declarations).some((name) => typeof declarations[name] !== "string") || Object.keys(locked).some((name) => typeof locked[name] !== "string")) {
        return { ok: false, reasons: [`package.json and package-lock root ${field} must be string-valued package maps`] };
      }
      const names = [...new Set([...Object.keys(declarations), ...Object.keys(locked)])].sort(cmp);
      const mismatch = names.find((name) => declarations[name] !== locked[name]);
      if (mismatch !== undefined) return { ok: false, reasons: [`package-lock root ${field} does not match bound package.json at '${mismatch}'`] };
    }
  }
  const packages: NpmLockedPackage[] = [];
  const reasons: string[] = [];
  for (const [path, value] of Object.entries(raw.packages).sort(([a], [b]) => cmp(a, b))) {
    if (path === "") continue;
    if (!isRecord(value)) { reasons.push(`${path}: package lock entry is not an object`); continue; }
    // Workspace members and their links are the project's own source, not registry downloads: nothing to lock or fetch.
    if (value.link === true) continue;
    const name = packageNameFromPath(path);
    if (name === null && !path.includes("node_modules") && value.resolved === undefined && value.integrity === undefined) continue;
    if (name === null) { reasons.push(`${path}: package identity is not an npm node_modules entry`); continue; }
    if (!validLockPath(path, name)) { reasons.push(`${path}: not a safe node_modules location for package '${name}'`); continue; }
    if (value.name !== undefined && value.name !== name) { reasons.push(`${path}: declared package name '${String(value.name)}' does not match its node_modules identity '${name}'`); continue; }
    if (typeof value.version !== "string" || !/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(value.version)) {
      reasons.push(`${path}: package version is absent or not an exact semantic version`); continue;
    }
    const url = npmRegistryUrl(value.resolved);
    if (url === null) { reasons.push(`${path}: resolved artifact is missing or outside registry.npmjs.org`); continue; }
    const digest = integritySha512(value.integrity);
    if (digest === null) { reasons.push(`${path}: a valid SHA-512 integrity value is required`); continue; }
    packages.push({ name, version: value.version, url, sha512: digest, paths: [path] });
  }
  if (reasons.length) return { ok: false, reasons };
  packages.sort((a, b) => cmp(a.name, b.name) || cmp(a.version, b.version) || cmp(a.url, b.url));
  const uniquePackages: NpmLockedPackage[] = [];
  for (const pkg of packages) {
    const prev = uniquePackages.at(-1);
    if (prev && prev.name === pkg.name && prev.version === pkg.version && prev.url === pkg.url) {
      if (prev.sha512 !== pkg.sha512) return { ok: false, reasons: [`${pkg.name}@${pkg.version}: conflicting SHA-512 digests for identical URL`] };
      prev.paths = [...new Set([...prev.paths, ...pkg.paths])].sort(cmp); // same package at another location: keep every location
      continue;
    }
    uniquePackages.push(pkg);
  }
  return { ok: true, sha256: sha256(text), packages: uniquePackages };
}
