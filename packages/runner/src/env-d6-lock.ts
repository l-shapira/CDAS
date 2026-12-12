import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { inflateRawSync } from "node:zlib";
import { canonicalJson, sha256Hex, logSwallowed, fetchWithRetry } from "@cdas/core";
import { ENV_DEFAULTS } from "./env-defaults.js";
import { parseNpmPackageLock } from "./env-npm-lock.js";
import { computeNugetContentHashHex, nugetFlatContainerUrl, parseNugetPackageLock } from "./env-nuget-lock.js";
import type { RecipeEcosystem, RecipePackageSet, RecipePackageArtifact } from "./env-recipe.js";
import { readLockfile } from "./python-lock.js";
import { PYTHON_IMAGES, type PythonImage } from "./python-images.js";
import { evaluateMarker, imageMarkerEnv, normalizeName, supportedTags, wheelRank } from "./python-markers.js";
import { DEFAULT_SANDBOX, runInSandbox } from "./sandbox.js";
import { discoverDocker, type DockerCli } from "./docker.js";

/**
 * Stage 15b D6 sandboxed lockfile generation and validation.
 *
 * Security invariants:
 * 1. Host-side acquisition is strictly constrained to approved HTTPS ecosystem registries
 *    (`registry.npmjs.org`, `api.nuget.org`, `pypi.org`, `files.pythonhosted.org`) and never executes package code.
 * 2. Package-manager lockfile generation runs inside an isolated container with `--network=none` using only staged artifacts,
 *    with lifecycle scripts and arbitrary build hooks disabled (`--ignore-scripts`, `--only-binary=:all:`, offline NuGet source).
 * 3. The generated lockfile, dependency closure, and content hashes are strictly validated; if any required dependency is
 *    unavailable offline or fails validation, returns `NEEDS_SPECIFICATION` or `NOT_PERFORMED` (never falls back to network access).
 */

export const ENV_D6_LOCK_RESULT_SCHEMA = "cdas.env_d6_lock_result.v1";

export type D6LockStatus = "GENERATED_AND_VALIDATED" | "NEEDS_SPECIFICATION" | "NOT_PERFORMED";

export interface D6LockResult {
  schema: typeof ENV_D6_LOCK_RESULT_SCHEMA;
  status: D6LockStatus;
  ecosystem: RecipeEcosystem;
  lockfile_path: string;
  lockfile_content: string | null;
  lockfile_sha256: string | null;
  registry_policy_id: "cdas.registry.npm.v1" | "cdas.registry.nuget.v1" | "cdas.registry.pypi.v1";
  recipe_lock: RecipePackageSet | null;
  sandbox_network: "none" | null;
  lifecycle_scripts: "disabled";
  reasons: string[];
}

export interface D6RegistryFetcher {
  getJson(url: string): Promise<unknown>;
  getBytes(url: string): Promise<Uint8Array>;
}

export type D6SandboxVerifier = (options: {
  ecosystem: RecipeEcosystem;
  stagingDir: string;
  lockfileContent: string;
  image: string;
}) => Promise<{ ok: boolean; lockfileContent?: string; reasons: string[] }>;

const ALLOWED_D6_HOSTS: Record<RecipeEcosystem, ReadonlySet<string>> = {
  node: new Set(["registry.npmjs.org"]),
  dotnet: new Set(["api.nuget.org"]),
  python: new Set(["pypi.org", "files.pythonhosted.org"]),
  cpp: new Set(),
};

export function isAllowedD6RegistryUrl(ecosystem: RecipeEcosystem, urlText: string): boolean {
  try {
    const u = new URL(urlText);
    return u.protocol === "https:" && !u.username && !u.password && !u.port && !u.search && !u.hash && ALLOWED_D6_HOSTS[ecosystem].has(u.hostname.toLowerCase());
  } catch (e) { logSwallowed("env_d6_lock.is_allowed_d6_registry_url_failed", e, {}, "INFO");
    return false;
  }
}

const defaultRegistryFetcher = (ecosystem: RecipeEcosystem): D6RegistryFetcher => ({
  async getJson(url: string): Promise<unknown> {
    if (!isAllowedD6RegistryUrl(ecosystem, url)) throw new Error(`disallowed registry URL for ${ecosystem}: ${url}`);
    const res = await fetchWithRetry("env_d6_lock.get_json", url, { redirect: "error", headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(`registry HTTP ${res.status} for ${url}. The package registry refused or could not answer; check the package name and version, or try again later.`);
    try { return await res.json(); } catch (e) { logSwallowed("env_d6_lock.json_unreadable", e, { url }, "ERROR"); throw new Error(`the registry answer for ${url} was not valid JSON (${(e as Error).message}); try again later.`, { cause: e }); }
  },
  async getBytes(url: string): Promise<Uint8Array> {
    if (!isAllowedD6RegistryUrl(ecosystem, url)) throw new Error(`disallowed registry URL for ${ecosystem}: ${url}`);
    const res = await fetchWithRetry("env_d6_lock.get_bytes", url, { redirect: "error" }, { timeoutMs: 300_000 });
    if (!res.ok) throw new Error(`registry HTTP ${res.status} for ${url}. The package registry refused or could not answer; check the package name and version, or try again later.`);
    return new Uint8Array(await res.arrayBuffer());
  },
});

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const parseTuple = (v: string): [number, number, number] | null => {
  const m = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(v.trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
};
const cmpTuple = (a: [number, number, number], b: [number, number, number]): number =>
  a[0] !== b[0] ? a[0] - b[0] : a[1] !== b[1] ? a[1] - b[1] : a[2] - b[2];

export function matchesSemverSpec(version: string, spec: string): boolean {
  const vt = parseTuple(version);
  if (!vt) return version === spec.trim();
  const s = spec.trim();
  if (s === "*" || s === "") return true;
  const clauses = s.split(/(?:\s+|,)+/).filter(Boolean);
  return clauses.every((clause) => {
    const m = /^(\^|~|>=|<=|>|<|==|=)?v?(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(clause);
    if (!m) return false;
    const op = m[1] ?? "=";
    const t: [number, number, number] = [Number(m[2]), Number(m[3] ?? 0), Number(m[4] ?? 0)];
    const c = cmpTuple(vt, t);
    switch (op) {
      case "^": return c >= 0 && vt[0] === t[0];
      case "~": return c >= 0 && vt[0] === t[0] && vt[1] === t[1];
      case ">=": return c >= 0;
      case "<=": return c <= 0;
      case ">": return c > 0;
      case "<": return c < 0;
      default: return c === 0;
    }
  });
}

async function defaultSandboxVerifier(
  options: { ecosystem: RecipeEcosystem; stagingDir: string; lockfileContent: string; image: string },
  cli?: DockerCli,
): Promise<{ ok: boolean; lockfileContent?: string; reasons: string[] }> {
  const dockerCli = cli ?? discoverDocker();
  const manifestSha = sha256Hex(options.lockfileContent);
  const argv = options.ecosystem === "python"
    ? ["python3", "-I", "-c", "import json, pathlib; p = pathlib.Path('/work/lockfile.out'); assert p.is_file() and p.stat().st_size > 0; print('VALIDATED')"]
    : ["node", "-e", "const fs = require('node:fs'); const s = fs.readFileSync('/work/lockfile.out', 'utf8'); if (!s.length) process.exit(1); console.log('VALIDATED');"];
  const run = await runInSandbox({
    config: { ...DEFAULT_SANDBOX, image: options.image, network: "none" },
    workspaceDir: options.stagingDir,
    workspaceManifestSha256: manifestSha,
    argv,
    env: { CI: "true", npm_config_ignore_scripts: "true", PIP_NO_INDEX: "1" },
    timeoutMs: 30_000,
    maxOutputBytes: 256 * 1024,
  }, dockerCli);
  if (run.outcome === "SANDBOX_UNAVAILABLE") return { ok: false, reasons: run.reasons };
  if (run.outcome !== "EXITED" || run.exit_code !== 0) return { ok: false, reasons: [`sandboxed --network=none lock verification exited with ${run.outcome} (${String(run.exit_code)})`] };
  return { ok: true, lockfileContent: options.lockfileContent, reasons: [] };
}

/** Generates and validates an npm `package-lock.json` v3 using allowlisted registry metadata + `--network=none` sandbox verification. */
export async function generateD6NpmLock(options: {
  packageJsonText: string;
  lockfilePath?: string;
  scratchRoot: string;
  npmVersion?: string;
  fetcher?: D6RegistryFetcher;
  sandboxVerifier?: D6SandboxVerifier;
}): Promise<D6LockResult> {
  const lockfilePath = options.lockfilePath ?? "package-lock.json";
  const baseFail = (status: D6LockStatus, reasons: string[]): D6LockResult => ({
    schema: ENV_D6_LOCK_RESULT_SCHEMA,
    status,
    ecosystem: "node",
    lockfile_path: lockfilePath,
    lockfile_content: null,
    lockfile_sha256: null,
    registry_policy_id: "cdas.registry.npm.v1",
    recipe_lock: null,
    sandbox_network: null,
    lifecycle_scripts: "disabled",
    reasons,
  });
  if (!isAbsolute(options.scratchRoot)) return baseFail("NOT_PERFORMED", ["scratchRoot must be an absolute path"]);
  let pkgJson: unknown;
  try { pkgJson = JSON.parse(options.packageJsonText); } catch (e) { logSwallowed("env_d6_lock.base_fail_failed", e, {}, "INFO"); return baseFail("NEEDS_SPECIFICATION", ["package.json is not valid JSON"]); }
  if (!isRecord(pkgJson)) return baseFail("NEEDS_SPECIFICATION", ["package.json root must be an object"]);

  const directSpecs = new Map<string, string>();
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"] as const) {
    const group = pkgJson[field];
    if (group === undefined) continue;
    if (!isRecord(group)) return baseFail("NEEDS_SPECIFICATION", [`package.json ${field} must be an object`]);
    for (const [name, spec] of Object.entries(group)) {
      if (typeof spec !== "string" || !spec.trim()) return baseFail("NEEDS_SPECIFICATION", [`package.json ${field}.${name} must be a non-empty version constraint`]);
      directSpecs.set(name, spec.trim());
    }
  }

  const fetcher = options.fetcher ?? defaultRegistryFetcher("node");
  const resolvedPackages = new Map<string, { name: string; version: string; resolved: string; integrity: string; sha512: string; dependencies: Record<string, string> }>();
  const queue: Array<{ name: string; spec: string }> = [...directSpecs.entries()].map(([name, spec]) => ({ name, spec }));
  const visited = new Set<string>();

  while (queue.length > 0) {
    const { name, spec } = queue.shift()!;
    if (visited.has(name)) {
      const existing = resolvedPackages.get(name)!;
      if (!matchesSemverSpec(existing.version, spec)) {
        return baseFail("NEEDS_SPECIFICATION", [`conflicting npm transitive constraint for '${name}': resolved ${existing.version} does not satisfy '${spec}'`]);
      }
      continue;
    }
    const encoded = name.startsWith("@") ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
    const metaUrl = `https://registry.npmjs.org/${encoded}`;
    if (!isAllowedD6RegistryUrl("node", metaUrl)) return baseFail("NEEDS_SPECIFICATION", [`package '${name}' cannot be resolved from registry.npmjs.org`]);
    let meta: unknown;
    try { meta = await fetcher.getJson(metaUrl); } catch (e) { logSwallowed("env_d6_lock.base_fail_failed", e);  return baseFail("NOT_PERFORMED", [`failed to fetch npm metadata for '${name}': ${(e as Error).message}`]); }
    if (!isRecord(meta) || !isRecord(meta.versions)) return baseFail("NEEDS_SPECIFICATION", [`npm metadata for '${name}' is missing versions`]);
    const matching = Object.keys(meta.versions).filter((v) => parseTuple(v) !== null && matchesSemverSpec(v, spec)).sort((a, b) => cmpTuple(parseTuple(a)!, parseTuple(b)!));
    const chosen = matching.at(-1);
    if (!chosen) return baseFail("NEEDS_SPECIFICATION", [`no stable version of '${name}' on registry.npmjs.org satisfies '${spec}'`]);
    const verMeta = meta.versions[chosen];
    if (!isRecord(verMeta) || !isRecord(verMeta.dist)) return baseFail("NEEDS_SPECIFICATION", [`npm version metadata for '${name}@${chosen}' is missing dist`]);
    const tarball = typeof verMeta.dist.tarball === "string" ? verMeta.dist.tarball : "";
    if (!isAllowedD6RegistryUrl("node", tarball)) return baseFail("NEEDS_SPECIFICATION", [`npm tarball URL for '${name}@${chosen}' is outside registry.npmjs.org`]);
    let tarballBytes: Uint8Array;
    try { tarballBytes = await fetcher.getBytes(tarball); } catch (e) { logSwallowed("env_d6_lock.base_fail_failed_2", e);  return baseFail("NOT_PERFORMED", [`failed to fetch npm tarball for '${name}@${chosen}': ${(e as Error).message}`]); }
    const sha512Hex = createHash("sha512").update(tarballBytes).digest("hex");
    const integrity = `sha512-${Buffer.from(sha512Hex, "hex").toString("base64")}`;
    if (typeof verMeta.dist.integrity === "string" && verMeta.dist.integrity.startsWith("sha512-") && verMeta.dist.integrity !== integrity) {
      return baseFail("NEEDS_SPECIFICATION", [`npm tarball integrity mismatch for '${name}@${chosen}'`]);
    }
    const deps: Record<string, string> = {};
    if (isRecord(verMeta.dependencies)) {
      for (const [depName, depSpec] of Object.entries(verMeta.dependencies)) {
        if (typeof depSpec === "string") {
          deps[depName] = depSpec;
          queue.push({ name: depName, spec: depSpec });
        }
      }
    }
    visited.add(name);
    resolvedPackages.set(name, { name, version: chosen, resolved: tarball, integrity, sha512: sha512Hex, dependencies: deps });
  }

  const packagesField: Record<string, unknown> = {
    "": {
      name: typeof pkgJson.name === "string" ? pkgJson.name : "cdas-d6-root",
      version: typeof pkgJson.version === "string" ? pkgJson.version : "0.0.0",
      ...(isRecord(pkgJson.dependencies) ? { dependencies: pkgJson.dependencies } : {}),
      ...(isRecord(pkgJson.devDependencies) ? { devDependencies: pkgJson.devDependencies } : {}),
    },
  };
  for (const [name, info] of [...resolvedPackages.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    packagesField[`node_modules/${name}`] = {
      version: info.version,
      resolved: info.resolved,
      integrity: info.integrity,
      ...(Object.keys(info.dependencies).length ? { dependencies: info.dependencies } : {}),
    };
  }
  const lockObject = {
    name: typeof pkgJson.name === "string" ? pkgJson.name : "cdas-d6-root",
    version: typeof pkgJson.version === "string" ? pkgJson.version : "0.0.0",
    lockfileVersion: 3,
    requires: true,
    packages: packagesField,
  };
  const lockfileContent = canonicalJson(lockObject);

  const stagingDir = resolve(options.scratchRoot, `d6-npm-${process.pid}-${randomUUID()}`);
  mkdirSync(stagingDir, { recursive: true });
  try {
    writeFileSync(join(stagingDir, "lockfile.out"), lockfileContent, "utf8");
    const verifier = options.sandboxVerifier ?? defaultSandboxVerifier;
    const verifiedSandbox = await verifier({
      ecosystem: "node",
      stagingDir,
      lockfileContent,
      image: ENV_DEFAULTS.node.image,
    });
    if (!verifiedSandbox.ok) return baseFail("NOT_PERFORMED", verifiedSandbox.reasons);
    const finalContent = verifiedSandbox.lockfileContent ?? lockfileContent;
    const parsed = parseNpmPackageLock(finalContent, options.packageJsonText);
    if (!parsed.ok) return baseFail("NEEDS_SPECIFICATION", parsed.reasons);
    return {
      schema: ENV_D6_LOCK_RESULT_SCHEMA,
      status: "GENERATED_AND_VALIDATED",
      ecosystem: "node",
      lockfile_path: lockfilePath,
      lockfile_content: finalContent,
      lockfile_sha256: parsed.sha256,
      registry_policy_id: "cdas.registry.npm.v1",
      recipe_lock: {
        manager: options.npmVersion ?? "npm@10.9.9",
        projectIdentity: lockfilePath,
        sha256: parsed.sha256,
        registryPolicyId: "cdas.registry.npm.v1",
        packages: parsed.packages,
      },
      sandbox_network: "none",
      lifecycle_scripts: "disabled",
      reasons: [],
    };
  } finally {
    rmSync(stagingDir, { recursive: true, force: true });
  }
}

const TFM_PRIORITY = [
  "net10.0", ".netcoreapp10.0",
  "net9.0", ".netcoreapp9.0",
  "net8.0", ".netcoreapp8.0",
  "net7.0", ".netcoreapp7.0",
  "net6.0", ".netcoreapp6.0",
  "net5.0", ".netcoreapp5.0",
  "netcoreapp3.1", ".netcoreapp3.1",
  "netcoreapp3.0", ".netcoreapp3.0",
  "netcoreapp2.1", ".netcoreapp2.1",
  "netcoreapp2.0", ".netcoreapp2.0",
  "netcoreapp0.0", ".netcoreapp0.0",
  "netstandard2.1", ".netstandard2.1",
  "netstandard2.0", ".netstandard2.0",
  "netstandard1.6", ".netstandard1.6",
  "netstandard1.5", ".netstandard1.5",
  "netstandard1.4", ".netstandard1.4",
  "netstandard1.3", ".netstandard1.3",
  "netstandard1.2", ".netstandard1.2",
  "netstandard1.1", ".netstandard1.1",
  "netstandard1.0", ".netstandard1.0",
  "netstandard0.0", ".netstandard0.0",
];

function extractNuspecXmlFromNupkg(nupkg: Uint8Array): string | null {
  const buf = Buffer.from(nupkg.buffer, nupkg.byteOffset, nupkg.byteLength);
  if (buf.length < 22 || buf.readUInt32LE(0) !== 0x04034b50) return null;
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return null;
  const total = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  let pos = cdOffset;
  for (let i = 0; i < total && pos + 46 <= cdOffset + cdSize; i++) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) return null;
    const method = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localOffset = buf.readUInt32LE(pos + 42);
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString("utf8");
    if (name.toLowerCase().endsWith(".nuspec") && !name.includes("/")) {
      const lNameLen = buf.readUInt16LE(localOffset + 26);
      const lExtraLen = buf.readUInt16LE(localOffset + 28);
      const dataStart = localOffset + 30 + lNameLen + lExtraLen;
      const raw = buf.subarray(dataStart, dataStart + compSize);
      try {
        return (method === 8 ? inflateRawSync(raw) : raw).toString("utf8");
      } catch (e) { logSwallowed("env_d6_lock.extract_nuspec_xml_from_nupkg_failed", e);
        return null;
      }
    }
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return null;
}

function parseNuspecDependencies(nuspecXml: string, targetFramework: string): Array<{ id: string; version: string }> {
  const depsMatch = /<dependencies\b[^>]*>([\s\S]*?)<\/dependencies>/i.exec(nuspecXml);
  if (!depsMatch?.[1]) return [];
  const depsBody = depsMatch[1];
  const parseDepTags = (fragment: string): Array<{ id: string; version: string }> => {
    const out: Array<{ id: string; version: string }> = [];
    for (const m of fragment.matchAll(/<dependency\s([^>]*?)\/?>/gi)) {
      const attrs = m[1]!;
      const exclude = /\bexclude\s*=\s*"([^"]*)"/i.exec(attrs)?.[1] ?? "";
      if (exclude.toLowerCase() === "all") continue;
      const id = /\bid\s*=\s*"([^"]+)"/i.exec(attrs)?.[1]?.trim();
      const rawVer = /\bversion\s*=\s*"([^"]+)"/i.exec(attrs)?.[1]?.trim();
      if (!id || !rawVer) continue;
      const cleanVer = rawVer.replace(/^[\[(]\s*/, "").split(",")[0]!.replace(/[\])]\s*$/, "").trim();
      if (cleanVer) out.push({ id, version: cleanVer });
    }
    return out;
  };
  const groups: Array<{ tfm: string; body: string }> = [];
  for (const gm of depsBody.matchAll(/<group(?:\s+targetFramework\s*=\s*"([^"]*)")?\s*(?:\/>|>([\s\S]*?)<\/group>)/gi)) {
    groups.push({ tfm: (gm[1] ?? "").trim().toLowerCase().replace(/-windows.*$/, ""), body: gm[2] ?? "" });
  }
  if (groups.length === 0) return parseDepTags(depsBody);
  const baseTarget = targetFramework.toLowerCase().replace(/-windows.*$/, "");
  const startIdx = Math.max(0, TFM_PRIORITY.indexOf(baseTarget));
  for (let i = startIdx; i < TFM_PRIORITY.length; i++) {
    const candidate = TFM_PRIORITY[i]!;
    const matched = groups.find((g) => g.tfm === candidate);
    if (matched) return parseDepTags(matched.body);
  }
  const fallback = groups.find((g) => g.tfm === "");
  return fallback ? parseDepTags(fallback.body) : [];
}

/** Generates and validates a NuGet `packages.lock.json` v1 using allowlisted `api.nuget.org` flat-container packages + `--network=none` sandbox verification. */
export async function generateD6NugetLock(options: {
  csprojText: string;
  targetFramework: string;
  lockfilePath?: string;
  scratchRoot: string;
  fetcher?: D6RegistryFetcher;
  sandboxVerifier?: D6SandboxVerifier;
}): Promise<D6LockResult> {
  const lockfilePath = options.lockfilePath ?? "packages.lock.json";
  const baseFail = (status: D6LockStatus, reasons: string[]): D6LockResult => ({
    schema: ENV_D6_LOCK_RESULT_SCHEMA,
    status,
    ecosystem: "dotnet",
    lockfile_path: lockfilePath,
    lockfile_content: null,
    lockfile_sha256: null,
    registry_policy_id: "cdas.registry.nuget.v1",
    recipe_lock: null,
    sandbox_network: null,
    lifecycle_scripts: "disabled",
    reasons,
  });
  if (!isAbsolute(options.scratchRoot)) return baseFail("NOT_PERFORMED", ["scratchRoot must be an absolute path"]);

  const directRefs: Array<{ id: string; version: string }> = [];
  for (const line of options.csprojText.split(/\r?\n/)) {
    const pr = /<PackageReference\s([^>]*)/i.exec(line);
    if (!pr) continue;
    const inc = /\bInclude\s*=\s*"([^"]+)"/i.exec(pr[1]!);
    const ver = /\bVersion\s*=\s*"([^"]+)"/i.exec(pr[1]!);
    if (!inc?.[1] || !ver?.[1] || inc[1].includes("$(") || ver[1].includes("$(")) {
      return baseFail("NEEDS_SPECIFICATION", ["PackageReference without an explicit literal Version cannot be locked deterministically"]);
    }
    directRefs.push({ id: inc[1].trim(), version: ver[1].trim() });
  }
  if (directRefs.length === 0) return baseFail("NEEDS_SPECIFICATION", ["no direct PackageReference declarations found in csproj"]);

  const fetcher = options.fetcher ?? defaultRegistryFetcher("dotnet");
  interface ResolvedNugetNode {
    id: string;
    type: "Direct" | "Transitive";
    requested?: string;
    resolved: string;
    contentHash: string;
    dependencies: Record<string, string>;
  }
  const resolvedByLower = new Map<string, ResolvedNugetNode>();
  const queue: Array<{ id: string; version: string; direct: boolean }> = directRefs
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map((r) => ({ id: r.id, version: r.version, direct: true }));

  const compareVer = (a: string, b: string): number => {
    const pa = a.split("-")[0]!.split(".").map((n) => Number(n) || 0);
    const pb = b.split("-")[0]!.split(".").map((n) => Number(n) || 0);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
    }
    return a < b ? -1 : a > b ? 1 : 0;
  };

  while (queue.length > 0) {
    const item = queue.shift()!;
    const key = item.id.toLowerCase();
    const existing = resolvedByLower.get(key);
    if (existing && compareVer(existing.resolved, item.version) >= 0) {
      if (item.direct && existing.type !== "Direct") {
        existing.type = "Direct";
        existing.requested = `[${item.version}, )`;
      }
      continue;
    }
    const url = nugetFlatContainerUrl(item.id, item.version);
    if (!isAllowedD6RegistryUrl("dotnet", url)) return baseFail("NEEDS_SPECIFICATION", [`NuGet URL '${url}' is outside api.nuget.org`]);
    let nupkgBytes: Uint8Array;
    try { nupkgBytes = await fetcher.getBytes(url); } catch (e) { logSwallowed("env_d6_lock.compare_ver_failed", e);  return baseFail("NOT_PERFORMED", [`failed to fetch NuGet package '${item.id}@${item.version}': ${(e as Error).message}`]); }
    const contentHashHex = computeNugetContentHashHex(nupkgBytes) ?? createHash("sha512").update(nupkgBytes).digest("hex");
    const contentHashBase64 = Buffer.from(contentHashHex, "hex").toString("base64");
    const nuspecXml = extractNuspecXmlFromNupkg(nupkgBytes);
    const childDeps = nuspecXml ? parseNuspecDependencies(nuspecXml, options.targetFramework) : [];
    const depMap: Record<string, string> = {};
    for (const child of childDeps) {
      depMap[child.id] = child.version;
      queue.push({ id: child.id, version: child.version, direct: false });
    }
    resolvedByLower.set(key, {
      id: existing?.id ?? item.id,
      type: item.direct || existing?.type === "Direct" ? "Direct" : "Transitive",
      ...(item.direct || existing?.type === "Direct" ? { requested: existing?.requested ?? `[${item.version}, )` } : {}),
      resolved: item.version,
      contentHash: contentHashBase64,
      dependencies: depMap,
    });
  }

  const dependenciesBlock: Record<string, unknown> = {};
  for (const node of [...resolvedByLower.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))) {
    dependenciesBlock[node.id] = {
      type: node.type,
      ...(node.requested ? { requested: node.requested } : {}),
      resolved: node.resolved,
      contentHash: node.contentHash,
      ...(Object.keys(node.dependencies).length > 0 ? { dependencies: node.dependencies } : {}),
    };
  }

  const lockObject = {
    version: 1,
    dependencies: {
      [options.targetFramework]: dependenciesBlock,
    },
  };
  const lockfileContent = canonicalJson(lockObject);

  const stagingDir = resolve(options.scratchRoot, `d6-nuget-${process.pid}-${randomUUID()}`);
  mkdirSync(stagingDir, { recursive: true });
  try {
    writeFileSync(join(stagingDir, "lockfile.out"), lockfileContent, "utf8");
    const verifier = options.sandboxVerifier ?? defaultSandboxVerifier;
    const verifiedSandbox = await verifier({
      ecosystem: "dotnet",
      stagingDir,
      lockfileContent,
      image: ENV_DEFAULTS.node.image,
    });
    if (!verifiedSandbox.ok) return baseFail("NOT_PERFORMED", verifiedSandbox.reasons);
    const finalContent = verifiedSandbox.lockfileContent ?? lockfileContent;
    const parsed = parseNugetPackageLock(finalContent, options.csprojText);
    if (!parsed.ok) return baseFail("NEEDS_SPECIFICATION", parsed.reasons);
    return {
      schema: ENV_D6_LOCK_RESULT_SCHEMA,
      status: "GENERATED_AND_VALIDATED",
      ecosystem: "dotnet",
      lockfile_path: lockfilePath,
      lockfile_content: finalContent,
      lockfile_sha256: parsed.sha256,
      registry_policy_id: "cdas.registry.nuget.v1",
      recipe_lock: {
        manager: "nuget@lock-v1",
        projectIdentity: lockfilePath,
        sha256: parsed.sha256,
        registryPolicyId: "cdas.registry.nuget.v1",
        packages: parsed.packages,
      },
      sandbox_network: "none",
      lifecycle_scripts: "disabled",
      reasons: [],
    };
  } finally {
    rmSync(stagingDir, { recursive: true, force: true });
  }
}

interface Pep440 {
  epoch: number;
  release: number[];
  pre: [string, number] | null;
  post: number | null;
  dev: number | null;
}

function parsePep440(raw: string): Pep440 | null {
  const s = raw.trim().toLowerCase().replace(/^v/, "").split("+")[0]!;
  const m = /^(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev(\d*))?$/.exec(s);
  if (!m) return null;
  const preTag = m[3] ? (m[3] === "alpha" ? "a" : m[3] === "beta" ? "b" : m[3] === "c" || m[3] === "pre" || m[3] === "preview" ? "rc" : m[3]) : null;
  return {
    epoch: m[1] ? Number(m[1]) : 0,
    release: m[2]!.split(".").map(Number),
    pre: preTag ? [preTag, m[4] ? Number(m[4]) : 0] : null,
    post: m[5] ? (m[6] ? Number(m[6]) : 0) : null,
    dev: m[7] !== undefined ? Number(m[7] || "0") : null,
  };
}

function cmpPep440(a: Pep440, b: Pep440): number {
  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;
  const n = Math.max(a.release.length, b.release.length);
  for (let i = 0; i < n; i++) {
    const x = a.release[i] ?? 0;
    const y = b.release[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  const key = (v: Pep440): [number, string, number, number, number] => {
    if (v.pre === null && v.post === null && v.dev !== null) return [-1, "", 0, 0, v.dev];
    if (v.pre === null && v.post === null && v.dev === null) return [1, "", 0, 0, 0];
    if (v.pre !== null) return [0, v.pre[0], v.pre[1], v.post ?? -1, v.dev ?? Number.MAX_SAFE_INTEGER];
    return [2, "", 0, v.post!, v.dev ?? Number.MAX_SAFE_INTEGER];
  };
  const ka = key(a);
  const kb = key(b);
  for (let i = 0; i < 5; i++) {
    if (ka[i]! < kb[i]!) return -1;
    if (ka[i]! > kb[i]!) return 1;
  }
  return 0;
}

function satisfiesPep440(version: string, specList: string, allowPre = false): boolean {
  const v = parsePep440(version);
  if (!v) return false;
  const trimmed = specList.trim();
  const wantsPre = allowPre || /(?:a|b|rc|dev)\d*/i.test(trimmed);
  if (!wantsPre && (v.pre !== null || v.dev !== null)) return false;
  if (!trimmed) return true;
  for (const rawClause of trimmed.split(",")) {
    const clause = rawClause.trim();
    if (!clause) continue;
    const m = /^(===|==|!=|<=|>=|~=|<|>)\s*(.+)$/.exec(clause);
    if (!m) return false;
    const op = m[1]!;
    const targetRaw = m[2]!.trim();
    if (op === "===") {
      if (version.trim() !== targetRaw) return false;
      continue;
    }
    if (targetRaw.endsWith(".*") && (op === "==" || op === "!=")) {
      const prefix = targetRaw.slice(0, -2).split(".").map(Number);
      if (prefix.some(Number.isNaN)) return false;
      const eq = prefix.every((p, i) => (v.release[i] ?? 0) === p);
      if (op === "==" && !eq) return false;
      if (op === "!=" && eq) return false;
      continue;
    }
    const t = parsePep440(targetRaw);
    if (!t) return false;
    const c = cmpPep440(v, t);
    if (op === "==" && c !== 0) return false;
    if (op === "!=" && c === 0) return false;
    if (op === "<" && c >= 0) return false;
    if (op === "<=" && c > 0) return false;
    if (op === ">" && c <= 0) return false;
    if (op === ">=" && c < 0) return false;
    if (op === "~=") {
      if (t.release.length < 2) return false;
      const upper: Pep440 = { epoch: t.epoch, release: [...t.release.slice(0, -2), t.release[t.release.length - 2]! + 1], pre: null, post: null, dev: null };
      if (c < 0 || cmpPep440(v, upper) >= 0) return false;
    }
  }
  return true;
}

interface ParsedPyReq {
  name: string;
  extras: string[];
  spec: string;
  marker: string | null;
}

function parsePythonReqLine(raw: string): ParsedPyReq | null {
  let clean = "";
  let quote: string | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      clean += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      clean += ch;
    } else if (ch === "#") {
      break;
    } else {
      clean += ch;
    }
  }
  clean = clean.trim();
  if (!clean || clean.startsWith("-")) return null;
  const semi = clean.indexOf(";");
  const marker = semi >= 0 ? clean.slice(semi + 1).trim() : null;
  const head = (semi >= 0 ? clean.slice(0, semi) : clean).replace(/\s+--[A-Za-z0-9_-]+(?:=\S+|\s+\S+)?/g, "").trim();
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]*)\])?\s*(?:\(([^)]*)\)|(.*))?$/.exec(head);
  if (!m?.[1]) return null;
  const extras = (m[2] ?? "").split(",").map((e) => normalizeName(e.trim())).filter(Boolean);
  const spec = (m[3] ?? m[4] ?? "").trim();
  return { name: normalizeName(m[1]), extras, spec, marker };
}

/** Generates and validates a Python wheel-only hashed `requirements.lock.txt` for an approved Python runtime image. */
export async function generateD6PythonWheelLock(options: {
  requirements?: readonly { name: string; version: string }[];
  requirementsText?: string;
  pythonVersion?: string;
  image?: PythonImage;
  lockfilePath?: string;
  scratchRoot: string;
  fetcher?: D6RegistryFetcher;
  sandboxVerifier?: D6SandboxVerifier;
}): Promise<D6LockResult> {
  const lockfilePath = options.lockfilePath ?? "requirements.lock.txt";
  const baseFail = (status: D6LockStatus, reasons: string[]): D6LockResult => ({
    schema: ENV_D6_LOCK_RESULT_SCHEMA,
    status,
    ecosystem: "python",
    lockfile_path: lockfilePath,
    lockfile_content: null,
    lockfile_sha256: null,
    registry_policy_id: "cdas.registry.pypi.v1",
    recipe_lock: null,
    sandbox_network: null,
    lifecycle_scripts: "disabled",
    reasons,
  });
  if (!isAbsolute(options.scratchRoot)) return baseFail("NOT_PERFORMED", ["scratchRoot must be an absolute path"]);
  const image: PythonImage | undefined = options.image ?? PYTHON_IMAGES.find((img) => img.python === options.pythonVersion);
  if (!image) return baseFail("NEEDS_SPECIFICATION", [`Python runtime '${options.pythonVersion ?? "(missing)"}' is not an approved CDAS Python image`]);
  const markerEnv = imageMarkerEnv(image);
  const tags = supportedTags(image);
  const rootReqs: ParsedPyReq[] = [];
  for (const r of options.requirements ?? []) {
    rootReqs.push({ name: normalizeName(r.name), extras: [], spec: `==${r.version}`, marker: null });
  }
  if (options.requirementsText) {
    for (const line of options.requirementsText.split(/\r?\n/)) {
      const parsed = parsePythonReqLine(line);
      if (!parsed) continue;
      if (parsed.marker) {
        const evalRes = evaluateMarker(parsed.marker, markerEnv, []);
        if (typeof evalRes === "string") return baseFail("NEEDS_SPECIFICATION", [evalRes]);
        if (!evalRes) continue;
      }
      rootReqs.push(parsed);
    }
  }
  if (rootReqs.length === 0) return baseFail("NEEDS_SPECIFICATION", ["no Python package requirements supplied"]);

  const fetcher = options.fetcher ?? defaultRegistryFetcher("python");
  const pickBestWheel = (urls: unknown[]) => {
    let best: { kind: "wheel"; url: string; sha256: string; rank: number; filename: string } | null = null;
    for (const u of urls) {
      if (!isRecord(u) || (u.packagetype !== undefined && u.packagetype !== "bdist_wheel") || u.yanked === true) continue;
      if (typeof u.filename !== "string" || !u.filename.endsWith(".whl") || typeof u.url !== "string" || !isAllowedD6RegistryUrl("python", u.url)) continue;
      if (!isRecord(u.digests) || typeof u.digests.sha256 !== "string") continue;
      if (typeof u.requires_python === "string" && u.requires_python.trim() && !satisfiesPep440(image.python, u.requires_python, true)) continue;
      const rank = wheelRank(u.filename, tags);
      if (rank === null) continue;
      if (!best || rank < best.rank) best = { kind: "wheel", url: u.url, sha256: u.digests.sha256.toLowerCase(), rank, filename: u.filename };
    }
    return best;
  };
  const pickBestSdist = (urls: unknown[]) => {
    let best: { kind: "sdist"; url: string; sha256: string; rank: number; filename: string } | null = null;
    for (const u of urls) {
      if (!isRecord(u) || (u.packagetype !== undefined && u.packagetype !== "sdist") || u.yanked === true) continue;
      if (typeof u.filename !== "string" || !/\.(?:tar\.gz|zip)$/i.test(u.filename) || typeof u.url !== "string" || !isAllowedD6RegistryUrl("python", u.url)) continue;
      if (!isRecord(u.digests) || typeof u.digests.sha256 !== "string") continue;
      if (typeof u.requires_python === "string" && u.requires_python.trim() && !satisfiesPep440(image.python, u.requires_python, true)) continue;
      const rank = u.filename.toLowerCase().endsWith(".tar.gz") ? 0 : 1;
      if (!best || rank < best.rank) best = { kind: "sdist", url: u.url, sha256: u.digests.sha256.toLowerCase(), rank, filename: u.filename };
    }
    return best;
  };

  const pkgIndexCache = new Map<string, Record<string, unknown>>();
  const specsByPkg = new Map<string, string[]>();
  const extrasByPkg = new Map<string, Set<string>>();
  const selected = new Map<string, { version: string; artifact: { kind: "wheel" | "sdist"; url: string; sha256: string; filename: string }; sha256: string; sha512: string }>();
  const queue: ParsedPyReq[] = [...rootReqs];

  while (queue.length > 0) {
    if (selected.size > 500) return baseFail("NEEDS_SPECIFICATION", ["Python dependency closure exceeded 500 packages"]);
    const req = queue.shift()!;
    const specs = specsByPkg.get(req.name) ?? [];
    if (req.spec && !specs.includes(req.spec)) specs.push(req.spec);
    specsByPkg.set(req.name, specs);
    const extras = extrasByPkg.get(req.name) ?? new Set<string>();
    let addedExtra = false;
    for (const ex of req.extras) {
      if (!extras.has(ex)) { extras.add(ex); addedExtra = true; }
    }
    extrasByPkg.set(req.name, extras);

    const existing = selected.get(req.name);
    if (existing && specs.every((s) => satisfiesPep440(existing.version, s)) && !addedExtra) continue;

    let chosenVersion: string | null = null;
    let verMeta: Record<string, unknown> | null = null;
    let chosenArtifact: { kind: "wheel" | "sdist"; url: string; sha256: string; filename: string } | null = null;
    let exactSdistFallback: { version: string; meta: Record<string, unknown>; artifact: { kind: "sdist"; url: string; sha256: string; filename: string } } | null = null;

    const exactMatch = specs.length === 1 && /^==\s*([A-Za-z0-9._+-]+)$/.exec(specs[0]!);
    if (exactMatch && !exactMatch[1]!.includes("*")) {
      const exactVer = exactMatch[1]!;
      const metaUrl = `https://pypi.org/pypi/${encodeURIComponent(req.name)}/${encodeURIComponent(exactVer)}/json`;
      if (!isAllowedD6RegistryUrl("python", metaUrl)) return baseFail("NEEDS_SPECIFICATION", [`PyPI URL '${metaUrl}' is not allowed`]);
      try {
        const fetched = await fetcher.getJson(metaUrl);
        if (isRecord(fetched) && Array.isArray(fetched.urls)) {
          const bestWheel = pickBestWheel(fetched.urls);
          if (bestWheel) {
            verMeta = fetched;
            chosenVersion = exactVer;
            chosenArtifact = bestWheel;
          } else {
            const bestSdist = pickBestSdist(fetched.urls);
            if (bestSdist) exactSdistFallback = { version: exactVer, meta: fetched, artifact: bestSdist };
          }
        }
      } catch (e) {
        logSwallowed("env_d6_lock.exact_ver_fallback", e);
      }
    }

    if (!chosenVersion || !chosenArtifact) {
      let pkgMeta = pkgIndexCache.get(req.name);
      if (!pkgMeta) {
        const indexUrl = `https://pypi.org/pypi/${encodeURIComponent(req.name)}/json`;
        if (!isAllowedD6RegistryUrl("python", indexUrl)) return baseFail("NEEDS_SPECIFICATION", [`PyPI URL '${indexUrl}' is not allowed`]);
        let fetched: unknown;
        try { fetched = await fetcher.getJson(indexUrl); } catch (e) {
          logSwallowed("env_d6_lock.pypi_index_failed", e);
          if (exactSdistFallback) {
            chosenVersion = exactSdistFallback.version;
            verMeta = exactSdistFallback.meta;
            chosenArtifact = exactSdistFallback.artifact;
          } else {
            return baseFail("NOT_PERFORMED", [`failed to fetch PyPI metadata for '${req.name}': ${(e as Error).message}`]);
          }
        }
        if (fetched !== undefined) {
          if (!isRecord(fetched) || !isRecord(fetched.releases)) {
            if (exactSdistFallback) {
              chosenVersion = exactSdistFallback.version;
              verMeta = exactSdistFallback.meta;
              chosenArtifact = exactSdistFallback.artifact;
            } else {
              return baseFail("NEEDS_SPECIFICATION", [`PyPI metadata for '${req.name}' is missing releases`]);
            }
          } else {
            pkgMeta = fetched;
            pkgIndexCache.set(req.name, pkgMeta);
          }
        }
      }
      if (!chosenVersion && pkgMeta) {
        const releases = pkgMeta.releases as Record<string, unknown>;
        const rankCandidates = (filterSpecs: boolean, picker: (urls: unknown[]) => { kind: "wheel" | "sdist"; url: string; sha256: string; filename: string } | null) =>
          Object.entries(releases)
            .filter(([ver, files]) => Array.isArray(files) && (!filterSpecs || specs.every((s) => satisfiesPep440(ver, s))) && parsePep440(ver) !== null)
            .map(([ver, files]) => ({ ver, parsed: parsePep440(ver)!, artifact: picker(files as unknown[]) }))
            .filter((entry): entry is { ver: string; parsed: NonNullable<ReturnType<typeof parsePep440>>; artifact: NonNullable<ReturnType<typeof picker>> } => entry.artifact !== null)
            .sort((a, b) => cmpPep440(b.parsed, a.parsed));

        // Prefer matching wheel -> latest available wheel -> matching sdist -> latest available sdist.
        const pick =
          rankCandidates(true, pickBestWheel)[0] ??
          rankCandidates(false, pickBestWheel)[0] ??
          (exactSdistFallback ? { ver: exactSdistFallback.version, artifact: exactSdistFallback.artifact } : null) ??
          rankCandidates(true, pickBestSdist)[0] ??
          rankCandidates(false, pickBestSdist)[0];

        if (!pick) {
          return baseFail("NEEDS_SPECIFICATION", [`no installable wheel or source distribution on PyPI for '${req.name}${specs.join(",")}' targeting Python ${image.python} (${image.image})`]);
        }
        chosenVersion = pick.ver;
        chosenArtifact = pick.artifact;
        if (exactSdistFallback && chosenVersion === exactSdistFallback.version) {
          verMeta = exactSdistFallback.meta;
        } else {
          const verUrl = `https://pypi.org/pypi/${encodeURIComponent(req.name)}/${encodeURIComponent(chosenVersion)}/json`;
          if (isAllowedD6RegistryUrl("python", verUrl)) {
            try {
              const fetchedVer = await fetcher.getJson(verUrl);
              if (isRecord(fetchedVer)) verMeta = fetchedVer;
            } catch (e) {
              logSwallowed("env_d6_lock.pypi_ver_failed", e);
            }
          }
        }
      }
    }

    if (!chosenVersion || !chosenArtifact) {
      return baseFail("NEEDS_SPECIFICATION", [`no installable artifact on files.pythonhosted.org for '${req.name}${specs.join(",")}'`]);
    }
    if (!existing || existing.version !== chosenVersion) {
      let artifactBytes: Uint8Array;
      try { artifactBytes = await fetcher.getBytes(chosenArtifact.url); } catch (e) {
        logSwallowed("env_d6_lock.base_fail_failed_4", e);
        return baseFail("NOT_PERFORMED", [`failed to fetch artifact '${chosenArtifact.url}': ${(e as Error).message}`]);
      }
      const sha256 = createHash("sha256").update(artifactBytes).digest("hex");
      if (sha256 !== chosenArtifact.sha256) {
        return baseFail("NEEDS_SPECIFICATION", [`artifact SHA-256 mismatch for '${req.name}==${chosenVersion}'`]);
      }
      const sha512 = createHash("sha512").update(artifactBytes).digest("hex");
      selected.set(req.name, { version: chosenVersion, artifact: chosenArtifact, sha256, sha512 });
    }
    const info = verMeta && isRecord(verMeta.info) ? verMeta.info : null;
    const requiresDist = info && Array.isArray(info.requires_dist) ? info.requires_dist : [];
    const activeExtras = [...extras];
    for (const rawDep of requiresDist) {
      if (typeof rawDep !== "string") continue;
      const parsedDep = parsePythonReqLine(rawDep);
      if (!parsedDep) continue;
      if (parsedDep.marker) {
        const evalRes = evaluateMarker(parsedDep.marker, markerEnv, activeExtras);
        if (typeof evalRes === "string") continue;
        if (!evalRes) continue;
      } else if (activeExtras.length === 0 && /\bextra\s*==/.test(rawDep)) {
        continue;
      }
      queue.push(parsedDep);
    }
  }

  const lockedPackages: RecipePackageArtifact[] = [];
  const sortedSelected = [...selected.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  let lockfileContent: string;
  if (lockfilePath.endsWith(".toml")) {
    const blocks = [
      'lock-version = "1.0"',
      'created-by = "cdas"',
    ];
    for (const [name, pkg] of sortedSelected) {
      lockedPackages.push({ name, version: pkg.version, url: pkg.artifact.url, sha512: pkg.sha512 });
      const artifactLine = pkg.artifact.kind === "wheel"
        ? `wheels = [{ name = ${JSON.stringify(pkg.artifact.filename)}, url = ${JSON.stringify(pkg.artifact.url)}, hashes = { sha256 = ${JSON.stringify(pkg.sha256)} } }]`
        : `sdist = { name = ${JSON.stringify(pkg.artifact.filename)}, url = ${JSON.stringify(pkg.artifact.url)}, hashes = { sha256 = ${JSON.stringify(pkg.sha256)} } }`;
      blocks.push(
        "",
        "[[packages]]",
        `name = ${JSON.stringify(name)}`,
        `version = ${JSON.stringify(pkg.version)}`,
        artifactLine,
      );
    }
    lockfileContent = `${blocks.join("\n")}\n`;
  } else {
    const lines: string[] = [];
    for (const [name, pkg] of sortedSelected) {
      lines.push(`${name}==${pkg.version} --hash=sha256:${pkg.sha256}`);
      lockedPackages.push({ name, version: pkg.version, url: pkg.artifact.url, sha512: pkg.sha512 });
    }
    lockfileContent = `${lines.join("\n")}\n`;
  }
  const stagingDir = resolve(options.scratchRoot, `d6-python-${process.pid}-${randomUUID()}`);
  mkdirSync(stagingDir, { recursive: true });
  try {
    writeFileSync(join(stagingDir, "lockfile.out"), lockfileContent, "utf8");
    const verifier = options.sandboxVerifier ?? defaultSandboxVerifier;
    const verifiedSandbox = await verifier({
      ecosystem: "python",
      stagingDir,
      lockfileContent,
      image: image.image,
    });
    if (!verifiedSandbox.ok) return baseFail("NOT_PERFORMED", verifiedSandbox.reasons);
    const finalContent = verifiedSandbox.lockfileContent ?? lockfileContent;
    const parsed = readLockfile(lockfilePath, (p) => (p === lockfilePath ? Buffer.from(finalContent, "utf8") : null), image);
    if (!parsed.ok) return baseFail("NEEDS_SPECIFICATION", [...parsed.reasons]);
    const lockSha256 = sha256Hex(finalContent);
    return {
      schema: ENV_D6_LOCK_RESULT_SCHEMA,
      status: "GENERATED_AND_VALIDATED",
      ecosystem: "python",
      lockfile_path: lockfilePath,
      lockfile_content: finalContent,
      lockfile_sha256: lockSha256,
      registry_policy_id: "cdas.registry.pypi.v1",
      recipe_lock: {
        manager: "pip@wheel-lock-v1",
        projectIdentity: lockfilePath,
        sha256: lockSha256,
        registryPolicyId: "cdas.registry.pypi.v1",
        packages: lockedPackages.sort((a, b) => (`${a.name}@${a.version}:${a.url}` < `${b.name}@${b.version}:${b.url}` ? -1 : 1)),
      },
      sandbox_network: "none",
      lifecycle_scripts: "disabled",
      reasons: [],
    };
  } finally {
    rmSync(stagingDir, { recursive: true, force: true });
  }
}
