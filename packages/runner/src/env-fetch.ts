import { createHash, randomUUID } from "node:crypto";
import { createWriteStream, lstatSync, mkdirSync, rmSync, unlinkSync } from "node:fs";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { checkedSpawnAsync, fetchWithRetry, guardedMkdir, guardedRename, guardedWriteFile, hashJson, logSwallowed, systemClock } from "@cdas/core";
import { environmentImageStages, hashEnvironmentRecipe, USER_INSTALLED_POLICY, validateEnvironmentRecipe, type EnvRecipeV1 } from "./env-recipe.js";
import { computeNugetContentHashHex } from "./env-nuget-lock.js";
import { APPROVED_IMAGES } from "./policy.js";
import { CPP_IMAGES } from "./cpp-images.js";
import { withDockerAction } from "./docker-queue.js";
import { discoverDocker, dockerActionIdleVerifier } from "./docker.js";
import { DockerPlatformError, requireDockerOs } from "./docker-platform.js";
import { ENV_DEFAULTS } from "./env-defaults.js";
import { NODE_IMAGES } from "./node-images.js";
import { /* unused: hashArtifactFile, */ matchesArtifactDigest } from "./env-artifact.js";

export const ENV_FETCH_MANIFEST_SCHEMA = "cdas.env_fetch_manifest.v1";
export type FetchHashAlgorithm = "sha256" | "sha512";
export interface FetchItem {
  id: string;
  kind: "archive" | "debian-package" | "npm-package" | "nuget-package" | "python-wheel";
  url: string;
  algorithm: FetchHashAlgorithm;
  digest: string;
  destination: string;
  allowedHostPolicy: "cdas.fetch.kitware.v1" | "cdas.fetch.llvm.v1" | "cdas.fetch.dotnet.v1" | "cdas.fetch.nodejs.v1" | "cdas.fetch.debian-snapshot.v1" | "cdas.fetch.npm.v1" | "cdas.fetch.nuget.v1" | "cdas.fetch.pypi.v1";
}
export interface EnvironmentFetchManifest {
  schema: typeof ENV_FETCH_MANIFEST_SCHEMA;
  recipe_hash: string;
  base_image: { reference: string; digest: string };
  image_stages?: Array<{ reference: string; digest: string }>;
  items: FetchItem[];
}
export interface FetchRecord { id: string; status: "FETCHED"; sha256: string; bytes: number }
export interface FetchResult { schema: "cdas.env_fetch_result.v1"; status: "FETCHED" | "FETCH_FAILED"; records: FetchRecord[]; failure_code: string | null; failure_detail?: string }

const HOSTS = {
  "cdas.fetch.kitware.v1": new Set(["github.com", "release-assets.githubusercontent.com"]),
  "cdas.fetch.llvm.v1": new Set(["github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"]),
  "cdas.fetch.dotnet.v1": new Set(["builds.dotnet.microsoft.com", "dotnetcli.azureedge.net"]),
  "cdas.fetch.nodejs.v1": new Set(["nodejs.org"]),
  "cdas.fetch.debian-snapshot.v1": new Set(["snapshot.debian.org"]),
  "cdas.fetch.npm.v1": new Set(["registry.npmjs.org"]),
  "cdas.fetch.nuget.v1": new Set(["api.nuget.org"]),
  "cdas.fetch.pypi.v1": new Set(["files.pythonhosted.org"]),
} satisfies Record<FetchItem["allowedHostPolicy"], ReadonlySet<string>>;
const digest = (algorithm: FetchHashAlgorithm, bytes: Uint8Array): string => createHash(algorithm).update(bytes).digest("hex");
const safeRelative = (value: string): boolean => value.length > 0 && !isAbsolute(value) && !value.split(/[\\/]/).some((p) => p === "" || p === "." || p === "..") && !value.includes(":");

function validateUrl(urlText: string, policy: FetchItem["allowedHostPolicy"], allowSignedQuery = false): URL | null {
  try {
    const url = new URL(urlText);
    if (url.protocol !== "https:" || url.username || url.password || (!allowSignedQuery && url.search) || url.hash || !HOSTS[policy].has(url.hostname.toLowerCase())) return null;
    return url;
  } catch (e) { logSwallowed("env_fetch.validate_url_failed", e, {}, "INFO"); return null; }
}

/** Builds a stable, credential-free manifest from only validated recipe artifacts. */
export function createEnvironmentFetchManifest(recipe: EnvRecipeV1, recipeHash: string): EnvironmentFetchManifest {
  const validation = validateEnvironmentRecipe(recipe);
  if (!validation.valid) throw new TypeError(`invalid environment recipe: ${validation.errors.join("; ")}`);
  if (!/^[0-9a-f]{64}$/.test(recipeHash)) throw new TypeError("recipe hash must be lowercase SHA-256");
  if (hashEnvironmentRecipe(recipe) !== recipeHash) throw new TypeError("recipe hash does not bind this canonical recipe");
  if (!APPROVED_IMAGES.includes(recipe.baseImage.reference) && !CPP_IMAGES.some((c) => c.image === recipe.baseImage.reference)) throw new TypeError("base image is not approved by CDAS policy");
  if (recipe.debianPackages.length) throw new TypeError("Debian fetch is blocked until signed Packages index verification is integrated");
  if (recipe.d6Locks.length) throw new TypeError("generated D6 lock acquisition is not integrated into the fetch manifest");
  const items: FetchItem[] = [];
  for (const archive of recipe.archives) {
    const dotnetSdk = ENV_DEFAULTS.dotnet_sdk.find((sdk) => archive.id === `dotnet-sdk-${sdk.sdk}-linux-x64`);
    const dotnetRuntime = ENV_DEFAULTS.dotnet_sdk.find((sdk) => archive.id === `dotnet-runtime-${sdk.runtime_artifact_version}-linux-x64` && sdk.runtime_artifact);
    const matchingNode = NODE_IMAGES.find((node) => archive.id === `node-${node.version}-linux-x64`);
    const isClang = archive.id === ENV_DEFAULTS.clang.id;
    const known = archive.id.startsWith("cmake-")
      ? { ...ENV_DEFAULTS.cmake.artifacts["linux-x86_64"], id: "cmake-3.31.12-linux-x86_64" }
      : isClang
        ? { id: ENV_DEFAULTS.clang.id, url: ENV_DEFAULTS.clang.url, algorithm: ENV_DEFAULTS.clang.algorithm, digest: ENV_DEFAULTS.clang.digest }
        : dotnetSdk
          ? { ...dotnetSdk.artifacts["linux-x64"], id: `dotnet-sdk-${dotnetSdk.sdk}-linux-x64` }
          : dotnetRuntime?.runtime_artifact
            ? { ...dotnetRuntime.runtime_artifact, id: `dotnet-runtime-${dotnetRuntime.runtime_artifact_version}-linux-x64` }
          : matchingNode
            ? { ...matchingNode.artifact, id: `node-${matchingNode.version}-linux-x64` }
            : null;
    if (!known || archive.id !== known.id || archive.url !== known.url || archive.algorithm !== known.algorithm || archive.digest !== known.digest) throw new TypeError(`archive '${archive.id}' is not an approved pinned artifact`);
    const policy = archive.id.startsWith("cmake-")
      ? "cdas.fetch.kitware.v1"
      : isClang
        ? "cdas.fetch.llvm.v1"
        : matchingNode
          ? "cdas.fetch.nodejs.v1"
          : "cdas.fetch.dotnet.v1";
    const url = validateUrl(archive.url, policy);
    if (!url) throw new TypeError(`archive '${archive.id}' has an unapproved source`);
    items.push({ id: archive.id, kind: "archive", url: url.toString(), algorithm: archive.algorithm, digest: archive.digest, destination: `archives/${archive.id}.archive`, allowedHostPolicy: policy });
  }
  for (const pkg of recipe.debianPackages) {
    const url = validateUrl(pkg.snapshotUrl, "cdas.fetch.debian-snapshot.v1");
    if (!url || decodeURIComponent(url.pathname.split("/").at(-1) ?? "") !== pkg.filename) throw new TypeError(`Debian package '${pkg.name}' has an unapproved source`);
    items.push({ id: pkg.name, kind: "debian-package", url: url.toString(), algorithm: "sha256", digest: pkg.sha256, destination: `debs/${pkg.filename}`, allowedHostPolicy: "cdas.fetch.debian-snapshot.v1" });
  }
  for (const profile of recipe.ecosystems) for (const lock of profile.packageSets) {
    if (lock.registryPolicyId === USER_INSTALLED_POLICY) continue; // the user's own installed files: nothing is fetched
    if (profile.name === "node" && lock.manager.startsWith("npm@") && lock.registryPolicyId === "cdas.registry.npm.v1") {
      for (const pkg of lock.packages) {
        const url = validateUrl(pkg.url, "cdas.fetch.npm.v1");
        if (!url || typeof pkg.sha512 !== "string" || !/^[0-9a-f]{128}$/.test(pkg.sha512)) throw new TypeError(`npm package '${pkg.name}@${pkg.version}' has an unapproved source or invalid SHA-512`);
        items.push({ id: `npm:${pkg.name}@${pkg.version}:${pkg.sha512}`, kind: "npm-package", url: url.toString(), algorithm: "sha512", digest: pkg.sha512, destination: `packages/npm/${pkg.sha512}.tgz`, allowedHostPolicy: "cdas.fetch.npm.v1" });
      }
      continue;
    }
    if (profile.name === "dotnet" && lock.manager === "nuget@lock-v1" && lock.registryPolicyId === "cdas.registry.nuget.v1") {
      for (const pkg of lock.packages) {
        const url = validateUrl(pkg.url, "cdas.fetch.nuget.v1");
        if (!url || typeof pkg.sha512 !== "string" || !/^[0-9a-f]{128}$/.test(pkg.sha512)) throw new TypeError(`NuGet package '${pkg.name}@${pkg.version}' has an unapproved source or invalid SHA-512`);
        items.push({ id: `nuget:${pkg.name}@${pkg.version}:${pkg.sha512}`, kind: "nuget-package", url: url.toString(), algorithm: "sha512", digest: pkg.sha512, destination: `packages/nuget/${pkg.sha512}.nupkg`, allowedHostPolicy: "cdas.fetch.nuget.v1" });
      }
      continue;
    }
    if (profile.name === "python" && lock.manager === "pip@wheel-lock-v1" && lock.registryPolicyId === "cdas.registry.pypi.v1") {
      for (const pkg of lock.packages) {
        const url = validateUrl(pkg.url, "cdas.fetch.pypi.v1");
        if ("sha256" in pkg) {
          if (!url || !/^[0-9a-f]{64}$/.test(pkg.sha256) || !/^[A-Za-z0-9][A-Za-z0-9._+-]*\.(?:whl|tar\.gz|zip)$/.test(pkg.filename)) throw new TypeError("Invalid locked Python artifact");
          items.push({ id: `pypi:${pkg.name}@${pkg.version}:${pkg.sha256}`, kind: "python-wheel", url: url.toString(), algorithm: "sha256", digest: pkg.sha256, destination: `packages/python/${pkg.sha256}/${pkg.filename}`, allowedHostPolicy: "cdas.fetch.pypi.v1" });
          continue;
        }
        if (!url || !/^[0-9a-f]{128}$/.test(pkg.sha512)) throw new TypeError(`Python wheel '${pkg.name}@${pkg.version}' has an unapproved source or invalid SHA-512`);
        items.push({ id: `pypi:${pkg.name}@${pkg.version}:${pkg.sha512}`, kind: "python-wheel", url: url.toString(), algorithm: "sha512", digest: pkg.sha512, destination: `packages/python/${pkg.sha512}.whl`, allowedHostPolicy: "cdas.fetch.pypi.v1" });
      }
      continue;
    }
    throw new TypeError(`package lock '${lock.projectIdentity}' has no verified fetch adapter`);
  }
  items.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  const uniqueItems: FetchItem[] = [];
  for (const item of items) {
    const previous = uniqueItems.at(-1);
    if (previous?.id === item.id) {
      if (hashJson(previous) !== hashJson(item)) throw new TypeError(`package artifact '${item.id}' has conflicting sources`);
      continue;
    }
    uniqueItems.push(item);
  }
  const destinations = new Set<string>();
  const ids = new Set<string>();
  for (const item of uniqueItems) {
    if (!safeRelative(item.destination) || destinations.has(item.destination) || ids.has(item.id)) throw new TypeError(`invalid or duplicate fetch item '${item.id}'`);
    destinations.add(item.destination);
    ids.add(item.id);
  }
  const imageStages = environmentImageStages(recipe);
  return { schema: ENV_FETCH_MANIFEST_SCHEMA, recipe_hash: recipeHash, base_image: { ...recipe.baseImage }, ...(imageStages.length ? { image_stages: imageStages } : {}), items: uniqueItems };
}

/** Revalidates serialized manifests before access to the network or cache. */
export function validateEnvironmentFetchManifest(value: unknown): value is EnvironmentFetchManifest {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const m = value as Record<string, unknown>;
  if (Object.keys(m).sort().join("\0") !== ["base_image", "items", "recipe_hash", "schema", ...("image_stages" in m ? ["image_stages"] : [])].sort().join("\0") || m.schema !== ENV_FETCH_MANIFEST_SCHEMA || typeof m.recipe_hash !== "string" || !/^[0-9a-f]{64}$/.test(m.recipe_hash)) return false;
  if (typeof m.base_image !== "object" || m.base_image === null || Array.isArray(m.base_image)) return false;
  const base = m.base_image as Record<string, unknown>;
  if (Object.keys(base).sort().join("\0") !== "digest\0reference" || typeof base.reference !== "string" || typeof base.digest !== "string" || (!APPROVED_IMAGES.includes(base.reference) && !CPP_IMAGES.some((c) => c.image === base.reference)) || !base.reference.endsWith(`@sha256:${base.digest}`)) return false;
  if ("image_stages" in m) {
    if (!Array.isArray(m.image_stages) || !m.image_stages.length) return false;
    let previous = "";
    for (const stage of m.image_stages) {
      if (typeof stage !== "object" || stage === null || Array.isArray(stage)) return false;
      const row = stage as Record<string, unknown>;
      if (Object.keys(row).sort().join("\0") !== "digest\0reference" || typeof row.reference !== "string" || typeof row.digest !== "string" || !/^[0-9a-f]{64}$/.test(row.digest) || !row.reference.endsWith(`@sha256:${row.digest}`) || !APPROVED_IMAGES.includes(row.reference) || row.reference <= previous || row.reference === base.reference) return false;
      previous = row.reference;
    }
  }
  if (!Array.isArray(m.items)) return false;
  const approved = new Map<string, FetchItem>();
  for (const a of [
    { id: "cmake-3.31.12-linux-x86_64", ...ENV_DEFAULTS.cmake.artifacts["linux-x86_64"], kind: "archive" as const, destination: "archives/cmake-3.31.12-linux-x86_64.archive", allowedHostPolicy: "cdas.fetch.kitware.v1" as const },
    { id: ENV_DEFAULTS.clang.id, url: ENV_DEFAULTS.clang.url, algorithm: ENV_DEFAULTS.clang.algorithm, digest: ENV_DEFAULTS.clang.digest, kind: "archive" as const, destination: `archives/${ENV_DEFAULTS.clang.id}.archive`, allowedHostPolicy: "cdas.fetch.llvm.v1" as const },
    ...ENV_DEFAULTS.dotnet_sdk.map((sdk) => ({ id: `dotnet-sdk-${sdk.sdk}-linux-x64`, ...sdk.artifacts["linux-x64"], kind: "archive" as const, destination: `archives/dotnet-sdk-${sdk.sdk}-linux-x64.archive`, allowedHostPolicy: "cdas.fetch.dotnet.v1" as const })),
    ...ENV_DEFAULTS.dotnet_sdk.flatMap((sdk) => sdk.runtime_artifact && sdk.runtime_artifact_version ? [{ id: `dotnet-runtime-${sdk.runtime_artifact_version}-linux-x64`, ...sdk.runtime_artifact, kind: "archive" as const, destination: `archives/dotnet-runtime-${sdk.runtime_artifact_version}-linux-x64.archive`, allowedHostPolicy: "cdas.fetch.dotnet.v1" as const }] : []),
    ...NODE_IMAGES.map((node) => ({ id: `node-${node.version}-linux-x64`, ...node.artifact, kind: "archive" as const, destination: `archives/node-${node.version}-linux-x64.archive`, allowedHostPolicy: "cdas.fetch.nodejs.v1" as const })),
  ]) approved.set(a.id, { id: a.id, kind: a.kind, url: a.url, algorithm: a.algorithm, digest: a.digest, destination: a.destination, allowedHostPolicy: a.allowedHostPolicy });
  const seen = new Set<string>();
  let previousId = "";
  for (const item of m.items) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) return false;
    const row = item as Record<string, unknown>;
    if (Object.keys(row).sort().join("\0") !== ["id", "kind", "url", "algorithm", "digest", "destination", "allowedHostPolicy"].sort().join("\0") || typeof row.id !== "string" || seen.has(row.id)) return false;
    const expected = approved.get(row.id);
    const npmPackage = row.kind === "npm-package" && row.algorithm === "sha512" && typeof row.url === "string" && validateUrl(row.url, "cdas.fetch.npm.v1") !== null && typeof row.digest === "string" && /^[0-9a-f]{128}$/.test(row.digest) && row.id === `npm:${row.id.slice(4).split(":")[0]}:${row.digest}` && row.destination === `packages/npm/${row.digest}.tgz` && row.allowedHostPolicy === "cdas.fetch.npm.v1";
    const nugetPackage = row.kind === "nuget-package" && row.algorithm === "sha512" && typeof row.url === "string" && validateUrl(row.url, "cdas.fetch.nuget.v1") !== null && typeof row.digest === "string" && /^[0-9a-f]{128}$/.test(row.digest) && row.id === `nuget:${row.id.slice(6).split(":")[0]}:${row.digest}` && row.destination === `packages/nuget/${row.digest}.nupkg` && row.allowedHostPolicy === "cdas.fetch.nuget.v1";
    const wheelUrl = typeof row.url === "string" ? validateUrl(row.url, "cdas.fetch.pypi.v1") : null;
    const filename = wheelUrl?.pathname.split("/").at(-1) ?? "";
    const pypiWheel = row.kind === "python-wheel" && wheelUrl !== null && typeof row.digest === "string" && row.id === `pypi:${row.id.slice(5).split(":")[0]}:${row.digest}` && row.allowedHostPolicy === "cdas.fetch.pypi.v1" && (row.algorithm === "sha512" && /^[0-9a-f]{128}$/.test(row.digest) && row.destination === `packages/python/${row.digest}.whl` || row.algorithm === "sha256" && /^[0-9a-f]{64}$/.test(row.digest) && /^[A-Za-z0-9][A-Za-z0-9._+-]*\.whl$/.test(filename) && row.destination === `packages/python/${row.digest}/${filename}`);
    if ((!expected && !npmPackage && !nugetPackage && !pypiWheel) || (expected && (["id", "kind", "url", "algorithm", "digest", "destination", "allowedHostPolicy"] as const).some((k) => row[k] !== expected[k])) || (previousId && row.id <= previousId)) return false;
    seen.add(row.id);
    previousId = row.id;
  }
  return true;
}

export interface FetchResponse { ok: boolean; status: number; url: string; headers?: { get(name: string): string | null }; body?: Response["body"]; arrayBuffer(): Promise<ArrayBuffer> }
export type FetchAdapter = (url: string) => Promise<FetchResponse>;
export type ArtifactWriter = (path: string, bytes: Uint8Array) => void;
export type BaseImageAdapter = (reference: string, digest: string, signal?: AbortSignal, deadlineMs?: number) => Promise<"FETCHED" | "FAILED">;

function writeArtifactAtomically(path: string, bytes: Uint8Array): void {
  guardedMkdir("env_fetch.mkdir", dirname(path));
  const temp = `${path}.${randomUUID()}.part`;
  guardedWriteFile("env_fetch.write", temp, bytes, { flag: "wx" });
  try { guardedRename("env_fetch.rename", temp, path); }
  finally { rmSync(temp, { force: true }); }
}

async function discardBody(response: FetchResponse | null): Promise<void> {
  try { await response?.body?.cancel(); }
  catch (error) { logSwallowed("env_fetch.body_cancel_failed", error, {}, "INFO"); }
}

function ensureSafeParent(root: string, rel: string): boolean {
  try { mkdirSync(root, { recursive: true }); } catch (e) { logSwallowed("env_fetch.ensure_safe_parent_failed", e); return false; }
  let current = root;
  for (const part of dirname(rel).split(/[\\/]/).filter(Boolean)) {
    current = joinPath(current, part);
    try { mkdirSync(current); } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") logSwallowed("env_fetch.ensure_safe_parent_failed_2", e);
      /* Existing entry is checked below; EEXIST is expected when two fetch paths create the same parent. */
    }
    try { const st = lstatSync(current); if (!st.isDirectory() || st.isSymbolicLink()) return false; } catch (e) { logSwallowed("env_fetch.ensure_safe_parent_failed_3", e, {}, "INFO"); return false; }
  }
  try { const st = lstatSync(root); return st.isDirectory() && !st.isSymbolicLink(); } catch (e) { logSwallowed("env_fetch.ensure_safe_parent_failed_4", e, {}, "INFO"); return false; }
}
const joinPath = (...parts: string[]): string => resolve(...parts);

/** Fetches manifest artifacts through an injected HTTPS adapter and verifies before atomic publication. */
export async function fetchEnvironmentArtifacts(
  manifest: EnvironmentFetchManifest,
  recipe: EnvRecipeV1,
  cacheDir: string,
  options: { fetcher?: FetchAdapter; writer?: ArtifactWriter; ensureBaseImage?: BaseImageAdapter; maxBytes?: number; signal?: AbortSignal; deadlineMs?: number } = {},
): Promise<FetchResult> {
  if (!validateEnvironmentFetchManifest(manifest)) return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records: [], failure_code: "FETCH_MANIFEST_INVALID" };
  let expectedManifest: EnvironmentFetchManifest;
  try { expectedManifest = createEnvironmentFetchManifest(recipe, manifest.recipe_hash); } catch (e) { logSwallowed("env_fetch.fetch_environment_artifacts_failed", e);  return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records: [], failure_code: "FETCH_MANIFEST_INVALID" }; }
  if (hashJson(expectedManifest) !== hashJson(manifest)) return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records: [], failure_code: "FETCH_MANIFEST_INVALID" };
  if (!isAbsolute(cacheDir)) return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records: [], failure_code: "FETCH_CACHE_PATH_INVALID" };
  const root = resolve(cacheDir);
  const records: FetchRecord[] = [];
  const fetchStarted = Date.parse(systemClock.nowIso());
  const selectedItems = manifest.items;
  logSwallowed("env_fetch.started", new Error("Stage 15 dependency acquisition started"), { recipe_hash: manifest.recipe_hash, os: recipe.platform, image: recipe.baseImage.reference, artifacts: selectedItems.length, languages: recipe.ecosystems.map((p) => p.name).join(",") }, "INFO");
  if (options.deadlineMs !== undefined && options.deadlineMs <= Date.parse(systemClock.nowIso())) return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records: [], failure_code: "RUN_BUDGET_EXHAUSTED" };
  const ensureBaseImage = options.ensureBaseImage ?? ((reference, expectedDigest, signal, deadlineMs) => ensureApprovedBaseImage(reference, expectedDigest, undefined, signal, deadlineMs));
  let imageStatus: "FETCHED" | "FAILED" = "FAILED";
  let imageFailureDetail: string | undefined;
  {
    try { imageStatus = await ensureBaseImage(manifest.base_image.reference, manifest.base_image.digest, options.signal, options.deadlineMs); } catch (e) {
      imageFailureDetail = e instanceof Error ? e.message : String(e);
      logSwallowed("env_fetch.fetch_environment_artifacts_failed_2", e, { recipe_hash: manifest.recipe_hash, base_image: manifest.base_image.reference }, "ERROR");
      if (e instanceof DockerPlatformError) return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: e.message };
      if (typeof e === "object" && e !== null && "code" in e && e.code === "RUN_BUDGET_EXHAUSTED") return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: "RUN_BUDGET_EXHAUSTED", failure_detail: imageFailureDetail.slice(0, 1200) };
      imageStatus = "FAILED";
    }
    logSwallowed("env_fetch.base_image", new Error(`approved image ${imageStatus.toLowerCase()}`), { image: manifest.base_image.reference, expected_digest: manifest.base_image.digest, reason: "digest-pinned Stage 15 recipe base image" }, imageStatus === "FAILED" ? "ERROR" : "INFO");
    if (imageStatus === "FAILED") {
      const failureCode = /read.only file system/i.test(imageFailureDetail ?? "") ? "DOCKER_STORAGE_READ_ONLY" : /input\/output error|i\/o error/i.test(imageFailureDetail ?? "") ? "DOCKER_STORAGE_IO_ERROR" : "BASE_IMAGE_FETCH_FAILED";
      return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: failureCode, ...(imageFailureDetail ? { failure_detail: imageFailureDetail.slice(0, 1200) } : {}) };
    }
    records.push({ id: "base-image", status: imageStatus, sha256: manifest.base_image.digest, bytes: 0 });
  }
  for (const stage of manifest.image_stages ?? []) {
    let status: "FETCHED" | "FAILED";
    try { status = await ensureBaseImage(stage.reference, stage.digest, options.signal, options.deadlineMs); } catch (e) {
      imageFailureDetail = e instanceof Error ? e.message : String(e);
      logSwallowed("env_fetch.image_stage_failed", e, { recipe_hash: manifest.recipe_hash, image: stage.reference }, "ERROR");
      if (typeof e === "object" && e !== null && "code" in e && e.code === "RUN_BUDGET_EXHAUSTED") return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: "RUN_BUDGET_EXHAUSTED", failure_detail: imageFailureDetail.slice(0, 1200) };
      status = "FAILED";
    }
    logSwallowed("env_fetch.image_stage", new Error(`approved stage image ${status.toLowerCase()}`), { image: stage.reference, expected_digest: stage.digest, recipe_hash: manifest.recipe_hash }, status === "FAILED" ? "ERROR" : "INFO");
    if (status === "FAILED") {
      const failureCode = /read.only file system/i.test(imageFailureDetail ?? "") ? "DOCKER_STORAGE_READ_ONLY" : /input\/output error|i\/o error/i.test(imageFailureDetail ?? "") ? "DOCKER_STORAGE_IO_ERROR" : "IMAGE_STAGE_FETCH_FAILED";
      return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: failureCode, ...(imageFailureDetail ? { failure_detail: imageFailureDetail.slice(0, 1200) } : {}) };
    }
    records.push({ id: `image-stage:${stage.reference}`, status, sha256: stage.digest, bytes: 0 });
  }
  for (const item of selectedItems) {
    const itemStarted = Date.parse(systemClock.nowIso());
    const source = validateUrl(item.url, item.allowedHostPolicy);
    if (!source || !safeRelative(item.destination)) return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: "FETCH_SOURCE_NOT_ALLOWED" };
    const dest = resolve(root, item.destination);
    const rel = relative(root, dest);
    if (!rel || rel.startsWith(`..${sep}`) || rel === ".." || isAbsolute(rel)) return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: "FETCH_DESTINATION_INVALID" };
    if (!ensureSafeParent(root, rel)) return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: "FETCH_DESTINATION_INVALID" };
    try {
      const existing = lstatSync(dest);
      if (!existing.isFile() || existing.isSymbolicLink()) return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: "FETCH_DESTINATION_INVALID" };
      unlinkSync(dest);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") { logSwallowed("env_fetch.destination_prepare_failed", error, { id: item.id }, "WARN"); return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: "FETCH_DESTINATION_INVALID" }; }
    }
    const verifyBytes = (bytes: Uint8Array): boolean => {
      if (digest(item.algorithm, bytes) === item.digest) return true;
      if (item.kind === "nuget-package" && computeNugetContentHashHex(bytes) === item.digest) return true;
      return false;
    };
    logSwallowed("env_fetch.artifact_start", new Error(`fetching ${item.kind}`), { id: item.id, host: source.hostname, destination: item.destination, expected_digest: item.digest, algorithm: item.algorithm, timeout_ms: 600_000, max_bytes: options.maxBytes ?? 2_000_000_000 }, "INFO");
    // Every failure below is logged with its reason in words (the result carries only the code), and a download that arrives
    // empty, cut short or with the wrong checksum is CORRECTED by downloading it once more before it is rejected.
    const stop = (code: string, why: string): FetchResult => {
      logSwallowed("env_fetch.item_failed", new Error(`'${item.id}' from ${source.host}: ${why} (code ${code})`), { elapsed_ms: Date.parse(systemClock.nowIso()) - itemStarted, destination: item.destination, expected_digest: item.digest }, "ERROR");
      return { schema: "cdas.env_fetch_result.v1", status: "FETCH_FAILED", records, failure_code: code } as FetchResult;
    };
    let fetched: { sha256: string; bytes: number } | null = null;
    const maxBytes = options.maxBytes ?? 2_000_000_000;
    download: for (let attempt = 0; attempt < 2 && fetched === null; attempt++) {
          const remainingMs = options.deadlineMs === undefined ? 600_000 : Math.min(600_000, options.deadlineMs - Date.parse(systemClock.nowIso()));
          if (remainingMs <= 0) return stop("RUN_BUDGET_EXHAUSTED", "CDAS run time budget expired before artifact download");
          const timeout = AbortSignal.timeout(remainingMs);
      const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
      let response: FetchResponse | null = null;
      let current = source;
      for (let redirect = 0; redirect <= 5; redirect++) {
        try {
          signal.throwIfAborted();
          response = await fetchWithRetry("env_fetch.request", current.toString(), { redirect: "manual", signal }, {
            attempts: 1,
            timeoutMs: remainingMs,
            ...(options.fetcher ? { fetcher: async (url) => await options.fetcher!(url) as unknown as Response } : {}),
          }) as FetchResponse;
        } catch (error) {
          const code = options.signal?.aborted ? "FETCH_CANCELLED" : options.deadlineMs !== undefined && Date.parse(systemClock.nowIso()) >= options.deadlineMs ? "RUN_BUDGET_EXHAUSTED" : timeout.aborted ? "FETCH_TIMEOUT" : "FETCH_FAILED";
          logSwallowed("env_fetch.request_failed", error, { id: item.id, attempt: attempt + 1, host: current.hostname, code }, "WARN");
          if (attempt === 0 && !options.signal?.aborted && code !== "RUN_BUDGET_EXHAUSTED") continue download;
          return stop(code, String(error));
        }
        const responseUrl = response.url || current.toString();
        if ([301, 302, 303, 307, 308].includes(response.status)) {
          await discardBody(response);
          const location = response.headers?.get("location");
          if (!location || redirect === 5) return stop("FETCH_SOURCE_NOT_ALLOWED", "too many redirects, or a redirect with no address");
          let target: URL | null = null;
          try { target = validateUrl(new URL(location, responseUrl).toString(), item.allowedHostPolicy, true); } catch (e) { logSwallowed("env_fetch.verify_bytes_failed_2", e, {}, "INFO");  target = null; }
          if (!target) return stop("FETCH_SOURCE_NOT_ALLOWED", `a redirect pointed to ${location}, which is outside the approved download hosts`);
          current = target;
          continue;
        }
        break;
      }
      logSwallowed("env_fetch.http_response", new Error(`artifact server answered HTTP ${response?.status ?? "no response"}`), { id: item.id, attempt: attempt + 1, host: current.hostname, status: response?.status, redirected: current.hostname !== source.hostname }, response?.ok ? "INFO" : "WARN");
      const final = response ? validateUrl(response.url || current.toString(), item.allowedHostPolicy, true) : null;
      if (!response?.ok || !final) {
        await discardBody(response);
        if (response && final && [408, 429, 500, 502, 503, 504].includes(response.status)) {
          if (attempt === 0) continue;
          return stop("FETCH_FAILED", `the approved server returned HTTP ${response.status} after retrying`);
        }
        return stop("FETCH_SOURCE_NOT_ALLOWED", response && !response.ok ? `the server answered HTTP ${response.status}; check the package name and version, or try again later` : "the final address is outside the approved download hosts");
      }
      const declaredSize = response.headers?.get("content-length");
      if (declaredSize && /^\d+$/.test(declaredSize) && Number(declaredSize) > maxBytes) {
        await discardBody(response);
        return stop("ARTIFACT_SIZE_INVALID", `Content-Length ${declaredSize} exceeds the ${maxBytes} byte limit`);
      }
      if (response.body && !options.writer) {
        const part = `${dest}.${randomUUID()}.part`;
        const sha256 = createHash("sha256");
        const expectedHash = item.algorithm === "sha256" ? sha256 : createHash(item.algorithm);
        let count = 0;
        let nextProgress = Date.parse(systemClock.nowIso()) + 15_000;
        let code = "FETCH_FAILED";
        try {
          const verify = new Transform({
            transform(chunk: Buffer, _encoding, done) {
              count += chunk.byteLength;
              if (count > maxBytes) {
                code = "ARTIFACT_SIZE_INVALID";
                done(new Error(`received ${count} bytes, exceeding the ${maxBytes} byte limit`));
                return;
              }
              sha256.update(chunk);
              if (expectedHash !== sha256) expectedHash.update(chunk);
              const now = Date.parse(systemClock.nowIso());
              if (now >= nextProgress) {
                nextProgress = now + 15_000;
                logSwallowed("env_fetch.stream_progress", new Error("receiving artifact"), { id: item.id, attempt: attempt + 1, bytes_received: count, elapsed_ms: now - itemStarted }, "INFO");
              }
              done(null, chunk);
            },
          });
          // Node and DOM declare different BYOB overloads for the same runtime stream.
          const body = response.body as unknown as Parameters<typeof Readable.fromWeb>[0];
          await pipeline(Readable.fromWeb(body), verify, createWriteStream(part, { flags: "wx" }), { signal });
          if (count === 0) {
            code = "ARTIFACT_SIZE_INVALID";
            throw new Error("the response body was empty");
          }
          const sha = sha256.digest("hex");
          code = "ARTIFACT_DIGEST_MISMATCH";
          const actual = expectedHash === sha256 ? sha : expectedHash.digest("hex");
          if (!matchesArtifactDigest(part, item, actual)) throw new Error(`expected ${item.algorithm} ${item.digest}, received ${actual}`);
          code = "FETCH_CACHE_WRITE_FAILED";
          signal.throwIfAborted();
          guardedRename("env_fetch.rename", part, dest);
          fetched = { sha256: sha, bytes: count };
        } catch (error) {
          if (options.signal?.aborted) code = "FETCH_CANCELLED";
          else if (signal.aborted) code = "FETCH_TIMEOUT";
          else if (typeof error === "object" && error !== null && "code" in error && ["ENOSPC", "EACCES", "EPERM", "EEXIST", "EIO"].includes(String(error.code))) code = "FETCH_CACHE_WRITE_FAILED";
          const detail = `attempt ${attempt + 1}, ${count} bytes received: ${String(error)}`;
          logSwallowed("env_fetch.stream_failed", error, { id: item.id, attempt: attempt + 1, bytes: count, code, elapsed_ms: Date.parse(systemClock.nowIso()) - itemStarted }, "WARN");
          if (attempt === 1 || !["FETCH_FAILED", "FETCH_TIMEOUT", "ARTIFACT_DIGEST_MISMATCH"].includes(code)) return stop(code, detail);
        } finally {
          if (!fetched) try { rmSync(part, { force: true }); } catch (error) { logSwallowed("env_fetch.partial_cleanup_failed", error, { path: part }, "WARN"); }
        }
        continue;
      }
      let got: Uint8Array;
      try { got = new Uint8Array(await response.arrayBuffer()); } catch (e) { logSwallowed("env_fetch.verify_bytes_failed_3", e, {}, "WARN"); if (attempt === 0) continue; return stop("FETCH_FAILED", `the download was cut off while reading it: ${(e as Error).message}`); }
      if (got.byteLength === 0 || got.byteLength > (options.maxBytes ?? 2_000_000_000)) {
        if (attempt === 0) { logSwallowed("env_fetch.download_corrected", new Error(`'${item.id}' arrived with an unexpected size (${got.byteLength} bytes); downloading it once more`), {}, "INFO"); continue; }
        return stop("ARTIFACT_SIZE_INVALID", `the download has an unexpected size (${got.byteLength} bytes)`);
      }
      if (!verifyBytes(got)) {
        if (attempt === 0) { logSwallowed("env_fetch.download_corrected", new Error(`'${item.id}' does not match its checksum; downloading it once more`), {}, "INFO"); continue; }
        return stop("ARTIFACT_DIGEST_MISMATCH", "the download does not match the checksum in the lock file after two downloads, so it was discarded (the file on the server differs from what was locked)");
      }
      try { (options.writer ?? writeArtifactAtomically)(dest, got); } catch (e) { return stop("FETCH_CACHE_WRITE_FAILED", (e as Error).message); }
      fetched = { sha256: digest("sha256", got), bytes: got.byteLength };
    }
    if (fetched === null) return stop("FETCH_FAILED", "the download could not be completed");
    records.push({ id: item.id, status: "FETCHED", ...fetched });
    logSwallowed("env_fetch.artifact_verified", new Error("download verified and written"), { id: item.id, ...fetched, destination: item.destination, elapsed_ms: Date.parse(systemClock.nowIso()) - itemStarted }, "INFO");
  }
  logSwallowed("env_fetch.completed", new Error("Stage 15 dependency acquisition completed"), { recipe_hash: manifest.recipe_hash, records: records.length, fetched_bytes: records.reduce((n, record) => n + record.bytes, 0), fetched_artifacts: records.filter(record => record.bytes > 0).map(record => record.id), elapsed_ms: Date.parse(systemClock.nowIso()) - fetchStarted }, "INFO");
  return { schema: "cdas.env_fetch_result.v1", status: "FETCHED", records, failure_code: null };
}

/** Pulls only an already approved digest reference, then verifies the daemon reports that exact immutable identity. */
export async function ensureApprovedBaseImage(reference: string, expectedDigest: string, docker = process.env.CDAS_DOCKER ?? "docker", signal?: AbortSignal, deadlineMs?: number): Promise<"FETCHED" | "FAILED"> {
  const image = /^([^@\s]+)@sha256:([0-9a-f]{64})$/.exec(reference);
  if (!image || image[2] !== expectedDigest || (!APPROVED_IMAGES.includes(reference) && !CPP_IMAGES.some((c) => c.image === reference))) return "FAILED";
  const remainingMs = (): number => Math.min(6 * 60 * 60_000, deadlineMs === undefined ? 6 * 60 * 60_000 : deadlineMs - Date.parse(systemClock.nowIso()));
  const boundedTimeout = (limitMs: number): number => {
    const remaining = remainingMs();
    if (remaining <= 0) throw Object.assign(new Error("CDAS run time budget expired during approved image acquisition"), { code: "RUN_BUDGET_EXHAUSTED" });
    return Math.min(limitMs, remaining);
  };
  const verifyIdle = dockerActionIdleVerifier(discoverDocker(docker));
  const platform = await withDockerAction(() => checkedSpawnAsync("env_fetch.daemon_os", "checking the selected Docker engine OS before image acquisition", docker, ["info", "--format", "{{.OSType}}"], { timeout: boundedTimeout(20_000), maxOutputBytes: 1024 * 1024, ...(signal ? { signal } : {}) }), signal, verifyIdle);
  if (!platform.ok) throw new Error(`DOCKER_OS_CHECK_FAILED: ${platform.explanation}`);
  requireDockerOs(platform.stdout, "linux");
  const inspect = async (): Promise<boolean> => {
    try {
      const ran = await withDockerAction(() => checkedSpawnAsync("env_fetch.image_inspect", "checking whether the approved base image is already present", docker, ["image", "inspect", "--format", "{{json .}}", reference], { timeout: boundedTimeout(20_000), maxOutputBytes: 4 * 1024 * 1024, quietStatuses: [1], ...(signal ? { signal } : {}) }), signal, verifyIdle);
      if (ran.status === 1) return false;
      if (!ran.ok) return false;
      const info: unknown = JSON.parse(ran.stdout);
      return typeof info === "object" && info !== null && "RepoDigests" in info && Array.isArray(info.RepoDigests) && info.RepoDigests.includes(reference) && "Os" in info && info.Os === "linux" && "Architecture" in info && info.Architecture === "amd64";
    } catch (e) { logSwallowed("env_fetch.inspect_failed", e, {}, "INFO"); return false; }
  };
  const pulled = await withDockerAction(() => checkedSpawnAsync("env_fetch.image_pull", `pulling the approved base image ${reference}`, docker, ["pull", "--platform=linux/amd64", reference], { timeout: boundedTimeout(6 * 60 * 60_000), inactivityTimeout: 4 * 60_000, maxOutputBytes: 16 * 1024 * 1024, ...(signal ? { signal } : {}) }), signal, verifyIdle);
  if (!pulled.ok) throw new Error(pulled.explanation || pulled.stderr || "Docker failed to fetch the approved image.");
  return await inspect() ? "FETCHED" : "FAILED";
}

export const environmentFetchManifestHash = (manifest: EnvironmentFetchManifest): string => hashJson(manifest);
