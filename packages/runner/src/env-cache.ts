import { randomUUID } from "node:crypto";
import { dockerCheckedRunAsync } from "./docker-run.js";
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { guardedMkdir, guardedRename, guardedWriteFile, hashJson, noopLogger, sha256Hex, type Logger, logSwallowed, readJsonBounded, systemClockNowMs } from "@cdas/core";
import { ENV_RECIPE_GENERATOR_VERSION, hashEnvironmentRecipe, renderEnvironmentDockerfile, validateEnvironmentRecipe, type EnvRecipeV1 } from "./env-recipe.js";
import { createEnvironmentFetchManifest, fetchEnvironmentArtifacts, validateEnvironmentFetchManifest, type ArtifactWriter, type BaseImageAdapter, type EnvironmentFetchManifest, type FetchAdapter } from "./env-fetch.js";
import { hashArtifactFile, matchesArtifactDigest } from "./env-artifact.js";
import { buildEnvironmentImage, MAX_IMAGE_BUILD_TIMEOUT_MS, type DockerCommandExecutor, type EnvironmentBuildResult } from "./env-build.js";

export const ENV_PROVENANCE_SCHEMA = "cdas.env_provenance.v2";
export const ENV_COMPLETE_SCHEMA = "cdas.env_cache_complete.v1";
export interface CachedEnvironmentResult {
  schema: "cdas.env_cache_result.v1";
  status: "BUILT_UNAPPROVED" | "BLOCKED";
  recipe_hash: string;
  image_digest: string | null;
  failure_code: string | null;
  failure_detail?: string;
  build: EnvironmentBuildResult | null;
}
interface Provenance {
  schema: typeof ENV_PROVENANCE_SCHEMA;
  recipe_hash: string;
  template_version: string;
  generator_version: string;
  dependency_digests: string[];
  base_image: EnvRecipeV1["baseImage"];
  fetch_manifest_sha256: string;
  dockerfile_sha256: string;
  docker_version: string;
  buildkit_version: string;
  image_source: "docker-build";
  build_exit_code: 0 | null;
  image_digest: string;
  platform: "linux/amd64";
  probe: EnvironmentBuildResult["probe"];
}
interface CompleteMarker {
  schema: typeof ENV_COMPLETE_SCHEMA;
  recipe_hash: string;
  recipe_sha256: string;
  fetch_manifest_sha256: string;
  dockerfile_sha256: string;
  build_result_sha256: string;
  provenance_sha256: string;
}
export interface EnvironmentCacheOptions {
  fetcher?: FetchAdapter;
  writer?: ArtifactWriter;
  ensureBaseImage?: BaseImageAdapter;
  docker?: DockerCommandExecutor;
  maxBytes?: number;
  /** Stage 15 caller context for Docker diagnostics (planned action, commands and bound source identity). */
  diagnosticsContext?: Record<string, unknown>;
  /** Propagates MCP cancellation to active Docker CLI processes. */
  signal?: AbortSignal;
  /** Absolute deadline shared by acquisition, image construction, and project execution. */
  deadlineMs?: number;
  /** Concurrent reviews can wait for the existing recipe owner; no caller may remove another owner's lock. */
  lockWaitMs?: number;
}

const failRaw = (hash: string, code: string): CachedEnvironmentResult => ({ schema: "cdas.env_cache_result.v1", status: "BLOCKED", recipe_hash: hash, image_digest: null, failure_code: code, build: null });
const jsonBytes = (value: unknown): Buffer => Buffer.from(`${JSON.stringify(value, null, 2)}\n`, "utf8");
const writeAtomic = (path: string, bytes: Uint8Array): void => {
  guardedMkdir("env_cache.mkdir", dirname(path));
  const temp = `${path}.${randomUUID()}.part`;
  guardedWriteFile("env_cache.write", temp, bytes, { flag: "wx" });
  guardedRename("env_cache.rename", temp, path);
};
const readJson = (path: string): unknown => readJsonBounded(path);
const isInside = (root: string, path: string): boolean => { const r = relative(root, path); return r !== "" && r !== ".." && !r.startsWith(`..${sep}`) && !isAbsolute(r); };

function filesUnder(root: string): Map<string, string> | null {
  const files = new Map<string, string>();
  const visit = (dir: string): boolean => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch (e) { logSwallowed("env_cache.visit_failed", e); return false; }
    for (const entry of entries) {
      const abs = join(dir, entry.name);
      if (entry.isSymbolicLink()) return false;
      if (entry.isDirectory()) { if (!visit(abs)) return false; }
      else if (entry.isFile()) files.set(relative(root, abs).split(sep).join("/"), hashArtifactFile(abs));
      else return false;
    }
    return true;
  };
  return visit(root) ? files : null;
}

function expectedProvenance(recipe: EnvRecipeV1, recipeHash: string, manifest: EnvironmentFetchManifest, dockerfile: string, build: EnvironmentBuildResult): Provenance | null {
  if (build.status !== "IMAGE_VALIDATED" || !build.image_digest || !build.docker_version || !build.buildkit_version) return null;
  return {
    schema: ENV_PROVENANCE_SCHEMA,
    recipe_hash: recipeHash,
    template_version: recipe.templateVersion,
    generator_version: ENV_RECIPE_GENERATOR_VERSION,
    dependency_digests: [...recipe.dependencyDigests].sort(),
    base_image: recipe.baseImage,
    fetch_manifest_sha256: hashJson(manifest),
    dockerfile_sha256: sha256Hex(dockerfile),
    docker_version: build.docker_version,
    buildkit_version: build.buildkit_version,
    image_source: "docker-build",
    build_exit_code: 0,
    image_digest: build.image_digest,
    platform: build.platform,
    probe: build.probe,
  };
}

async function verifyExistingCache(recipe: EnvRecipeV1, recipeHash: string, finalDir: string, docker: DockerCommandExecutor): Promise<EnvironmentBuildResult | null> {
  try {
    const st = lstatSync(finalDir);
    if (!st.isDirectory() || st.isSymbolicLink()) return null;
    const storedRecipe = readJson(join(finalDir, "recipe.json"));
    if (!validateEnvironmentRecipe(storedRecipe).valid || hashEnvironmentRecipe(storedRecipe as EnvRecipeV1) !== recipeHash || hashJson(storedRecipe) !== hashJson(recipe)) return null;
    const manifest = readJson(join(finalDir, "fetch-manifest.json"));
    if (!validateEnvironmentFetchManifest(manifest)) return null;
    const expectedManifest = createEnvironmentFetchManifest(recipe, recipeHash);
    if (hashJson(manifest) !== hashJson(expectedManifest)) return null;
    const dockerfile = renderEnvironmentDockerfile(recipe);
    if (readFileSync(join(finalDir, "Dockerfile"), "utf8") !== dockerfile) return null;
    const build = readJson(join(finalDir, "build-result.json")) as EnvironmentBuildResult;
    if (build.schema !== "cdas.env_build_result.v1" || build.status !== "IMAGE_VALIDATED" || build.recipe_hash !== recipeHash || !build.image_digest || !/^sha256:[0-9a-f]{64}$/.test(build.image_digest)) return null;
    const provenance = readJson(join(finalDir, "provenance.json"));
    const expected = expectedProvenance(recipe, recipeHash, expectedManifest, dockerfile, build);
    if (!expected || hashJson(provenance) !== hashJson(expected)) return null;
    const complete = readJson(join(finalDir, ".complete")) as CompleteMarker;
    if (complete.schema !== ENV_COMPLETE_SCHEMA || complete.recipe_hash !== recipeHash || complete.recipe_sha256 !== hashJson(recipe) || complete.fetch_manifest_sha256 !== hashJson(expectedManifest) || complete.dockerfile_sha256 !== sha256Hex(dockerfile) || complete.build_result_sha256 !== hashJson(build) || complete.provenance_sha256 !== hashJson(provenance)) return null;
    const expectedFiles = new Map<string, string>();
    for (const item of expectedManifest.items) {
      const artifactPath = resolve(finalDir, item.destination);
      if (!isInside(finalDir, artifactPath)) return null;
      const artifact = lstatSync(artifactPath);
      if (!artifact.isFile() || artifact.isSymbolicLink()) return null;
      const actual = hashArtifactFile(artifactPath, item.algorithm);
      if (!matchesArtifactDigest(artifactPath, item, actual)) return null;
      expectedFiles.set(item.destination, item.algorithm === "sha256" ? actual : hashArtifactFile(artifactPath));
    }
    expectedFiles.set("recipe.json", sha256Hex(jsonBytes(recipe)));
    expectedFiles.set("fetch-manifest.json", sha256Hex(jsonBytes(expectedManifest)));
    expectedFiles.set("Dockerfile", sha256Hex(dockerfile));
    expectedFiles.set("build-result.json", sha256Hex(jsonBytes(build)));
    expectedFiles.set("provenance.json", sha256Hex(jsonBytes(provenance)));
    expectedFiles.set(".complete", sha256Hex(jsonBytes(complete)));
    expectedFiles.set("image-digest.txt", sha256Hex(`${build.image_digest}\n`));
    const observed = filesUnder(finalDir);
    if (!observed || observed.size !== expectedFiles.size || [...expectedFiles].some(([p, sha]) => observed.get(p) !== sha)) return null;
    const inspect = JSON.parse((await docker(["image", "inspect", "--format", "{{json .}}", build.image_digest])).stdout) as { Id?: string; Os?: string; Architecture?: string };
    if (inspect.Id !== build.image_digest || inspect.Os !== "linux" || inspect.Architecture !== "amd64") return null;
    return build;
  } catch (e) { logSwallowed("env_cache.verify_existing_cache_failed", e, {}, "INFO"); return null; }
}

/** Builds, validates, and atomically publishes one recipe-hash cache entry. */
export async function buildAndCacheEnvironment(recipe: EnvRecipeV1, recipeHash: string, cacheRoot: string, options: EnvironmentCacheOptions = {}, logger: Logger = noopLogger): Promise<CachedEnvironmentResult> {
  const fail = (hash: string, code: string): CachedEnvironmentResult => { logger.event("runner.env_cache.failed", { recipe_hash: hash, code }, "WARN"); return failRaw(hash, code); };
  if (!isAbsolute(cacheRoot)) return fail(recipeHash, "CACHE_ROOT_INVALID");
  if (!validateEnvironmentRecipe(recipe).valid || hashEnvironmentRecipe(recipe) !== recipeHash) return fail(recipeHash, "RECIPE_IDENTITY_INVALID");
  let manifest: EnvironmentFetchManifest;
  try { manifest = createEnvironmentFetchManifest(recipe, recipeHash); } catch (e) { logSwallowed("env_cache.fail_failed", e); return fail(recipeHash, "FETCH_MANIFEST_INVALID"); }
  const root = resolve(cacheRoot);
  const envRoot = join(root, "environments");
  const finalDir = join(envRoot, recipeHash);
  const lockDir = join(envRoot, `.${recipeHash}.lock`);
  try {
    mkdirSync(root, { recursive: true });
    const rootStat = lstatSync(root);
    if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) return fail(recipeHash, "CACHE_ROOT_INVALID");
    mkdirSync(envRoot, { recursive: true });
    const envStat = lstatSync(envRoot);
    if (!envStat.isDirectory() || envStat.isSymbolicLink()) return fail(recipeHash, "CACHE_ROOT_INVALID");
  } catch (e) { logSwallowed("env_cache.fail_failed_2", e, {}, "INFO"); return fail(recipeHash, "CACHE_ROOT_UNAVAILABLE"); }
  const now = systemClockNowMs();
  if (options.deadlineMs !== undefined && options.deadlineMs <= now) return fail(recipeHash, "RUN_BUDGET_EXHAUSTED");
  const requestedWaitMs = Number.isFinite(options.lockWaitMs) ? Math.min(30 * 60_000, Math.max(0, options.lockWaitMs!)) : 0;
  const waitMs = options.deadlineMs === undefined ? requestedWaitMs : Math.min(requestedWaitMs, Math.max(0, options.deadlineMs - now));
  const lockDeadline = now + waitMs;
  let waiting = false;
  for (;;) {
    if (options.signal?.aborted) return fail(recipeHash, "BUILD_CANCELLED");
    try { mkdirSync(lockDir); break; } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") return fail(recipeHash, "CACHE_ROOT_UNAVAILABLE");
      try {
        const st = lstatSync(lockDir);
        if (!st.isDirectory() || st.isSymbolicLink()) return fail(recipeHash, "CACHE_LOCK_INVALID");
      } catch (inspectionError) {
        if ((inspectionError as NodeJS.ErrnoException).code === "ENOENT") continue;
        return fail(recipeHash, "CACHE_LOCK_INVALID");
      }
      if (systemClockNowMs() >= lockDeadline) return fail(recipeHash, "CACHE_LOCKED");
      if (!waiting) { logger.event("runner.env_cache.waiting", { recipe_hash: recipeHash, wait_limit_ms: waitMs }); waiting = true; }
      await new Promise<void>((resolve) => {
        const done = () => { clearTimeout(timer); options.signal?.removeEventListener("abort", done); resolve(); };
        const timer = setTimeout(done, 250);
        options.signal?.addEventListener("abort", done, { once: true });
        if (options.signal?.aborted) done();
      });
    }
  }
  const ownsLock = true;
  let tempRoot: string | null = null;
  let ownsTemp = false;
  let preserveTemp = false;
  try {
    if (existsSync(finalDir)) {
      return fail(recipeHash, "RUN_ARTIFACTS_ALREADY_EXIST");
    }
    tempRoot = join(envRoot, `.${recipeHash}.${randomUUID()}.tmp`);
    mkdirSync(tempRoot);
    const tempStat = lstatSync(tempRoot);
    if (!tempStat.isDirectory() || tempStat.isSymbolicLink()) return fail(recipeHash, "CACHE_TEMP_PATH_INVALID");
    ownsTemp = true;
    const stagedDir = join(tempRoot, "environments", recipeHash);
    const fetchOptions = {
      ...(options.fetcher ? { fetcher: options.fetcher } : {}),
      ...(options.writer ? { writer: options.writer } : {}),
      ...(options.ensureBaseImage ? { ensureBaseImage: options.ensureBaseImage } : {}),
      ...(options.maxBytes !== undefined ? { maxBytes: options.maxBytes } : {}),
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.deadlineMs !== undefined ? { deadlineMs: options.deadlineMs } : {}),
    };
    const docker = options.docker ?? defaultDockerForCache;
    logger.event("runner.env_cache.recipe_requirements", {
      recipe_hash: recipeHash,
      platform: `${recipe.platform.os}/${recipe.platform.architecture}`,
      requirements: recipe.ecosystems.flatMap(profile => profile.requirements.map(requirement => ({ ecosystem: profile.name, component: requirement.component, version: requirement.version, install_method: requirement.installMethod, sources: requirement.sources, artifact_ids: requirement.artifactIds }))),
      manifest_items: manifest.items.map(item => ({ id: item.id, kind: item.kind, bytes_present_in_current_review: (() => { try { return lstatSync(resolve(root, "environments", recipeHash, item.destination)).size; } catch { return null; } })() })),
    }, "DEBUG");
    logger.event("runner.env_image.fresh_build_required", { recipe_hash: recipeHash, decision: "acquire_image_artifacts_and_build", reason: "local Docker images are never reused", manifest_item_count: manifest.items.length, runtime_archive_count: manifest.items.filter(item => item.kind === "archive").length, codebase_package_count: manifest.items.filter(item => item.kind !== "archive").length }, "INFO");
    const fetchStarted = systemClockNowMs();
    logger.event("runner.env_cache.fetch_start", { recipe_hash: recipeHash, base_image: recipe.baseImage.reference, base_digest: recipe.baseImage.digest, decision: "full_manifest_for_fresh_image_build", manifest_artifact_count: manifest.items.length, selected_artifact_count: manifest.items.length, selected_artifacts: manifest.items.map(item => ({ id: item.id, kind: item.kind, digest: item.digest })), skipped_runtime_archives: [], skip_image_acquisition: false });
    const fetched = await fetchEnvironmentArtifacts(manifest, recipe, stagedDir, fetchOptions);
    logger.event("runner.env_cache.fetch_end", { recipe_hash: recipeHash, status: fetched.status, failure_code: fetched.failure_code, records: fetched.records.length, fetched_bytes: fetched.records.reduce((n, record) => n + record.bytes, 0), fetched_artifact_ids: fetched.records.filter(record => record.bytes > 0).map(record => record.id), elapsed_ms: systemClockNowMs() - fetchStarted }, fetched.status === "FETCHED" ? "INFO" : "WARN");
    if (fetched.status !== "FETCHED") {
      logger.event("runner.env_cache.fetch_blocked", { recipe_hash: recipeHash, failure_code: fetched.failure_code ?? "FETCH_FAILED", failure_detail: fetched.failure_detail ?? null }, "ERROR");
      return { ...fail(recipeHash, fetched.failure_code ?? "FETCH_FAILED"), ...(fetched.failure_detail ? { failure_detail: fetched.failure_detail } : {}) };
    }
    const build = await buildEnvironmentImage(recipe, recipeHash, manifest, fetched, tempRoot, docker, logger, root, options.diagnosticsContext, options.signal, { contextRoot: root, ...(options.deadlineMs !== undefined ? { deadlineMs: options.deadlineMs } : {}) });
    if (build.status !== "IMAGE_VALIDATED") {
      if (build.failure_code === "CLEANUP_UNVERIFIED") {
        preserveTemp = true;
        logger.event("runner.env_cache.cleanup_unverified", { recipe_hash: recipeHash, temp_root: tempRoot, reason: "Docker may still be using the unique build context; retained for recovery" }, "ERROR");
      }
      return { schema: "cdas.env_cache_result.v1", status: "BLOCKED", recipe_hash: recipeHash, image_digest: build.image_digest, failure_code: build.failure_code ?? "BUILD_FAILED", build };
    }
    const dockerfile = renderEnvironmentDockerfile(recipe);
    writeAtomic(join(stagedDir, "recipe.json"), jsonBytes(recipe));
    writeAtomic(join(stagedDir, "fetch-manifest.json"), jsonBytes(manifest));
    writeAtomic(join(stagedDir, "Dockerfile"), Buffer.from(dockerfile, "utf8"));
    writeAtomic(join(stagedDir, "build-result.json"), jsonBytes(build));
    writeAtomic(join(stagedDir, "image-digest.txt"), Buffer.from(`${build.image_digest}\n`, "utf8"));
    const provenance = expectedProvenance(recipe, recipeHash, manifest, dockerfile, build);
    if (!provenance) return fail(recipeHash, "PROVENANCE_INCOMPLETE");
    writeAtomic(join(stagedDir, "provenance.json"), jsonBytes(provenance));
    const complete: CompleteMarker = {
      schema: ENV_COMPLETE_SCHEMA, recipe_hash: recipeHash, recipe_sha256: hashJson(recipe), fetch_manifest_sha256: hashJson(manifest),
      dockerfile_sha256: sha256Hex(dockerfile), build_result_sha256: hashJson(build), provenance_sha256: hashJson(provenance),
    };
    writeAtomic(join(stagedDir, ".complete"), jsonBytes(complete));
    if (await verifyExistingCache(recipe, recipeHash, stagedDir, options.docker ?? defaultDockerForCache) === null) return fail(recipeHash, "CACHE_INTEGRITY_FAILED");
    guardedRename("env_cache.publish", stagedDir, finalDir);
    return { schema: "cdas.env_cache_result.v1", status: "BUILT_UNAPPROVED", recipe_hash: recipeHash, image_digest: build.image_digest, failure_code: null, build };
  } catch (e) { logSwallowed("env_cache.fail_failed_4", e); return fail(recipeHash, "CACHE_PUBLICATION_FAILED"); }
  finally {
    if (ownsTemp && !preserveTemp && tempRoot && existsSync(tempRoot) && isInside(envRoot, tempRoot)) {
      try { rmSync(tempRoot, { recursive: true, force: true }); if (existsSync(tempRoot)) throw new Error("temporary environment cache directory remains after removal"); }
      catch (e) { logger.event("runner.env_cache.cleanup_unverified", { recipe_hash: recipeHash, temp_root: tempRoot, condition: "CLEANUP_UNVERIFIED" }, "ERROR"); logSwallowed("env_cache.fail_failed_6", e, { temp_root: tempRoot }, "ERROR"); }
    }
    if (ownsLock) { try { rmSync(lockDir, { recursive: true, force: true }); if (existsSync(lockDir)) throw new Error("recipe lock directory remains after removal"); } catch (e) { logSwallowed("env_cache.fail_failed_5", e, { lock_dir: lockDir }, "INFO"); /* lock cleanup failure is surfaced by the next acquisition */ } }
  }
}

const defaultDockerForCache: DockerCommandExecutor = (args, env, signal, timeoutMs) => dockerCheckedRunAsync(args, env, timeoutMs ?? (args[0] === "build" ? MAX_IMAGE_BUILD_TIMEOUT_MS : 240_000), signal);
