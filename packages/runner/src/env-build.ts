import { dockerCheckedRunAsync } from "./docker-run.js";
import { DockerActionUnverified } from "./docker-queue.js";
import { DockerPlatformError, requireDockerOs } from "./docker-platform.js";
import { appendFileSync, closeSync, constants, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { guardedCopyFile, guardedRename, noopLogger, type Logger, logSwallowed, systemClock } from "@cdas/core";
import { createEnvironmentFetchManifest, type EnvironmentFetchManifest, type FetchResult } from "./env-fetch.js";
import { CPP_IMAGES } from "./cpp-images.js";
import { hashArtifactFile, matchesArtifactDigest } from "./env-artifact.js";
import { ENV_RECIPE_SCHEMA, hashEnvironmentRecipe, renderEnvironmentDockerfile, validateEnvironmentRecipe, type EnvRecipeV1 } from "./env-recipe.js";

export interface DockerCommandResult { stdout: string; stderr: string }
export type DockerCommand = (args: string[], env?: NodeJS.ProcessEnv) => DockerCommandResult;
export type DockerCommandExecutor = (args: string[], env?: NodeJS.ProcessEnv, signal?: AbortSignal, timeoutMs?: number) => DockerCommandResult | Promise<DockerCommandResult>;
/** Maximum wall-clock time for a toolchain image build when the caller has no shorter run deadline. */
export const MAX_IMAGE_BUILD_TIMEOUT_MS = 6 * 60 * 60_000;
export interface EnvironmentBuildResult {
  schema: "cdas.env_build_result.v1";
  status: "IMAGE_VALIDATED" | "BUILD_FAILED";
  recipe_hash: string;
  image_digest: string | null;
  platform: "linux/amd64";
  docker_version: string | null;
  buildkit_version: string | null;
  image_source?: "docker-build";
  diagnostics_file?: string;
  build_log_file?: string;
  command: string[];
  probe: Array<{ component: string; expected: string; actual: string | null; status: "PASS" | "FAIL" }>;
  failure_code: string | null;
}

const defaultDocker: DockerCommandExecutor = (args, env, signal, timeoutMs) => dockerCheckedRunAsync(args, env, timeoutMs ?? (args[0] === "build" ? MAX_IMAGE_BUILD_TIMEOUT_MS : 240_000), signal);
const result = (recipeHash: string, status: EnvironmentBuildResult["status"], failure: string | null, command: string[] = []): EnvironmentBuildResult => ({ schema: "cdas.env_build_result.v1", status, recipe_hash: recipeHash, image_digest: null, platform: "linux/amd64", docker_version: null, buildkit_version: null, command, probe: [], failure_code: failure });
const inside = (root: string, path: string): boolean => { const rel = relative(root, path); return !!rel && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel); };

export function environmentBuildNetwork(recipe: EnvRecipeV1): "default" | "none" {
  return recipe.ecosystems.some(profile => profile.name === "cpp") ? "default" : "none";
}

export function environmentDockerfilePolicyAllows(recipe: EnvRecipeV1, dockerfile: string): boolean {
  const cppImage = recipe.ecosystems.some(profile => profile.name === "cpp")
    ? CPP_IMAGES.find(image => image.image === recipe.baseImage.reference)
    : undefined;
  const allowedAptLine = cppImage
    ? `RUN apt-get -o Acquire::Retries=8 update && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends ${cppImage.buildPackages.map(packageLock => `${packageLock.name}=${packageLock.version}`).join(" ")} && rm -rf /var/lib/apt/lists/*`
    : null;
  const policyDockerfile = allowedAptLine ? dockerfile.replace(allowedAptLine, "") : dockerfile;
  return !/^\s*ADD\s/m.test(dockerfile)
    && !/\b(?:apt-get|apk|npm install|pip install|dotnet restore|cmake --build)\b/i.test(policyDockerfile)
    && dockerfile.startsWith(`FROM ${recipe.baseImage.reference}\n`);
}

function parseVersion(text: string): string | null { return /(?:^|\s)v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)(?:\s|$)/.exec(text.trim())?.[1] ?? null; }

function probePlan(recipe: EnvRecipeV1): Array<{ component: string; expected: string; args: string[]; normalize?: (s: string) => string | null }> {
  const probes: Array<{ component: string; expected: string; args: string[]; normalize?: (s: string) => string | null }> = [];
  for (const profile of recipe.ecosystems) for (const req of profile.requirements) {
    if (req.component === "node") probes.push({ component: req.component, expected: req.version, args: ["node", "--version"], normalize: (s) => s.replace(/^v/, "") });
    else if (req.component === "package-manager" && profile.name === "node") {
      const [manager, version] = req.version.split("@");
      if (manager && version) probes.push({ component: req.component, expected: version, args: [manager, "--version"] });
    } else if (req.component === "dotnet-sdk") probes.push({ component: req.component, expected: req.version, args: ["dotnet", "--version"] });
    else if (req.component === "dotnet-runtime") probes.push({ component: req.component, expected: req.version, args: ["dotnet", "--list-runtimes"], normalize: (s) => s.split(/\r?\n/).some((line) => line.startsWith(`Microsoft.NETCore.App ${req.version} [`)) ? req.version : null });
    else if (req.component === "package-manager" && profile.name === "python") probes.push({ component: req.component, expected: req.version.replace(/^pip@/, ""), args: ["python3", "-I", "-m", "ensurepip", "--version"], normalize: s => s.trim().replace(/^pip\s+/, "") });
    else if (req.component === "cmake") probes.push({ component: req.component, expected: req.version, args: ["cmake", "--version"] });
    else if (req.component === "make") probes.push({ component: req.component, expected: req.version, args: ["make", "--version"], normalize: parseVersion });
    else if (req.component === "gcc") probes.push({ component: req.component, expected: req.version, args: ["gcc", "--version"], normalize: parseVersion });
    else if (req.component === "clang") probes.push({ component: req.component, expected: req.version, args: ["clang", "--version"], normalize: parseVersion });
    else if (req.component === "python") probes.push({ component: req.component, expected: req.version, args: ["python3", "--version"], normalize: parseVersion });
    else if (req.component === "python-implementation") probes.push({ component: req.component, expected: req.version, args: ["python3", "-c", "import platform; print(platform.python_implementation())"] });
    else if (req.component === "python-abi") probes.push({ component: req.component, expected: req.version, args: ["python3", "-c", "import sysconfig; print(sysconfig.get_config_var('SOABI'))"], normalize: (s) => {
      const abi = /^cpython-(\d{2,3})(?:-|$)/.exec(s.trim());
      return abi ? `cp${abi[1]}` : null;
    } });
  }
  if (recipe.ecosystems.some(p => p.requirements.some(r => r.component === "python" && r.installMethod === "image-stage"))) probes.push({ component: "python-stdlib", expected: "ok", args: ["python3", "-I", "-c", "import ssl, sqlite3, bz2, ctypes, lzma, zlib, venv; print('ok')"] });
  return probes;
}

/** Offline toolchain-image build. The context is generated from verified artifacts only; no source checkout is mounted. */
export async function buildEnvironmentImage(
  recipe: EnvRecipeV1,
  recipeHash: string,
  manifest: EnvironmentFetchManifest,
  fetched: FetchResult,
  cacheRoot: string,
  docker: DockerCommandExecutor = defaultDocker,
  logger: Logger = noopLogger,
  diagnosticsRoot: string = cacheRoot,
  executionContext: Record<string, unknown> = {},
  signal?: AbortSignal,
  options: { deadlineMs?: number; contextRoot?: string } = {},
): Promise<EnvironmentBuildResult> {
  const diagDir = join(diagnosticsRoot, "docker-diagnostics");
  const diagnosticId = `${systemClock.nowIso().replace(/[:.]/g, "-")}-${recipeHash.slice(0, 12)}`;
  const diagFile = join(diagDir, `${diagnosticId}.jsonl`);
  const buildLogFile = join(diagDir, `${diagnosticId}.build.log`);
  const diagnostic = (record: Record<string, unknown>): void => {
    if (!isAbsolute(diagnosticsRoot)) return;
    try { mkdirSync(diagDir, { recursive: true }); appendFileSync(diagFile, `${JSON.stringify({ at: systemClock.nowIso(), ...record })}\n`, "utf8"); }
    catch (e) { logSwallowed("env_build.diagnostic_write_failed", e, { recipe_hash: recipeHash }, "WARN"); }
  };
  const appendBuildLog = (stage: string, stdout: string, stderr: string, exitStatus: string): void => {
    if (!isAbsolute(diagnosticsRoot)) return;
    try {
      mkdirSync(diagDir, { recursive: true });
      // The requesting user needs the actual container build response, not only byte counts.
      // Keep raw output in this private per-run sidecar; structured daily events continue to omit it.
      appendFileSync(buildLogFile, `\n===== ${systemClock.nowIso()} stage=${stage} result=${exitStatus} =====\nSTDOUT_BYTES=${Buffer.byteLength(stdout)}\nSTDERR_BYTES=${Buffer.byteLength(stderr)}\n--- STDOUT ---\n${stdout}\n--- STDERR ---\n${stderr}\n`, "utf8");
    } catch (e) { logSwallowed("env_build.build_log_write_failed", e, { recipe_hash: recipeHash, stage }, "WARN"); }
  };
  const captureDockerDesktopContext = (failureAt: number): void => {
    const localAppData = process.env.LOCALAPPDATA;
    if (process.platform !== "win32" || !localAppData || !isAbsolute(diagnosticsRoot)) {
      diagnostic({ event: "docker.desktop_context.unavailable", reason: process.platform !== "win32" ? "host is not Windows" : "LOCALAPPDATA or absolute diagnostics root unavailable" });
      return;
    }
    const logRoot = join(localAppData, "Docker", "log");
    const categories = [join(logRoot, "vm"), join(logRoot, "host")];
    const namePattern = /^(?:init\.log(?:\..*)?|monitor\.log(?:\..*)?|com\.docker\.backend\.exe\.log(?:\..*)?|docker-desktop\.exe\.log(?:\..*)?)$/i;
    const relevant = /(?:level["=: ]+(?:error|warning)|\b(?:error|warning|fatal|panic|oom|out of memory|healthcheck|buildkit|snapshot|pipe is being closed|still dialing|engine unavailable)\b|failed to receive status|rpc error)/i;
    let scannedFiles = 0;
    let capturedLines = 0;
    const maxFiles = 24;
    const maxBytesPerFile = 4 * 1024 * 1024;
    const maxLines = 3000;
    try {
      const candidates: Array<{ path: string; modified: number }> = [];
      for (const dir of categories) {
        let entries: string[];
        try { entries = readdirSync(dir); } catch { continue; }
        for (const name of entries) {
          if (!namePattern.test(name)) continue;
          const path = join(dir, name);
          try {
            const st = lstatSync(path);
            if (st.isFile() && !st.isSymbolicLink() && Math.abs(failureAt - st.mtimeMs) <= 24 * 60 * 60 * 1000) candidates.push({ path, modified: st.mtimeMs });
          } catch { /* the host log may rotate while diagnostics are collected */ }
        }
      }
      candidates.sort((a, b) => b.modified - a.modified);
      mkdirSync(diagDir, { recursive: true });
      const outputPath = join(diagDir, `${diagnosticId}.docker-desktop.log`);
      for (const candidate of candidates.slice(0, maxFiles)) {
        if (capturedLines >= maxLines) break;
        scannedFiles++;
        try {
          const fd = openSync(candidate.path, "r");
          let tail: string;
          let fileSize: number;
          let bytesRead: number;
          try {
            fileSize = fstatSync(fd).size;
            const buffer = Buffer.allocUnsafe(Math.min(fileSize, maxBytesPerFile));
            bytesRead = readSync(fd, buffer, 0, buffer.length, fileSize - buffer.length);
            tail = buffer.toString("utf8", 0, bytesRead);
          } finally {
            closeSync(fd);
          }
          const lines = tail.split(/\r?\n/);
          const matched = lines.filter((line) => {
            if (!relevant.test(line)) return false;
            const stamp = /(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))/.exec(line)?.[1];
            if (!stamp) return true;
            const parsed = Date.parse(stamp);
            return !Number.isFinite(parsed) || Math.abs(parsed - failureAt) <= 10 * 60 * 1000;
          }).slice(0, maxLines - capturedLines);
          if (matched.length) {
            appendFileSync(outputPath, `\n===== SOURCE ${candidate.path} size=${fileSize} scanned_tail_bytes=${bytesRead} modified=${new Date(candidate.modified).toISOString()} =====\n${matched.join("\n")}\n`, "utf8");
            capturedLines += matched.length;
          }
        } catch (e) { diagnostic({ event: "docker.desktop_context.file_unreadable", source: candidate.path, error: e instanceof Error ? e.message : String(e) }); }
      }
      diagnostic({ event: "docker.desktop_context.captured", source_root: logRoot, scanned_files: scannedFiles, matching_lines: capturedLines, output_file: capturedLines ? outputPath : null, max_files: maxFiles, max_bytes_per_file: maxBytesPerFile, max_lines: maxLines, time_window_ms: 10 * 60 * 1000 });
    } catch (e) { diagnostic({ event: "docker.desktop_context.capture_failed", source_root: logRoot, error: e instanceof Error ? e.message : String(e) }); }
  };
  let lastCommandFailure: Record<string, unknown> | null = null;
  let contextPath: string | null = null;
  let recoveryRecordPath: string | null = null;
  let recoveryRecord: Record<string, unknown> | null = null;
  const writeRecoveryRecord = (): boolean => {
    if (recoveryRecordPath === null || recoveryRecord === null) return false;
    const temp = `${recoveryRecordPath}.${randomUUID()}.part`;
    try {
      writeFileSync(temp, `${JSON.stringify(recoveryRecord, null, 2)}\n`, { flag: "wx", mode: 0o600 });
      try {
        const current = lstatSync(recoveryRecordPath);
        if (!current.isFile() || current.isSymbolicLink()) throw new Error("recovery record path is not a regular file");
        rmSync(recoveryRecordPath);
      } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
      guardedRename("env_build.recovery_record_publish", temp, recoveryRecordPath);
      return true;
    } catch (e) {
      try { rmSync(temp, { force: true }); } catch (cleanupError) { logSwallowed("env_build.recovery_record_temp_cleanup_failed", cleanupError, { recipe_hash: recipeHash }, "WARN"); }
      logSwallowed("env_build.recovery_record_write_failed", e, { recipe_hash: recipeHash, recovery_record: recoveryRecordPath }, "ERROR");
      return false;
    }
  };
  const cleanupContext = (): boolean => {
    if (contextPath === null) return true;
    const target = contextPath;
    try {
      rmSync(target, { recursive: true, force: true });
      try { lstatSync(target); throw new Error("build context still exists after removal"); }
      catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
      if (recoveryRecordPath !== null) {
        rmSync(recoveryRecordPath, { force: true });
        try { lstatSync(recoveryRecordPath); throw new Error("build recovery record still exists after removal"); }
        catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
        recoveryRecordPath = null;
      }
      diagnostic({ event: "docker.build.context_cleanup", context: target, removed: true });
      contextPath = null;
      return true;
    } catch (e) {
      const reason = e instanceof Error ? e.message : String(e);
      diagnostic({ event: "docker.build.context_cleanup_failed", context: target, error: reason });
      logger.event("runner.env_build.context_cleanup_failed", { recipe_hash: recipeHash, context: target, error: reason }, "ERROR");
      return false;
    }
  };
  const runDocker = async (stage: string, args: string[], env?: NodeJS.ProcessEnv): Promise<DockerCommandResult> => {
    const started = Date.parse(systemClock.nowIso());
    const operationId = randomUUID();
    const commandLimitMs = args[0] === "build" ? MAX_IMAGE_BUILD_TIMEOUT_MS : 240_000;
    const remainingMs = options.deadlineMs === undefined ? commandLimitMs : options.deadlineMs - Date.parse(systemClock.nowIso());
    if (remainingMs <= 0) throw Object.assign(new Error("CDAS run time budget expired before environment image command"), { code: "RUN_BUDGET_EXHAUSTED" });
    const timeoutMs = Math.min(commandLimitMs, remainingMs);
    if (stage === "image-build" && recoveryRecord) {
      Object.assign(recoveryRecord, { status: "BUILD_ACTIVE", docker_command_id: operationId, build_started_at: systemClock.nowIso() });
      writeRecoveryRecord();
    }
    diagnostic({ event: "docker.command.start", stage, args_count: args.length, command: args.slice(0, 2), env_keys: env ? Object.keys(env).sort() : [], timeout_ms: timeoutMs });
    logger.event("runner.env_build.command_start", { recipe_hash: recipeHash, stage, args_count: args.length, timeout_ms: timeoutMs });
    try {
      const output = await docker(args, env, signal, timeoutMs);
      appendBuildLog(stage, output.stdout, output.stderr, "success");
      diagnostic({ event: "docker.command.end", stage, elapsed_ms: Date.parse(systemClock.nowIso()) - started, exit_status: 0, stdout_bytes: Buffer.byteLength(output.stdout), stderr_bytes: Buffer.byteLength(output.stderr), full_output_file: buildLogFile });
      return output;
    } catch (error) {
      const cause = error instanceof Error ? error.cause : undefined;
      const report = typeof cause === "object" && cause !== null ? cause as Record<string, unknown> : undefined;
      const stdout = typeof report?.stdout === "string" ? report.stdout : "";
      const stderr = typeof report?.stderr === "string" ? report.stderr : "";
      appendBuildLog(stage, stdout, stderr || (error instanceof Error ? error.message : String(error)), "failed");
      const commandId = typeof report?.commandId === "string" ? report.commandId : operationId;
      const timedOut = report?.timedOut === true;
      const aborted = report?.code === "ABORT_ERR";
      const cleanupStatus = stage === "image-build" && (timedOut || aborted) ? "CLEANUP_UNVERIFIED" : "not_applicable";
      lastCommandFailure = { operation_id: operationId, command_id: commandId, command_type: stage, stage, elapsed_ms: Date.parse(systemClock.nowIso()) - started, timeout_ms: timeoutMs, timeout_kind: report?.timeoutKind, inactivity_timeout_ms: report?.inactivityTimeoutMs, exit_code: report?.status, signal: report?.signal, code: report?.code, timed_out: timedOut, aborted, refused: report?.refused, termination: report?.termination, cleanup_status: cleanupStatus, stdout_bytes: Buffer.byteLength(stdout), stderr_bytes: Buffer.byteLength(stderr), diagnostic_reference: diagFile };
      diagnostic({ event: "docker.command.failed", ...lastCommandFailure, build_log_reference: buildLogFile, cause: report ? { status: report.status, signal: report.signal, code: report.code, timed_out: timedOut, timeout_kind: report.timeoutKind, inactivity_timeout_ms: report.inactivityTimeoutMs, refused: report.refused, stdout_bytes: Buffer.byteLength(stdout), stderr_bytes: Buffer.byteLength(stderr) } : undefined });
      logger.event("runner.env_build.command_failed", { recipe_hash: recipeHash, ...lastCommandFailure, diagnostic_reference: diagFile, build_log_reference: buildLogFile }, "ERROR");
      throw error;
    }
  };
  diagnostic({ event: "docker.build.context", recipe_hash: recipeHash, diagnostics_file: diagFile, platform: recipe.platform, os: "linux", architecture: "amd64", host_os: process.platform, host_architecture: process.arch, image: recipe.baseImage.reference, image_digest: recipe.baseImage.digest, image_reason: "Stage 15a approved digest-pinned recipe selection", execution_context: executionContext, ecosystems: recipe.ecosystems.map((p) => ({ language: p.name, requirements: p.requirements, package_managers: p.packageSets.map((l) => l.manager), package_count: p.packageSets.reduce((n, l) => n + l.packages.length, 0) })), artifacts: manifest.items.map((i) => ({ id: i.id, kind: i.kind, destination: i.destination, algorithm: i.algorithm, digest: i.digest, bytes: (() => { try { return statSync(resolve(cacheRoot, "environments", recipeHash, i.destination)).size; } catch { return null; } })() })) });
  logger.event("runner.env_build.context", { recipe_hash: recipeHash, os: "linux", architecture: "amd64", platform: recipe.platform, image: recipe.baseImage.reference, ecosystems: recipe.ecosystems.map((p) => p.name).join(","), requirements: recipe.ecosystems.flatMap((p) => p.requirements.map((r) => `${p.name}:${r.component}@${r.version}:${r.installMethod}`)).join(",").slice(0, 350) });
  const failed = (code: string, command: string[] = []): EnvironmentBuildResult => {
    diagnostic({ event: "docker.build.failed", code, command, last_command_failure: lastCommandFailure, full_output_file: buildLogFile, diagnostics_file: diagFile });
    const captureHostLogs = !!lastCommandFailure && (lastCommandFailure.stage === "image-build" || lastCommandFailure.stage === "image-inspect");
    if (captureHostLogs) captureDockerDesktopContext(Date.parse(systemClock.nowIso()));
    const daemonMayStillOwnBuild = lastCommandFailure?.stage === "image-build" && (lastCommandFailure.timedOut === true || lastCommandFailure.code === "ABORT_ERR" || lastCommandFailure.code === "ETIMEDOUT_IDLE");
    if (daemonMayStillOwnBuild) {
      const daemonEvidence = { condition: "CLEANUP_UNVERIFIED", recovery_record: recoveryRecordPath, run_id: recoveryRecord?.run_id, owner_pid: process.pid, recipe_hash: recipeHash, image_tag: `cdas-env:${recipeHash}`, docker_command_id: lastCommandFailure?.command_id, build_context: contextPath, reason: "the Docker CLI ended before daemon-side build completion could be verified; no shared build cache or image was deleted" };
      if (recoveryRecord) Object.assign(recoveryRecord, { status: "CLEANUP_UNVERIFIED", updated_at: systemClock.nowIso(), docker_command_id: lastCommandFailure?.command_id, diagnostic_reference: diagFile, reason: "Docker daemon-side completion is unverified; inspect Docker and confirm no active build references this context before manual removal" });
      const recoveryRecordWritten = writeRecoveryRecord();
      Object.assign(daemonEvidence, { recovery_record_written: recoveryRecordWritten });
      diagnostic({ event: "docker.daemon.cleanup_unverified", ...daemonEvidence });
      logger.event("runner.env_build.cleanup_unverified", daemonEvidence, "ERROR");
    }
    logger.event("runner.env_build.failed", { recipe_hash: recipeHash, code, command_stage: lastCommandFailure?.stage, full_output_file: buildLogFile, diagnostics_file: diagFile, docker_desktop_log_file: captureHostLogs && process.platform === "win32" && process.env.LOCALAPPDATA ? join(diagDir, `${diagnosticId}.docker-desktop.log`) : undefined }, "WARN");
    const cleaned = daemonMayStillOwnBuild ? false : cleanupContext();
    return { ...result(recipeHash, "BUILD_FAILED", daemonMayStillOwnBuild ? "CLEANUP_UNVERIFIED" : cleaned ? code : "BUILD_CONTEXT_CLEANUP_FAILED", command), diagnostics_file: diagFile, build_log_file: buildLogFile };
  };
  if (!/^[0-9a-f]{64}$/.test(recipeHash) || hashEnvironmentRecipe(recipe) !== recipeHash || recipe.schemaVersion !== ENV_RECIPE_SCHEMA) return failed("RECIPE_IDENTITY_INVALID");
  if (!validateEnvironmentRecipe(recipe).valid) return failed("RECIPE_SCHEMA_INVALID");
  try {
    const expected = createEnvironmentFetchManifest(recipe, recipeHash);
    if (JSON.stringify(expected) !== JSON.stringify(manifest)) return failed("FETCH_MANIFEST_INVALID");
  } catch (e) { logSwallowed("env_build.failed_failed", e); return failed("FETCH_MANIFEST_INVALID"); }
  if (fetched.status !== "FETCHED" || fetched.failure_code !== null) return failed("FETCH_INCOMPLETE");
  const baseRecord = fetched.records.find((r) => r.id === "base-image" && r.sha256 === recipe.baseImage.digest);
  if (!baseRecord) return failed("BASE_IMAGE_NOT_VERIFIED");
  if (manifest.image_stages?.some(stage => !fetched.records.some(r => r.id === `image-stage:${stage.reference}` && r.sha256 === stage.digest && r.status === "FETCHED"))) return failed("IMAGE_STAGE_NOT_VERIFIED");
  if (manifest.items.some((item) => !fetched.records.some((r) => r.id === item.id && r.status === "FETCHED"))) return failed("FETCH_INCOMPLETE");
  if (!isAbsolute(cacheRoot)) return failed("BUILD_CACHE_PATH_INVALID");
  // Tag the output for this run's worker only; local tags are never inputs to a build.
  const imageTag = `cdas-env:${recipeHash}`;
  let dockerVersion: string;
  let buildkitVersion: string;
  try {
    const daemonPlatform = await runDocker("docker-daemon-platform", ["info", "--format", "{{.OSType}}/{{.Architecture}}"]);
    diagnostic({ event: "docker.daemon.platform", reported_platform: daemonPlatform.stdout.trim(), expected_build_platform: recipe.platform, host_os: process.platform, host_architecture: process.arch });
    if (!daemonPlatform.stdout.trim() && daemonPlatform.stderr.trim()) throw new Error("Docker did not return its engine OS");
    requireDockerOs(daemonPlatform.stdout, "linux");
    dockerVersion = (await runDocker("docker-server-version", ["version", "--format", "{{.Server.Version}}"])).stdout.trim();
    buildkitVersion = (await runDocker("buildx-version", ["buildx", "version"])).stdout.trim();
  } catch (e) {
    diagnostic({ event: "docker.daemon.preflight_failed", expected_build_platform: recipe.platform, error: e instanceof Error ? e.message : String(e) });
    logger.event("runner.env_build.local_image_preflight_failed", { recipe_hash: recipeHash, expected_platform: recipe.platform, error: e instanceof Error ? e.message : String(e) }, "WARN");
    if (e instanceof DockerActionUnverified) return failed(`DOCKER_ACTION_LEASE_BLOCKED: ${e.message}`);
    if (typeof e === "object" && e !== null && "code" in e && (e as { code?: unknown }).code === "RUN_BUDGET_EXHAUSTED") return failed("RUN_BUDGET_EXHAUSTED");
    return failed(e instanceof DockerPlatformError ? e.message : `DOCKER_OS_CHECK_FAILED: ${e instanceof Error ? e.message : "Could not verify the selected Docker engine OS; retry when Docker is available."}`);
  }
  const recipeDir = resolve(cacheRoot, "environments", recipeHash);
  try { mkdirSync(recipeDir, { recursive: true }); } catch (e) { logSwallowed("env_build.failed_failed_2", e); return failed("BUILD_CONTEXT_CREATE_FAILED"); }
  let context: string;
  // Put the unique Docker context under the verified run root, not beneath the recipe/artifact staging tree.
  // The latter adds several long path components and can exceed Windows path limits in nested workspaces.
  const contextRoot = resolve(options.contextRoot ?? cacheRoot);
  try {
    const rootStat = lstatSync(contextRoot);
    if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) throw new Error("Docker build context root must be an existing real directory");
    context = mkdtempSync(join(contextRoot, "cdas-ctx-"));
    contextPath = context;
    recoveryRecordPath = `${context}.daemon-recovery.json`;
    recoveryRecord = { schema: "cdas.docker_build_recovery.v1", status: "BUILD_ACTIVE", run_id: randomUUID(), owner_pid: process.pid, created_at: systemClock.nowIso(), recipe_hash: recipeHash, image_tag: `cdas-env:${recipeHash}`, build_context: context, docker_command_id: null, diagnostic_reference: diagFile };
  }
  catch (e) { logSwallowed("env_build.failed_failed_3", e, {}, "INFO"); return failed("BUILD_CONTEXT_CREATE_FAILED"); }
  try {
  try { const st = lstatSync(context); if (!st.isDirectory() || st.isSymbolicLink()) return failed("BUILD_CONTEXT_PATH_INVALID"); } catch (e) { logSwallowed("env_build.failed_failed_4", e, {}, "INFO"); return failed("BUILD_CONTEXT_CREATE_FAILED"); }
  const root = resolve(context);
  const preexisting = readdirSync(root);
  diagnostic({ event: "docker.build.context_snapshot", context: root, preexisting_entries: preexisting });
  if (preexisting.length) return failed("BUILD_CONTEXT_NOT_MINIMAL");
  const stagedSha256 = new Map<string, string>();
  for (const item of manifest.items) {
    const source = resolve(recipeDir, item.destination);
    if (!inside(recipeDir, source)) { diagnostic({ event: "docker.build.artifact_refused", id: item.id, source, reason: "outside recipe directory" }); return failed("FETCH_DESTINATION_INVALID"); }
    try { const st = lstatSync(source); if (!st.isFile() || st.isSymbolicLink()) { diagnostic({ event: "docker.build.artifact_invalid", id: item.id, source, is_file: st.isFile(), is_symlink: st.isSymbolicLink() }); return failed("FETCH_ARTIFACT_MISSING"); } } catch (e) { diagnostic({ event: "docker.build.artifact_missing", id: item.id, source, error: e instanceof Error ? e.message : String(e) }); logSwallowed("env_build.failed_failed_4", e, {}, "INFO"); return failed("FETCH_ARTIFACT_MISSING"); }
    const dest = resolve(context, item.destination);
    if (!inside(root, dest)) return failed("BUILD_CONTEXT_PATH_INVALID");
    mkdirSync(dirname(dest), { recursive: true });
    guardedCopyFile("env_build.stage_artifact", source, dest, { mode: constants.COPYFILE_EXCL });
    const actual = hashArtifactFile(dest, item.algorithm);
    if (!matchesArtifactDigest(dest, item, actual)) {
      diagnostic({ event: "docker.build.artifact_digest_mismatch", id: item.id, source, algorithm: item.algorithm, expected: item.digest, actual, bytes: statSync(dest).size });
      return failed("ARTIFACT_DIGEST_MISMATCH");
    }
    stagedSha256.set(dest, item.algorithm === "sha256" ? actual : hashArtifactFile(dest));
  }
  const dockerfile = renderEnvironmentDockerfile(recipe);
  if (!environmentDockerfilePolicyAllows(recipe, dockerfile)) return failed("DOCKERFILE_POLICY_INVALID");
  writeFileSync(join(context, "Dockerfile"), dockerfile, { flag: "wx" });
  writeFileSync(join(context, "recipe.json"), `${JSON.stringify(recipe)}\n`, { flag: "wx" });
  writeFileSync(join(context, "fetch-manifest.json"), `${JSON.stringify(manifest)}\n`, { flag: "wx" });
  const contextSnapshot = readdirSync(context, { recursive: true }).map((p) => {
    const name = String(p);
    const full = resolve(context, name);
    try {
      const st = lstatSync(full);
      return { path: name.replace(/\\/g, "/"), kind: st.isFile() ? "file" : st.isDirectory() ? "directory" : "other", bytes: st.isFile() ? st.size : undefined, sha256: st.isFile() ? (stagedSha256.get(full) ?? hashArtifactFile(full)) : undefined };
    } catch (e) { return { path: name.replace(/\\/g, "/"), kind: "unreadable", error: e instanceof Error ? e.message : String(e) }; }
  }).sort((a, b) => a.path.localeCompare(b.path));
  diagnostic({ event: "docker.build.context_ready", context_snapshot: contextSnapshot, dockerfile_sha256: createHash("sha256").update(dockerfile).digest("hex"), dockerfile, install_requirements: recipe.ecosystems.map((p) => ({ language: p.name, requirements: p.requirements, package_managers: p.packageSets.map((l) => l.manager), packages: p.packageSets.reduce((n, l) => n + l.packages.length, 0) })) });

  writeRecoveryRecord();
  const command = ["build", "--pull=false", `--network=${environmentBuildNetwork(recipe)}`, "--no-cache", "--platform=linux/amd64", "--file", join(context, "Dockerfile"), "--tag", imageTag, context];
  try {
    await runDocker("image-build", command, { DOCKER_BUILDKIT: "1", BUILDKIT_PROGRESS: "plain" });
  } catch (e) {
    logSwallowed("env_build.failed_failed_5", e);
    if (typeof e === "object" && e !== null && "code" in e && (e as { code?: unknown }).code === "RUN_BUDGET_EXHAUSTED") return failed("RUN_BUDGET_EXHAUSTED", command);
    return failed("BUILD_FAILED", command);
  }
  let info: { Id?: string; Os?: string; Architecture?: string };
  try { info = JSON.parse((await runDocker("image-inspect", ["image", "inspect", "--format", "{{json .}}", imageTag])).stdout) as typeof info; } catch (e) { logSwallowed("env_build.failed_failed_6", e, {}, "INFO"); return failed("IMAGE_INSPECTION_FAILED", command); }
  if (!info.Id || !/^sha256:[0-9a-f]{64}$/.test(info.Id) || info.Os !== "linux" || info.Architecture !== "amd64") return failed("IMAGE_PLATFORM_INVALID", command);
  const probes: EnvironmentBuildResult["probe"] = [];
  for (const p of probePlan(recipe)) {
    let actual: string | null = null;
    try {
      const output = (await runDocker(`requirement-probe-${p.component}`, ["run", "--rm", "--network=none", "--read-only", "--entrypoint", p.args[0]!, info.Id, ...p.args.slice(1)])).stdout.trim();
      actual = p.normalize ? p.normalize(output) : parseVersion(output) ?? output;
    } catch (e) { logSwallowed("env_build.failed_failed", e, {}, "INFO");  actual = null; }
    probes.push({ component: p.component, expected: p.expected, actual, status: actual === p.expected ? "PASS" : "FAIL" });
  }
  if (probes.some((p) => p.status !== "PASS")) {
    diagnostic({ event: "docker.image.requirement_probes", image: info.Id, os: info.Os, architecture: info.Architecture, probes });
    logger.event("runner.env_build.failed", { recipe_hash: recipeHash, code: "IMAGE_PROBE_FAILED", probes_failed: probes.filter((p) => p.status !== "PASS").map((p) => p.component).join(",") }, "WARN");
    const cleaned = cleanupContext();
    return { ...result(recipeHash, "BUILD_FAILED", cleaned ? "IMAGE_PROBE_FAILED" : "BUILD_CONTEXT_CLEANUP_FAILED", command), image_digest: info.Id, docker_version: dockerVersion, buildkit_version: buildkitVersion, probe: probes };
  }
  diagnostic({ event: "docker.image.validated", image: info.Id, os: info.Os, architecture: info.Architecture, docker_version: dockerVersion, buildkit_version: buildkitVersion, probes });
  logger.event("runner.env_build.validated", { recipe_hash: recipeHash, image_digest: info.Id.slice(0, 19) });
  const validated = { ...result(recipeHash, "IMAGE_VALIDATED", null, command), image_digest: info.Id, docker_version: dockerVersion, buildkit_version: buildkitVersion, image_source: "docker-build" as const, probe: probes, diagnostics_file: diagFile, build_log_file: buildLogFile };
  if (!cleanupContext()) return { ...validated, status: "BUILD_FAILED", failure_code: "BUILD_CONTEXT_CLEANUP_FAILED" };
  return validated;
  } catch (e) {
    logSwallowed("env_build.context_processing_failed", e, { recipe_hash: recipeHash, context });
    return failed("BUILD_CONTEXT_PROCESSING_FAILED");
  }
}
