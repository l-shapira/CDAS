import { reviewToolchainManager, verifyReviewSelections, type ReviewToolchain } from "./toolchain.js";
import type { ToolchainManager } from "@cdas/runner";
import { randomUUID } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, extname, isAbsolute, join, posix, relative, resolve as resolvePath } from "node:path";
import { canonicalJson, checkedSpawnSync, errorText, guardedCopyDir, guardedCopyFile, guardedMkdir, guardedWriteFile, nativeBuildOutput, sha256Hex, systemClock, logSwallowed, readJsonBounded } from "@cdas/core";
import { captureInventoryBinding, createReader, DEFAULT_INVENTORY_SCOPE, InventoryError, REPO_INTEL_TOOL, runCppAnalysis } from "@cdas/repo-intel";
import { bindingHash, GitSafetyError } from "@cdas/store";
import { discoverDocker, detectDockerCapability, dependencyListId, LIMITED_PREFIX, prepareMissingLocks, type DependencySource, type DownloadMode, buildAndCacheEnvironment, createEnvironmentFetchManifest, createWorkspace, DEFAULT_SANDBOX, estimateEnvironmentResources, mintLocalReviewPermit, runInSandbox, openSandboxSession, type SandboxSession, uncoveredPaths, dotnetBuildOutputPaths, detectNativeDependencies, nativeDependencyNotes, listZipNames, nativeInstalledTreeDigest, type NativeItem, type EnvRecipeV1, type EnvResolution, planConan, planVcpkg, runNativeFetch, stageNativePackages, vcpkgCmakeIntegrationArgs, type NativeFetchPlan, type NativeFetchResult, parseNugetPackageLock, type RecipePackageArtifact, unknownSkipNote } from "@cdas/runner";
import { cdasPolicy } from "./inventory.js";
import { detectDbCandidates, buildDbTargetEnvAll, createMultiDbBeforeCreateHook, createDbSessionCompanions, teardownDbCompanions, type DbProvisionOutcome } from "./db-provision.js";
import { cacheRootRejected, resolveCacheRoot } from "./cache-root.js";
import { logEvent, runLogLogger } from "./run-log.js";
import { detectToolchainEnv, TOOLCHAIN_ENV_DIRS } from "./toolchain-env.js";
import { buildId } from "./build-id.js";
import { adaptLinuxCmake } from "./cmake-container.js";
import { cmakePreset } from "./cmake-presets.js";
import { cmakeConfigurePaths, observeCmakeConfiguration, requestCmakeCodemodel, type CmakeObservation } from "./cmake-observation.js";
import { defaultWindowsHooks, lastWindowsReason, NUGET_PACKAGES_ID, WINDOWS_BASE_IMAGE_ID, linuxSwitchQuestion, mixedPlatformQuestion, mixedPlatformSets, runWindowsPart, shouldProbeWindowsContainment, windowsSwitchQuestion, windowsUnits, type AskPlatformScope, type PlatformScope, type WindowsHooks } from "./environment-windows.js";
import { currentStage0, findingsScope, isFindingsPath, logStage0DedeConsumption, matchesFindingsBinding, requireStage0Dede, stage0DiscoverySummary } from "./stage0.js";
import { cleanupStaleDatabaseDirectories } from "./stale-run-data.js";
import { resolveReviewEnvironment, compileReviewCommands, bindHostCommands, environmentFallbackGroups, type EnvironmentFallbackGroup } from "./environment-resolution.js";
import { CMAKE_VCPKG_PORTS, resolveCmakeVcpkgExecutionProfile } from "./dede-native-dependencies.js";
import { currentDedeReview, documentFor, hostPlanningInputs, planDedeEnvironmentSubset, resolveOverlayLockRequirements } from "./dede.js";
import { publishRunManifest, type ImageProgress, type RunPart, type RunManifestReference } from "./dede-run-manifest.js";
import { createDedeExecution, publishStoppedDede, publishDedeProvisioningPlan } from "./dede-execution.js";
import { CPP_MAKE_AUDIT_SCRIPT } from "./cpp-make-audit.js";

export type EnvironmentAction = "build" | "test";
export interface EnvironmentExecutionArgs {
  toolchainManager?: ToolchainManager;
  automaticToolchainUpdates?: boolean;
  toolchainSelections?: Readonly<Record<string, string>>;
  root: string; deny?: string[] | undefined; authorize?: boolean | undefined; /** CDAS-owned location for temporary sandbox workspaces. */ scratchDir?: string | undefined; /** MCP request cancellation is forwarded to active asynchronous Docker processes. */ signal?: AbortSignal | undefined; /** Stage 10.9 setup option 5; "all_local_reviews" is the same as CDAS_LOCAL_REVIEW. */ runApproval?: "ask_each_time" | "once_per_project" | "all_local_reviews" | undefined;
  /** Stage 10.9 setup options 2 and 3; defaults apply when absent. */
  dependencySource?: DependencySource | undefined; downloads?: DownloadMode | undefined;
  /** True when the user approved the exact download plan shown by an earlier AWAITING_APPROVAL. */
  approveDownload?: boolean | undefined;
  /** Download ids the user opted out of (see the list shown with a download question). */
  skipDownloads?: string[] | undefined;
  /** Explicit CMake configure preset name from CMakePresets.json to select for CMake builds/tests. */
  cmakePreset?: string | undefined;
  /** Internal: build and run only this ecosystem (set when a mixed project is run one ecosystem at a time). */
  ecosystem?: string | undefined;
  /** Internal: source-bound group selected within an ecosystem. */
  unitIds?: readonly string[] | undefined;
  /** Internal: receives the groups left out of this pass. */
  leftOutSink?: EnvironmentFallbackGroup[] | undefined;
  /** Total time the whole run (every ecosystem) may take, in ms. Absent: CDAS_RUN_BUDGET_MS, else 360 minutes. See runBudgetMs. */
  runBudgetMs?: number | undefined;
  /** Internal: absolute time (ms since epoch) by which this pass must finish; set by environmentExecutionTool so later ecosystems keep their reserve. */
  deadlineMs?: number | undefined;
  /** Test seam for the Windows part (probe, image lookup, build, run). Not part of the tool schema. */
  windowsHooks?: Partial<WindowsHooks> | undefined;
  /** Posts the mixed Windows/Linux question to the user through the MCP client. Absent or null answer: the question is returned as a note. */
  askPlatformScope?: AskPlatformScope | undefined }

function dedeExecutionRequest(args: EnvironmentExecutionArgs, selections: Readonly<Record<string, string>>, profile: import("@cdas/dede").Profile) {
  return {
    dependencySource: args.dependencySource ?? "download_pinned",
    downloadPolicy: args.downloads ?? "ask_each_time",
    downloadApproval: { approveDownloadRequested: args.approveDownload === true, skippedDownloadIds: args.skipDownloads ?? [] },
    executionApproval: {
      configuredMode: args.runApproval ?? "ask_each_time",
      explicitAuthorizationRequested: args.authorize === true,
      effectiveAuthorization: args.authorize === true || args.runApproval === "all_local_reviews" || process.env.CDAS_LOCAL_REVIEW === "1" || process.env.CDAS_LOCAL_REVIEW === "true",
      authorizationSource: args.authorize === true ? "request" : args.runApproval === "all_local_reviews" ? "configured-policy" : process.env.CDAS_LOCAL_REVIEW === "1" || process.env.CDAS_LOCAL_REVIEW === "true" ? "environment-override" : "not-authorized-by-current-input",
    },
    requestedToolchains: selections,
    repositoryDependencyFiles: profile.projects.map(project => ({ project: project.id, file: project.lock, origin: project.details?.lockOrigin ?? "unknown" })),
  };
}

function resolvedPackageEvidence(recipe: EnvRecipeV1, profile: import("@cdas/dede").Profile) {
  return recipe.ecosystems.flatMap(ecosystem => ecosystem.packageSets.flatMap(file => file.packages.map(pkg => {
    const owner = profile.projects.find(project => project.lock.status === "available" && project.lock.value.path === file.projectIdentity)
      ?? [...profile.projects].filter(project => file.projectIdentity === project.root || file.projectIdentity.startsWith(`${project.root}/`)).sort((a, b) => b.root.length - a.root.length)[0];
    const integrity = "sha256" in pkg ? `sha256-${Buffer.from(pkg.sha256, "hex").toString("base64")}` : `sha512-${Buffer.from(pkg.sha512, "hex").toString("base64")}`;
    return { project: owner?.id ?? null, ecosystem: ecosystem.name, name: pkg.name, resolvedVersion: pkg.version, source: pkg.url,
      integrity, integrityAlgorithm: "sha256" in pkg ? "sha256" : "sha512", dependencyFile: file.projectIdentity,
      dependencyFileDigest: file.sha256, recordOrigin: "repository-file-normalized-for-environment" };
  })));
}

/** Per-run DB state must sit beside (not inside) the review workspace and must not be shared by concurrent reviews. */
export function databaseRunDataDirectory(workspaceDir: string, recipeHash: string, runId = randomUUID()): string {
  if (!/^[a-f0-9]{8,64}$/i.test(recipeHash)) throw new TypeError("database run data requires a hexadecimal recipe hash");
  if (!/^[a-f0-9-]{16,64}$/i.test(runId)) throw new TypeError("database run data requires a unique hexadecimal run id");
  return join(dirname(workspaceDir), `db-data-${recipeHash.slice(0, 16)}-${runId}`);
}
export interface Stage15CommandScope {
  /** Resolver unit identities supplied by the producer, never inferred from argv. */
  units: string[]; manifests: string[]; cwd: string;
  purpose: "prepare" | "install" | "build" | "test";
  group: "review-worker"; tools: string[];
}
export interface Stage15Command { executable: string; args: string[]; text: string; scope?: Stage15CommandScope; presetSource?: string }
export function scopeStage15Command(command: Stage15Command, units: readonly EnvResolution["units"][number][], purpose: Stage15CommandScope["purpose"], cwd = "."): Stage15Command {
  if (!units.length) throw new Error("Command producer supplied no owning units");
  return { ...command, scope: { units: [...new Set(units.map(u => u.id))].sort(), manifests: [...new Set(units.map(u => u.id.slice(u.id.indexOf(":") + 1)))].sort(), cwd, purpose, group: "review-worker", tools: [command.executable] } };
}

/** Merge generated worker inputs without allowing one producer to replace another or reviewed source. */
export function mergeStage15Overlays(
  layers: readonly { name: string; files: Readonly<Record<string, string>> }[],
  sourcePaths: ReadonlySet<string>,
  reviewId: string,
): Record<string, string> {
  const merged: Record<string, string> = {};
  const owner = new Map<string, string>();
  for (const layer of layers) for (const [path, content] of Object.entries(layer.files)) {
    const normalized = posix.normalize(path);
    if (!path || path.includes("\\") || path.startsWith("/") || normalized !== path || normalized === "." || normalized === ".." || normalized.startsWith("../") || /^[A-Za-z]:/.test(path)) {
      logEvent("env.overlay.path_rejected", { review_id: reviewId, producer: layer.name, path }, "ERROR");
      throw new Error(`Generated ${layer.name} overlay path is outside the workspace: ${path}`);
    }
    if (sourcePaths.has(path)) {
      logEvent("env.overlay.source_collision", { review_id: reviewId, producer: layer.name, path }, "ERROR");
      throw new Error(`Generated ${layer.name} overlay would replace reviewed source at ${path}`);
    }
    const previous = owner.get(path);
    if (previous !== undefined) {
      if (merged[path] === content) {
        logEvent("env.overlay.identical_duplicate", { review_id: reviewId, path, producers: [previous, layer.name], resolution: "deduplicated" }, "DEBUG");
        continue;
      }
      logEvent("env.overlay.collision", { review_id: reviewId, path, producers: [previous, layer.name], resolution: "rejected" }, "ERROR");
      throw new Error(`Generated overlays from ${previous} and ${layer.name} conflict at ${path}`);
    }
    owner.set(path, layer.name);
    merged[path] = content;
  }
  logEvent("env.overlay.merge", { review_id: reviewId, producers: layers.map(layer => layer.name), file_count: Object.keys(merged).length, source_collision_check: "passed" }, "DEBUG");
  return merged;
}

export interface TestHarnessMetadata {
  generated: boolean;
  harness_path: string;
  discovered_runners: string[];
  inspected_modules: string[];
  /** Per project: folders where the build writes bundled output instead of one file per source file. The check passes when any folder of a group holds a file. */
  build_outputs?: string[][];
}

/** Reads JSON with comments and trailing commas (tsconfig.json style); null when it still is not JSON. */
function parseJsonc(text: string): Record<string, unknown> | null {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end === -1 ? text.length : end + 1;
    } else out += c;
  }
  try { const v: unknown = JSON.parse(out.replace(/,(\s*[}\]])/g, "$1")); return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null; } catch (e) { logSwallowed("environment_execution.parse_jsonc_failed", e, {}, "INFO"); return null; }
}

/**
 * Where the project's own tsconfig.json says TypeScript output goes, so the harness looks in the right place.
 * "per-file": each src/x.ts becomes `base`/x.js. "bundled": nothing is written per file (noEmit, or settings come from `extends`),
 * so only the build output folder can be checked. null: no tsconfig was readable, so the older src -> dist guess stays.
 */
function tsOutputPlan(pfx: string, read: ((p: string) => string | null) | undefined): { kind: "per-file"; base: string } | { kind: "bundled" } | null {
  if (!read) return null;
  const text = read(`${pfx}tsconfig.json`);
  const cfg = text === null ? null : parseJsonc(text);
  if (!cfg) return null;
  const opts = (cfg["compilerOptions"] && typeof cfg["compilerOptions"] === "object" ? cfg["compilerOptions"] : {}) as Record<string, unknown>;
  if (opts["noEmit"] === true) return { kind: "bundled" };
  const norm = (p: string): string => p.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
  const outDir = typeof opts["outDir"] === "string" ? norm(opts["outDir"]) : null;
  if (outDir === null) return typeof cfg["extends"] === "string" ? { kind: "bundled" } : { kind: "per-file", base: "" };
  const rootDir = typeof opts["rootDir"] === "string" ? norm(opts["rootDir"]) : "src";
  return { kind: "per-file", base: `${outDir}${rootDir === "." || rootDir === "" ? "/src" : ""}` };
}
export interface EnvironmentExecutionResult {
  environment_specification?: { initial: string; final: string };
  environment_parts?: RunPart[];
  image_progress?: ImageProgress;
  container_build_output?: { status: string; diagnostics_file: string | null; build_log_file: string | null };
  cmake_configurations?: CmakeObservation[];
  cleanup_unverified?: boolean;
  run_manifest?: RunManifestReference;
  worker_session?: { container_id: string; cleanup_verified: boolean };
  schema: "cdas.environment_execution_result.v1";
  toolchains?: ReviewToolchain[];
  action: EnvironmentAction;
  status: "BLOCKED" | "NEEDS_SPECIFICATION" | "BUILT_UNAPPROVED" | "AWAITING_APPROVAL" | "RESOURCE_LIMIT" | "NOT_APPLICABLE" | "EXECUTED" | "EXECUTION_FAILED";
  binding_hash: string | null;
  recipe_hash: string | null;
  image_digest: string | null;
  commands: Array<{ command: string; purpose?: Stage15CommandScope["purpose"]; outcome: string; exit_code: number | null; stdout: string; stderr: string; reasons: string[] }>;
  reasons: string[];
  follow_up_directions?: string[];
  test_harness?: TestHarnessMetadata;
  /** Plain-language notes about limited or CDAS-generated dependency information. */
  dependency_notes?: string[];
  /** Lock files CDAS generated because the project had none. */
  generated_locks?: Array<{ lockfile: string; sha256: string; generated_by: "CDAS" }>;
  /** Native dependencies found by reading the text (Stage 10.10). Nothing was fetched, built or run for them. */
  native_dependencies?: NativeItem[];
  /** Stage 16c: DB candidates detected from the repo's own code whose companion could not be provisioned before a
   * command ran — never a thrown error, always an honest note; commands still ran without that DB. */
  db_not_tested?: string[];
  /** Projects that were not built or run because a toolchain they need is not in the image. Never a pass and never a failure of the code. */
  not_tested?: NotTestedProject[];
  /** Tools the image built for this run does not contain (dotnet, git, docker, cmake), found by probing after a command failed or timed out in a mixed-language run.
   * They are a possible cause of the failure, not proof: the status stays what the command returned. */
  tool_gaps?: string[];
  /** What CDAS reviewed from source when the build could not run (fallback chain). */
  static_review?: { method: string; summary: Record<string, unknown>; observations: Array<{ kind: string; api: string; path: string; line: number | null; detail: string }>; not_performed: string[] };
  /** Ordered route ledger for a blocked build/test; independent syntax routes remain visible after a primary blocker. */
  fallback_plan?: Array<{ route: "project-declared" | "cdas-environment" | "static-syntax" | "not-tested"; outcome: "BLOCKED" | "COMPLETED" | "NOT_APPLICABLE" | "NOT_TESTED"; reason: string }>;
  /** Names (never values) of the cache-folder variables CDAS set because the project's own build or test scripts need them. */
  env_names?: string[];
}

export interface Stage0Preflight {
  schema: "cdas.stage0_preflight.v1";
  planned_at_stage: "STAGE_0_BEFORE_EXECUTION";
  status: "READY" | "NEEDS_SPECIFICATION" | "NO_EXECUTABLE_UNITS" | "BLOCKED";
  source_binding: { binding_hash: string; files: number; languages: Record<string, number>; projects: number };
  discovery_evidence?: Record<string, unknown>;
  host: { os: string; architecture: string; node: string };
  docker: { state: "AVAILABLE" | "UNAVAILABLE" | "CHECK_ERROR"; program: string | null; reason: string; daemon_checked: false };
  environment_requirements: Array<{
    unit: string;
    ecosystem: string;
    status: string;
    dependencies: { status: string; lockfiles: string[] };
    runtimes: Array<{ name: string; version: string | null; status: string; decided_by: string | null }>;
    limitations: string[];
  }>;
  tasks: Array<{ id: string; depends_on: string[]; state: "COMPLETE" | "READY" | "DEFERRED"; detail: string }>;
}

const result = (
  action: EnvironmentAction,
  status: EnvironmentExecutionResult["status"],
  reasons: string[],
  bindingHashValue: string | null = null,
  recipeHash: string | null = null,
  imageDigest: string | null = null,
  followUpDirections?: string[],
  testHarness?: TestHarnessMetadata,
): EnvironmentExecutionResult => ({
  schema: "cdas.environment_execution_result.v1",
  action,
  status,
  binding_hash: bindingHashValue,
  recipe_hash: recipeHash,
  image_digest: imageDigest,
  commands: [],
  reasons,
  ...(followUpDirections && followUpDirections.length > 0 ? { follow_up_directions: followUpDirections } : {}),
  ...(testHarness ? { test_harness: testHarness } : {}),
});

/** Generates follow-up directions for the code reviewer whenever a project has a missing or placeholder test script. */
export function buildReviewerTestDirections(resolution: EnvResolution): string[] {
  const placeholderLimitations = resolution.units.flatMap((u) => u.limitations.filter((l) => l.includes("placeholder scripts.test")));
  const hasRealTestCommand = resolution.units.some((u) => u.commands.test.length > 0);
  if (placeholderLimitations.length === 0 && hasRealTestCommand) return [];
  return [
    ...placeholderLimitations,
    "Do not treat a missing or placeholder test script (e.g. 'echo \"Error: no test specified\" && exit 1') as a test pass.",
    "Inspect the project structure to identify existing test frameworks, standalone smoke/test scripts (such as test-smoke.js or smoke-test.js), and testable module entrypoints.",
    "Create or run an appropriate test harness inside the approved sandboxed environment to exercise compiled modules and verify behavioral contracts.",
  ];
}

/** Inspects bound repository files to synthesize a non-vacuous CDAS test harness when scripts.test is missing or a placeholder. */
export function planTestHarness(
  resolution: EnvResolution,
  boundPaths: readonly string[],
  targetEcosystem?: "node" | "python",
  read?: (path: string) => string | null,
): TestHarnessMetadata | null {
  if (targetEcosystem === undefined || targetEcosystem === "node") {
    const nodeUnits = resolution.units.filter((u) => u.ecosystem === "node" && u.commands.test.length === 0);
    if (nodeUnits.length > 0) {
      const allRunners: string[] = [];
      const allModules: string[] = [];
      const allOutputs: string[][] = [];
      for (const u of nodeUnits) {
        const unitPath = u.id.slice(u.id.indexOf(":") + 1);
        const isInferred = unitPath === "(inferred)";
        const P = unitPath && !isInferred && dirname(unitPath) !== "." ? dirname(unitPath) : "";
        const pfx = P ? `${P}/` : "";
        if (isInferred) {
          const nonInferred = resolution.units.filter((x) => !x.id.endsWith(":(inferred)"));
          const candidates = uncoveredPaths(boundPaths, nonInferred, "node");
          const runners = candidates.filter((p) => /^(?:test-smoke|smoke-test|test)\.(?:cjs|js|mjs)$/i.test(p));
          const nonTestDirs = new Set(["scripts", "tools", "bin", "dist", "build", "obj", "docs", "examples", "samples", "venv", ".venv", "site-packages", "__pycache__"]);
          const modules = candidates.filter((p) =>
            /\.(?:js|cjs|mjs)$/.test(p) &&
            !/^(?:test-smoke|smoke-test|test)\.(?:cjs|js|mjs)$/i.test(p) &&
            !p.toLowerCase().split("/").slice(0, -1).some((seg) => nonTestDirs.has(seg)) &&
            !/(?:^|\/)[^/]*\.config\.[^/]+$/i.test(p) &&
            !/(?:^|\/)\.eslintrc/i.test(p) &&
            !/(?:^|\/)(?:index|ui\/server)\.[^.]+$/.test(p)
          );
          allRunners.push(...runners);
          allModules.push(...modules);
        } else {
          const candidates = boundPaths.filter((p) => P === "" || p.startsWith(pfx));
          const reRunner = new RegExp(`^${pfx.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:test-smoke|smoke-test|test)\\.(?:cjs|js|mjs)$`, "i");
          const runners = candidates.filter((p) => reRunner.test(p));
          const reModJs = new RegExp(`^${pfx.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:src|lib)\\/[A-Za-z0-9._/-]+\\.(?:js|cjs|mjs)$`);
          const reExcluded = new RegExp(`^${pfx.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}src\\/(?:index|ui\\/server)\\.[^.]+$`);
          let modulesJs = candidates.filter((p) => reModJs.test(p) && !reExcluded.test(p));
          if (modulesJs.length === 0 && runners.length === 0) {
            const reTopJs = new RegExp(`^${pfx.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[A-Za-z0-9._-]+\\.(?:js|cjs|mjs)$`);
            modulesJs = candidates.filter((p) =>
              reTopJs.test(p) &&
              !/\.config\.[^/]+$/i.test(p) &&
              !/(?:^|\/)\.eslintrc/i.test(p) &&
              !/(?:^|\/)\.cdas-/i.test(p),
            );
          }
          allRunners.push(...runners);
          allModules.push(...modulesJs);
          if (u.commands.build.length > 0) {
            const reModTs = new RegExp(`^${pfx.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}src\\/[A-Za-z0-9._/-]+\\.ts$`);
            const sourcesTs = candidates.filter((p) => reModTs.test(p) && !reExcluded.test(p));
            const emit = tsOutputPlan(pfx, read);
            if (emit?.kind === "bundled") {
              // Nothing is written per source file (noEmit, or a bundler such as Vite builds it), so check that the build wrote its output folder.
              if (sourcesTs.length > 0) allOutputs.push([`${pfx}dist`, `${pfx}build`, `${pfx}out`]);
            } else {
              const srcRe = new RegExp(`^${pfx.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}src\\/`);
              allModules.push(...sourcesTs.map((p) => (emit && emit.base === "" ? p : p.replace(srcRe, `${pfx}${emit ? `${emit.base}/` : "dist/"}`)).replace(/\.ts$/, ".js")));
            }
          }
        }
      }
      const discoveredRunners = [...new Set(allRunners)].sort();
      const inspectedModules = [...new Set(allModules)].sort();
      if (discoveredRunners.length > 0 || inspectedModules.length > 0 || allOutputs.length > 0) {
        return {
          generated: true,
          harness_path: ".cdas-test-harness.cjs",
          discovered_runners: discoveredRunners,
          inspected_modules: inspectedModules,
          ...(allOutputs.length > 0 ? { build_outputs: allOutputs } : {}),
        };
      }
    }
  }

  if (targetEcosystem === undefined || targetEcosystem === "python") {
    const pythonUnits = resolution.units.filter((u) => u.ecosystem === "python" && u.commands.test.length === 0);
    if (pythonUnits.length > 0) {
      const allRunners: string[] = [];
      const allModules: string[] = [];
      const nonTestDirs = new Set(["scripts", "tools", "bin", "dist", "build", "obj", "docs", "examples", "samples", "venv", ".venv", "site-packages", "__pycache__"]);
      const isPythonRunner = (p: string): boolean => {
        if (!/(?:^|\/)(?:test_[A-Za-z0-9_]+|[A-Za-z0-9_]+_test)\.py$/i.test(p)) return false;
        return !p.toLowerCase().split("/").slice(0, -1).some((seg) => nonTestDirs.has(seg));
      };
      const isPythonModule = (p: string): boolean => {
        if (!/^(?:[A-Za-z0-9_]+\/)*[A-Za-z0-9_]+\.py$/.test(p)) return false;
        const segs = p.toLowerCase().split("/");
        if (segs.some((seg) => seg === "tests" || seg === "test" || nonTestDirs.has(seg))) return false;
        if (isPythonRunner(p)) return false;
        if (/gui\.py$/i.test(p)) return false;
        if (/^(?:setup|conftest|wsgi|asgi)\.py$/i.test(p)) return false;
        return true;
      };

      for (const u of pythonUnits) {
        const unitPath = u.id.slice(u.id.indexOf(":") + 1);
        const isInferred = unitPath === "(inferred)";
        const uDir = unitPath && !isInferred && dirname(unitPath) !== "." ? dirname(unitPath) : "";
        let candidates: readonly string[];
        if (isInferred) {
          const nonInferred = resolution.units.filter((x) => !x.id.endsWith(":(inferred)"));
          candidates = uncoveredPaths(boundPaths, nonInferred, "python");
        } else {
          candidates = uDir === "" ? boundPaths : boundPaths.filter((p) => p === uDir || p.startsWith(uDir + "/"));
        }
        allRunners.push(...candidates.filter(isPythonRunner));
        allModules.push(...candidates.filter(isPythonModule));
      }
      const discoveredRunners = [...new Set(allRunners)].sort();
      const inspectedModules = [...new Set(allModules)].sort();
      if (discoveredRunners.length > 0 || inspectedModules.length > 0) {
        return {
          generated: true,
          harness_path: ".cdas-test-harness.py",
          discovered_runners: discoveredRunners,
          inspected_modules: inspectedModules,
        };
      }
    }
  }
  return null;
}

/** Writes the deterministic `.cdas-test-harness.cjs` or `.cdas-test-harness.py` script into the ephemeral sandbox workspace before container execution. */
export function renderTestHarness(harness: TestHarnessMetadata): string {
  if (harness.harness_path.endsWith(".py")) {
    const pyScript = `import importlib
import importlib.util
import inspect
import os
import pathlib
import sys
import tempfile
import types

sys.path.insert(0, os.getcwd())

discovered_runners = ${JSON.stringify(harness.discovered_runners)}
inspected_modules = ${JSON.stringify(harness.inspected_modules)}
executed_checks = 0
failed_checks = 0
skipped_checks = 0

print("[cdas-test-harness] Starting generated CDAS Python verification harness")

class _SkipTest(Exception):
    pass

class _XFailTest(Exception):
    pass

def _install_pytest_shim():
    if "pytest" in sys.modules:
        return
    mod = types.ModuleType("pytest")
    def fixture(*dargs, **dkwargs):
        def _wrap(fn):
            fn._is_cdas_fixture = True
            return fn
        if len(dargs) == 1 and callable(dargs[0]) and not dkwargs:
            return _wrap(dargs[0])
        return _wrap
    class _Param:
        def __init__(self, values, marks=()):
            self.values = values
            self.marks = marks if isinstance(marks, (list, tuple)) else (marks,)
    def param(*values, marks=()):
        return _Param(values, marks=marks)
    class _Mark:
        def parametrize(self, argnames, argvalues):
            names = [x.strip() for x in argnames.split(",")] if isinstance(argnames, str) else list(argnames)
            def _deco(fn):
                existing = getattr(fn, "_cdas_params", [])
                existing.append((names, list(argvalues)))
                fn._cdas_params = existing
                return fn
            return _deco
        def xfail(self, *args, **kwargs):
            def _deco(fn):
                fn._cdas_xfail = True
                return fn
            if len(args) == 1 and callable(args[0]) and not kwargs:
                return _deco(args[0])
            return _deco
    class _RaisesCtx:
        def __init__(self, exc_type):
            self.exc_type = exc_type
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc_val, tb):
            if exc_type is None:
                raise AssertionError(f"Expected {self.exc_type} to be raised")
            return issubclass(exc_type, self.exc_type)
    def skip(reason=""):
        raise _SkipTest(reason)
    def xfail(reason=""):
        raise _XFailTest(reason)
    def raises(exc_type):
        return _RaisesCtx(exc_type)
    mod.fixture = fixture
    mod.param = param
    mod.mark = _Mark()
    mod.skip = skip
    mod.xfail = xfail
    mod.raises = raises
    sys.modules["pytest"] = mod

_install_pytest_shim()

for rel_mod in inspected_modules:
    mod_name = rel_mod[:-3].replace("/", ".")
    if mod_name.endswith(".__init__"):
        mod_name = mod_name[:-9]
    if mod_name.endswith(".__main__") or mod_name.endswith(".cli"):
        continue
    try:
        importlib.import_module(mod_name)
        print(f"[cdas-test-harness] Imported and verified module: {mod_name}")
        executed_checks += 1
    except ModuleNotFoundError as e:
        print(f"[cdas-test-harness] Skipped optional dependency module {mod_name}: {e}")
        skipped_checks += 1

def _resolve_fixture(name, mod_obj, cache, cleanups):
    if name in cache:
        return cache[name]
    if name == "tmp_path":
        d = pathlib.Path(tempfile.mkdtemp(prefix="cdas-pytest-"))
        cache[name] = d
        return d
    fn = getattr(mod_obj, name, None)
    if fn is not None and getattr(fn, "_is_cdas_fixture", False):
        sig = inspect.signature(fn)
        kwargs = {p: _resolve_fixture(p, mod_obj, cache, cleanups) for p in sig.parameters}
        res = fn(**kwargs)
        if inspect.isgenerator(res):
            val = next(res)
            cleanups.append(res)
            cache[name] = val
            return val
        cache[name] = res
        return res
    raise RuntimeError(f"Unknown fixture: {name}")

for rel_runner in discovered_runners:
    full_path = os.path.abspath(rel_runner)
    spec = importlib.util.spec_from_file_location(rel_runner.replace("/", "_").replace(".py", ""), full_path)
    mod_obj = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod_obj)
    except ModuleNotFoundError as e:
        print(f"[cdas-test-harness] Skipped runner {rel_runner} due to optional dependency: {e}")
        skipped_checks += 1
        continue
    for attr_name in sorted(dir(mod_obj)):
        if not attr_name.startswith("test_"):
            continue
        fn = getattr(mod_obj, attr_name)
        if not callable(fn):
            continue
        param_specs = getattr(fn, "_cdas_params", [])
        is_xfail = getattr(fn, "_cdas_xfail", False)
        cases = [({}, is_xfail)]
        for names, values in param_specs:
            next_cases = []
            for base_kwargs, base_xfail in cases:
                for item in values:
                    item_xfail = base_xfail
                    raw_vals = item
                    if hasattr(item, "values") and hasattr(item, "marks"):
                        raw_vals = item.values
                        if any(getattr(m, "__name__", "") == "_deco" or m is True for m in item.marks) or len(item.marks) > 0:
                            item_xfail = True
                    if len(names) == 1:
                        val_tuple = raw_vals if isinstance(raw_vals, tuple) and len(raw_vals) == 1 and hasattr(item, "values") else (raw_vals,)
                    else:
                        val_tuple = tuple(raw_vals)
                    merged = dict(base_kwargs)
                    for k, v in zip(names, val_tuple):
                        merged[k] = v
                    next_cases.append((merged, item_xfail))
            cases = next_cases
        sig = inspect.signature(fn)
        for case_kwargs, case_xfail in cases:
            cache = {}
            cleanups = []
            try:
                call_kwargs = {}
                for p in sig.parameters:
                    if p in case_kwargs:
                        call_kwargs[p] = case_kwargs[p]
                    else:
                        call_kwargs[p] = _resolve_fixture(p, mod_obj, cache, cleanups)
                fn(**call_kwargs)
                executed_checks += 1
                print(f"[cdas-test-harness] PASS {rel_runner}::{attr_name}")
            except (_SkipTest, _XFailTest, ModuleNotFoundError) as e:
                skipped_checks += 1
                print(f"[cdas-test-harness] SKIP/XFAIL {rel_runner}::{attr_name} ({e})")
            except OSError as e:
                msg = str(e)
                if os.name != "nt" and (".exe" in msg.lower() or "exec format error" in msg.lower() or getattr(e, "errno", None) == 8):
                    skipped_checks += 1
                    print(f"[cdas-test-harness] SKIP/XFAIL {rel_runner}::{attr_name} (compiled/Windows binary not runnable in Linux review sandbox: {e})")
                elif case_xfail:
                    skipped_checks += 1
                    print(f"[cdas-test-harness] XFAIL {rel_runner}::{attr_name} ({e})")
                else:
                    failed_checks += 1
                    print(f"[cdas-test-harness] FAIL {rel_runner}::{attr_name}: {e}", file=sys.stderr)
            except Exception as e:
                if case_xfail:
                    skipped_checks += 1
                    print(f"[cdas-test-harness] XFAIL {rel_runner}::{attr_name} ({e})")
                else:
                    failed_checks += 1
                    print(f"[cdas-test-harness] FAIL {rel_runner}::{attr_name}: {e}", file=sys.stderr)
            finally:
                for gen in reversed(cleanups):
                    try:
                        next(gen)
                    except StopIteration:
                        pass

if executed_checks == 0:
    print("[cdas-test-harness] Refusing vacuous pass: zero Python modules or tests were verified.", file=sys.stderr)
    sys.exit(1)

print(f"[cdas-test-harness] Summary: {executed_checks} passed, {failed_checks} failed, {skipped_checks} skipped/xfail.")
if failed_checks > 0:
    sys.exit(1)
`;
    return pyScript;
  }
  const script = `"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { execFileSync } = require("node:child_process");

const discoveredRunners = ${JSON.stringify(harness.discovered_runners)};
const inspectedModules = ${JSON.stringify(harness.inspected_modules)};
const buildOutputs = ${JSON.stringify(harness.build_outputs ?? [])};
let executedChecks = 0;
// Every check runs and every failure is listed at the end, so one broken file does not hide the rest.
const failures = [];
const fail = (m) => { failures.push(m); console.error("[cdas-test-harness] FAIL:", m); };
const firstLine = (e) => String((e && e.message) || e).split(String.fromCharCode(10))[0];

// A file that fails only because Node has no browser objects is browser code. It is syntax-checked, not run.
const BROWSER_GLOBAL = /^(window|document|navigator|localStorage|sessionStorage|location|self|HTMLElement|XMLHttpRequest|MutationObserver|requestAnimationFrame|customElements|alert|Image|Audio|chrome) is not defined$/;

// Some files cannot run here for a reason found in their own text. They get a syntax check and a plain reason, never a failure.
// Files that need Windows and Chrome are run by the Windows part of the review.
const TEST_RUNNER_GLOBAL = /^(describe|it|test|expect|jest|vi|suite|beforeEach|afterEach|beforeAll|afterAll) is not defined$/;
function sourceOf(full) { try { return fs.readFileSync(full, "utf8").slice(0, 2000000); } catch (e) { return ""; } }
function notRunReason(full, e) {
  const msg = String((e && e.message) || e);
  if (e instanceof ReferenceError && TEST_RUNNER_GLOBAL.test(msg)) return "test-runner file, needs its test runner";
  if (process.platform !== "win32" && ((e && e.code === "ENOEXEC") || /\.exe\b/i.test(msg))) return "compiled/Windows binary not runnable in Linux review sandbox";
  const src = sourceOf(full);
  if (/process\\.env\\.(LOCALAPPDATA|APPDATA|USERPROFILE|ProgramFiles)|chrome\\.exe|ms-playwright/.test(src)) return "needs Windows and Chrome";
  if (/process\\.argv(\\.slice\\(2\\)|\\[2\\])/.test(src)) return "command-line script, needs arguments";
  if (/\\b(window|document|navigator|location|localStorage|sessionStorage|XMLHttpRequest|HTMLElement|MutationObserver|chrome\\.runtime)\\b/.test(src) && !(e && (e.code === "MODULE_NOT_FOUND" || e.code === "ERR_MODULE_NOT_FOUND"))) return "browser script, needs a page or another script to define: " + msg;
  return null;
}
function declaresPackage(full, pkg) {
  let dir = path.dirname(full);
  for (;;) {
    try {
      const j = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
      if ((j.dependencies && j.dependencies[pkg]) || (j.devDependencies && j.devDependencies[pkg]) || (j.optionalDependencies && j.optionalDependencies[pkg])) return true;
    } catch (e) { /* no package.json here */ }
    if (path.resolve(dir) === path.resolve(__dirname)) return false;
    const up = path.dirname(dir);
    if (up === dir) return false;
    dir = up;
  }
}

// node --check with a reason: a bare failure would hide WHICH line is wrong. The syntax error text is kept and the file is named.
function syntaxCheck(full) {
  try { execFileSync(process.execPath, ["--check", full], { stdio: "pipe", timeout: 60000 }); }
  catch (e) {
    const detail = e && e.stderr ? String(e.stderr).trim().split("\\n").slice(0, 6).join(" | ") : String((e && e.message) || e);
    console.error("[cdas-test-harness] Syntax check failed for " + full + ": " + detail);
    throw new Error("syntax check failed: " + detail);
  }
}

// import() loads CommonJS and ES modules alike.
// A command-line script that finds no arguments calls process.exit while it loads. That is how it works, not a defect, so it is syntax-checked and not run.
class ExitCalled extends Error { constructor(code) { super("process.exit(" + code + ") while loading"); this.exitCode = code; } }
const lateErrors = [];
process.on("unhandledRejection", (r) => { lateErrors.push(r instanceof Error ? r : new Error(String(r))); });
process.on("uncaughtException", (e) => { lateErrors.push(e); });
const realExit = process.exit;
async function load(full, rel) {
  process.exit = (code) => { throw new ExitCalled(code); };
  try {
    const loaded = await import(pathToFileURL(full).href);
    // A script that does its work asynchronously on load fails after import() has returned. Give it a moment, then count that error against this file.
    await new Promise((r) => setTimeout(r, 50));
    const late = lateErrors.shift();
    lateErrors.length = 0;
    if (late !== undefined) throw late;
    return loaded;
  } catch (e) {
    if (e instanceof ExitCalled) {
      syntaxCheck(full);
      console.log("[cdas-test-harness] Command-line script (it exits with code " + e.exitCode + " when started without arguments): syntax verified, not run:", rel);
      return {};
    }
    if (e instanceof ReferenceError && BROWSER_GLOBAL.test(e.message)) {
      syntaxCheck(full);
      console.log("[cdas-test-harness] Browser script (" + e.message + "): syntax verified, not run in Node:", rel);
      return {};
    }
    const why = notRunReason(full, e);
    if (why) {
      syntaxCheck(full);
      console.log("[cdas-test-harness] NOT-RUN (" + why + "): syntax verified:", rel);
      return {};
    }
    if (e && (e.code === "MODULE_NOT_FOUND" || e.code === "ERR_MODULE_NOT_FOUND")) {
      const m = /Cannot find (?:module|package) '([^'/.][^']*)'/.exec(String(e.message));
      if (m) {
        const pkg = m[1].startsWith("@") ? m[1].split("/").slice(0, 2).join("/") : m[1].split("/")[0];
        e.message = "requires the package '" + pkg + "', which is " + (declaresPackage(full, pkg) ? "declared in a package.json but not installed" : "not declared in any package.json above this file and not installed");
      }
    }
    throw e;
  } finally {
    process.exit = realExit;
  }
}

function hasFile(dir) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return false; }
  return entries.some((d) => (d.isDirectory() ? hasFile(path.join(dir, d.name)) : d.isFile()));
}

async function main() {
  console.log("[cdas-test-harness] Starting generated CDAS verification harness");

  for (const relRunner of discoveredRunners) {
    const fullRunner = path.resolve(__dirname, relRunner);
    if (!fs.existsSync(fullRunner)) { fail("Missing discovered runner: " + relRunner); continue; }
    console.log("[cdas-test-harness] Executing discovered smoke runner:", relRunner);
    try { await load(fullRunner, relRunner); executedChecks++; } catch (e) {  fail("Smoke runner " + relRunner + " failed: " + firstLine(e)); }
  }

  const pkgPath = path.resolve(__dirname, "package.json");
  if (fs.existsSync(pkgPath)) {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    const deps = Object.keys(pkg.dependencies || {});
    const missingDeps = deps.filter((d) => !fs.existsSync(path.resolve(__dirname, "node_modules", d, "package.json")));
    if (missingDeps.length > 0) {
      console.error("[cdas-test-harness] Missing required runtime dependencies in node_modules:", missingDeps.join(", "));
      process.exit(1);
    }
    if (deps.length > 0) {
      console.log("[cdas-test-harness] Verified installed runtime dependencies:", deps.length);
    }
  }

  for (const relMod of inspectedModules) {
    const fullMod = path.resolve(__dirname, relMod);
    if (!fs.existsSync(fullMod)) { fail("Expected compiled module not found: " + relMod); continue; }
    let exported;
    try { exported = await load(fullMod, relMod); } catch (e) {  fail("Module " + relMod + " failed to load: " + firstLine(e)); continue; }
    if (exported === undefined || exported === null) { fail("Module exported null/undefined: " + relMod); continue; }
    console.log("[cdas-test-harness] Loaded and verified compiled module:", relMod, "exports:", Object.keys(exported));
    executedChecks++;
  }

  // Bundled builds write one output folder instead of one file per source file.
  for (const dirs of buildOutputs) {
    const found = dirs.find((d) => hasFile(path.resolve(__dirname, d)));
    if (!found) { fail("The build wrote no files in any of: " + dirs.join(", ")); continue; }
    console.log("[cdas-test-harness] Verified build output folder:", found);
    executedChecks++;
  }

  if (failures.length > 0) {
    console.error("[cdas-test-harness] " + failures.length + " failure(s), " + executedChecks + " check(s) passed:");
    failures.forEach((f, i) => console.error("  " + (i + 1) + ". " + f));
    process.exit(1);
  }

  if (executedChecks === 0) {
    console.error("[cdas-test-harness] Refusing vacuous pass: zero smoke runners or compiled modules were verified.");
    process.exit(1);
  }

  console.log("[cdas-test-harness] Completed", executedChecks, "verification check(s) successfully.");
}

main().catch((e) => {
  console.error("[cdas-test-harness] Failed:", e && e.stack ? e.stack : e);
  process.exit(1);
});
`;
  return script;
}

export function writeTestHarness(workspaceDir: string, harness: TestHarnessMetadata): void {
  writeFileSync(join(workspaceDir, harness.harness_path), renderTestHarness(harness), { encoding: "utf8", mode: 0o644 });
}

function renderReconstructedMakefile(paths: readonly string[]): string {
  const sources = paths.filter(path => /\.(?:c|cc|cpp|cxx|c\+\+|m|mm)$/i.test(path)).sort();
  if (!sources.length) throw new Error("Cannot reconstruct GNU Make input without bound C/C++ sources");
  const escape = (value: string) => value.replace(/([\\\s#:$])/g, "\\$1");
  const objects = sources.map((source, index) => `.cdas-reconstructed/obj-${index}.o`);
  const lines = ["# Generated by CDAS from the bound DEDE source inventory.", "CXX ?= g++", "CPPFLAGS ?=", "CXXFLAGS ?= -O2", "LDFLAGS ?=", "LDLIBS ?=", "TARGET ?= cdas-reconstructed", "", ".PHONY: all clean", "all: $(TARGET)", "$(TARGET): " + objects.map(escape).join(" "), "\t$(CXX) $(LDFLAGS) -o $@ $^ $(LDLIBS)", ""];
  sources.forEach((source, index) => lines.push(`${escape(objects[index]!)}: ${escape(source)}`, "\t@mkdir -p $(dir $@)", `\t$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c ${escape(source)} -o $@`, ""));
  lines.push("clean:", "\trm -rf .cdas-reconstructed $(TARGET)", "");
  return lines.join("\n");
}

/** Only the command strings emitted by the Stage 15a resolver (or the CDAS test harness) are accepted; shell parsing is never used. */
export function parseStage15Command(text: string): Stage15Command | null {
  const exact: Record<string, [string, string[]]> = {
    "npm run build": ["npm", ["run", "build"]],
    "npm test": ["npm", ["test"]],
    "node .cdas-test-harness.cjs": ["node", [".cdas-test-harness.cjs"]],
    "python3 .cdas-test-harness.py": ["python3", [".cdas-test-harness.py"]],
    "dotnet build --no-restore": ["dotnet", ["build", "--no-restore"]],
    "dotnet test --no-build --no-restore": ["dotnet", ["test", "--no-build", "--no-restore"]],
    "cmake -S . -B build": ["cmake", ["-S", ".", "-B", "build"]],
    "cmake --build build": ["cmake", ["--build", "build"]],
    "ctest --test-dir build --output-on-failure": ["ctest", ["--test-dir", "build", "--output-on-failure"]],
    "make": ["make", []],
    "make test": ["make", ["test"]],
    "make check": ["make", ["check"]],
    "pytest": ["pytest", ["-q"]],
  };
  const parsed = exact[text];
  return parsed ? { executable: parsed[0], args: [...parsed[1]], text } : null;
}

export interface NotTestedProject {
  project: string;
  /**
   * NOT_TESTED.VS_UNAVAILABLE: the project reaches a Visual Studio C++ project (.vcxproj), and the image has no MSVC.
   * NOT_TESTED.ECOSYSTEM_MISMATCH: the command's program is not in the image built for this run (for example dotnet in a node-only image).
   * NOT_TESTED.TIME_BUDGET: the run-level time budget had no time left for this command or ecosystem.
   */
  code: "NOT_TESTED.VS_UNAVAILABLE" | "NOT_TESTED.ECOSYSTEM_MISMATCH" | "NOT_TESTED.TIME_BUDGET";
  reason: string;
  /** What CDAS does instead, so the user knows what evidence exists. */
  instead: string;
}

/** The whole run (every ecosystem together) may take this long unless CDAS_RUN_BUDGET_MS or the runBudgetMs argument says otherwise. */
export const DEFAULT_RUN_BUDGET_MS = 360 * 60_000;
/** Time kept back for each ecosystem still waiting its turn, so an earlier one cannot use it all. */
export const ECOSYSTEM_RESERVE_MS = 10 * 60_000;
/** A command given less time than this is not started: it could only time out. */
export const MIN_COMMAND_MS = 30_000;
const MIN_RUN_BUDGET_MS = 5 * 60_000;
const MAX_RUN_BUDGET_MS = 6 * 60 * 60_000;
/** Programs the probe looks for after any failed or timed-out command. */
export const TOOL_GAP_CANDIDATES = ["dotnet", "git", "docker", "cmake"] as const;

/** Lines a test run printed to say a group of tests did not run (the CDAS tests print "... SKIPPED ..." when Docker is missing). Colours removed, each line cut to 160 chars, duplicates dropped, at most 30. */
export function skippedTestLines(stdout: string, stderr: string): string[] {
  const lines = `${stdout}\n${stderr}`.split(/\r?\n/).map((l) => l.replace(/\x1b\[[0-9;]*m/g, "").trim());
  // The raw per-probe records ("NOT_TESTED reason=... file=...") are left out: the summary block carries the counts and is the authority; the raw lines stay in the log and the sidecar.
  const hasSummary = lines.some((l) => /^NOT_TESTED\s+PATH_DEPENDENT\b.*\bfiles=\d+\b.*\btests=(?:\d+|unknown)\b/.test(l)) && lines.some((l) => /^TOTAL skipped tests:\s*\d+\s*=/.test(l));
  return [...new Set(lines.filter((l) => {
    if (/^(NOT_TESTED|NOT_PERFORMED)\s+reason=/.test(l)) return false;
    if (hasSummary && (/^PATH-DEPENDENT TESTS SKIPPED\b/.test(l) || /^UNATTRIBUTED\s+files=0\b/.test(l))) return false;
    return /\bSKIPPED\b|Docker is not reachable|^(NOT_TESTED|NOT_PERFORMED)\s|^UNATTRIBUTED\s|^TOTAL skipped tests:/.test(l);
  }).map((l) => l.slice(0, 160)))].slice(0, 30);
}

/** User-facing dependency note when the reporter's authoritative summary block is available. */
export function skippedTestNote(stdout: string, stderr: string): string {
  const lines = `${stdout}\n${stderr}`.split(/\r?\n/).map((l) => l.replace(/\x1b\[[0-9;]*m/g, "").trim());
  const total = lines.find((l) => /^TOTAL skipped tests:/.test(l));
  const docker = lines.find((l) => /^NOT_TESTED\s+DOCKER_UNAVAILABLE\b/.test(l));
  const path = lines.find((l) => /^NOT_TESTED\s+PATH_DEPENDENT\b/.test(l));
  if (total && docker && path) {
    const tests = total.match(/^TOTAL skipped tests:\s*(\d+)/)?.[1];
    const dockerTests = docker.match(/\bskipped_tests=(\d+)/)?.[1];
    const dockerFiles = docker.match(/\bfiles=(\d+)/)?.[1];
    const pathFiles = path.match(/\bfiles=(\d+)/)?.[1];
    if (tests && dockerTests && dockerFiles && pathFiles) {
      return `NOT TESTED in the sandbox: ${tests} tests skipped in ${dockerFiles} file; ${pathFiles} path-dependent files excluded from execution (test count unknown).`;
    }
  }
  return `NOT TESTED in the sandbox: ${skippedTestLines(stdout, stderr).length} test group(s) did not run in the sandbox (they need Docker, or paths that only exist on the CDAS machine), and are not counted as passed.`;
}

/** The run-level time budget: CDAS_RUN_BUDGET_MS when it is a whole number of ms between 5 minutes and 6 hours, otherwise 360 minutes (a bad value is logged, never silently used). */
export function runBudgetMs(raw: string | undefined): number {
  if (raw === undefined || raw === "") return DEFAULT_RUN_BUDGET_MS;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < MIN_RUN_BUDGET_MS || n > MAX_RUN_BUDGET_MS) {
    logEvent("env.budget_invalid", { value: raw.slice(0, 40), min_ms: MIN_RUN_BUDGET_MS, max_ms: MAX_RUN_BUDGET_MS, using_ms: DEFAULT_RUN_BUDGET_MS }, "WARN");
    return DEFAULT_RUN_BUDGET_MS;
  }
  return n;
}

/** How long a command may run: its normal limit, cut to what is left before the deadline. null: too little is left to start it (less than MIN_COMMAND_MS). */
export function commandTimeout(limitMs: number, nowMs: number, deadlineMs: number | undefined): number | null {
  if (deadlineMs === undefined) return limitMs;
  const left = deadlineMs - nowMs;
  return left < MIN_COMMAND_MS ? null : Math.min(limitMs, left);
}

/** The NOT_TESTED entry for a command whose program is not in the image. Pure; the caller probes. */
export function ecosystemMismatch(executable: string, imageEcosystems: readonly string[], commandText: string): NotTestedProject {
  const image = imageEcosystems.length ? imageEcosystems.join(" + ") : "unknown";
  return {
    project: commandText, code: "NOT_TESTED.ECOSYSTEM_MISMATCH",
    reason: `'${executable}' is not in the ${image} image built for this run, so "${commandText}" was not started.`,
    instead: "Nothing is claimed about this command: it is NOT TESTED, not passed and not failed. The code is reviewed from source (cdas_supply_chain_review, cdas_inventory). Run it in an environment that has that program.",
  };
}

/** The NOT_TESTED entry for work the run-level time budget left no time for. */
export function timeBudgetSkip(what: string, budgetMs: number): NotTestedProject {
  return {
    project: what, code: "NOT_TESTED.TIME_BUDGET",
    reason: `the run-level time budget (${Math.round(budgetMs / 60_000)} minutes for all ecosystems together) had no time left for ${what}.`,
    instead: "Nothing is claimed about it: it is NOT TESTED, not passed and not failed. Run it on its own (the budget then applies to it alone) or raise CDAS_RUN_BUDGET_MS.",
  };
}

/** A .csproj that references a .vcxproj cannot be built by `dotnet build`: the .vcxproj imports Microsoft.Cpp.props, which ships only with Visual Studio. */
export function detectVsOnlyReference(csprojText: string): string[] {
  const out: string[] = [];
  for (const m of csprojText.matchAll(/<ProjectReference\b[^>]*\bInclude\s*=\s*"([^"]+\.vcxproj)"/gi)) out.push(m[1]!.replace(/\\/g, "/"));
  return out;
}

// CMake discovery names differ from vcpkg port names. Only infer mappings we know.
export function inferCmakeManifest(
  resolution: EnvResolution,
  paths: readonly string[],
  read: (path: string) => string | null,
  relocatedPorts: readonly string[] = [],
  declarations?: NonNullable<import("@cdas/dede").Profile["declarations"]>,
): { manifest: string | null; unmapped: string[] } {
  const ports = new Set(relocatedPorts);
  const imguiFeatures = new Set<string>();
  const unmapped = new Set<string>();
  for (const unit of resolution.units) {
    if (unit.ecosystem !== "cmake") continue;
    const root = dirname(unit.id.slice("cmake:".length)).replace(/\\/g, "/");
    if (paths.some((path) => /(?:^|\/)(?:vcpkg\.json|conanfile\.(?:txt|py))$/i.test(path) &&
      (dirname(path) === "." || dirname(path) === root))) continue;
    const packages = declarations
      ? declarations.filter(fact => fact.subject === unit.id && fact.kind === "cmake.required_package" && fact.context === "requirement").map(fact => fact.value)
      : paths.filter(path => /(?:^|\/)CMakeLists\.txt$|\.cmake$/i.test(path) && (root === "." || path.startsWith(root + "/"))).flatMap(path =>
        [...(read(path) ?? "").replace(/#[^\n]*/g, "").matchAll(/\bfind_package\s*\(\s*([A-Za-z0-9_.+-]+)[^)]*\bREQUIRED\b[^)]*\)/gi)].map(match => match[1]!));
    for (const path of paths.filter(path => (root === "." || path.startsWith(root + "/")) && /\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|m|mm)$/i.test(path))) {
      const source = read(path) ?? "";
      if (/^\s*#\s*include\s*[<\"](?:[^>\"]*\/)?imgui_impl_glfw\.h[>\"]/m.test(source)) imguiFeatures.add("glfw-binding");
      if (/^\s*#\s*include\s*[<\"](?:[^>\"]*\/)?imgui_impl_opengl3\.h[>\"]/m.test(source)) imguiFeatures.add("opengl3-binding");
    }
    for (const name of packages) {
      if (name.toLowerCase() === "threads") continue;
      const port = CMAKE_VCPKG_PORTS.get(name.toLowerCase());
      if (port) ports.add(port);
      else unmapped.add(name);
    }
    if (declarations?.some(fact => fact.subject === unit.id && fact.kind === "cmake.required_tool" && fact.value.toLowerCase() === "protoc" && fact.context === "requirement")) {
      ports.add(CMAKE_VCPKG_PORTS.get("protobuf")!);
    }
  }
  const dependencies = [...ports].sort().map(port => port === "imgui" && imguiFeatures.size
    ? { name: port, features: [...imguiFeatures].sort() }
    : port);
  return {
    manifest: ports.size ? canonicalJson({ name: "cdas-inferred-cmake", "version-string": "0", dependencies }) : null,
    unmapped: [...unmapped].sort(),
  };
}

/**
 * .NET units that cannot be restored because they (directly or through other projects) reference a unit that is left out
 * until its download is approved. Restoring such a unit would fetch the left-out unit's packages from the network, which
 * the sealed container does not have, so the restore fails for a reason that says nothing about the code. Never throws:
 * an unreadable project file is treated as having no references and the problem is logged.
 */
export function unitsDependingOn(unitIds: readonly string[], leftOut: ReadonlySet<string>, read: (path: string) => string | null): string[] {
  const refs = new Map<string, string[]>();
  for (const id of unitIds) {
    if (!id.startsWith("dotnet:")) continue;
    const proj = id.slice("dotnet:".length);
    try {
      const text = read(proj) ?? "";
      const list: string[] = [];
      for (const m of text.matchAll(/<ProjectReference\b[^>]*\bInclude\s*=\s*"([^"]+)"/gi)) list.push(posix.normalize(posix.join(posix.dirname(proj), m[1]!.replace(/\\/g, "/"))));
      refs.set(id, list.map((p) => `dotnet:${p}`));
    } catch (e) { logSwallowed("environment_execution.project_reference_read_failed", e, { proj }); refs.set(id, []); }
  }
  const dependent = new Set<string>();
  for (let changed = true; changed;) {
    changed = false;
    for (const [id, list] of refs) {
      if (leftOut.has(id) || dependent.has(id)) continue;
      if (list.some((r) => leftOut.has(r) || dependent.has(r))) { dependent.add(id); changed = true; }
    }
  }
  return [...dependent].sort();
}

/**
 * When CDAS reviews its own repository, the projects under fixtures/ are deliberately unbuildable test inputs (see TASKS-LIVE 10j).
 * Planning builds for them only produces failures that say nothing about the product. This is a discovery-only rule: the files stay in the
 * container workspace (tests such as csharp.test and contract.test read them), but no build, restore or test command is planned for them.
 * It applies only when the root package.json is named "cdas"; any other repository keeps its fixtures folder as ordinary code.
 */
const FIXTURES_NOTE_PREFIX = "Fixtures skipped: ";

export function cdasSelfTestSkip(read: ((path: string) => string | null) | undefined): ((unitPath: string) => boolean) | undefined {
  if (!read) return undefined;
  try {
    const text = read("package.json");
    if (text === null) return undefined;
    const name = (JSON.parse(text) as { name?: unknown }).name;
    if (name !== "cdas") return undefined;
  } catch (e) { logSwallowed("environment_execution.self_test_detect_failed", e, {}); return undefined; }
  return (unitPath) => /^fixtures\//.test(unitPath.replace(/\\/g, "/"));
}

/**
 * The ASP.NET web projects that get a publish step. It uses cdasSelfTestSkip (the rule that keeps fixtures out of restore, build and test), so a
 * project is published only if it was restored. Fixture web projects are returned in their own list and are never counted as published.
 * If the filter itself fails, nothing is published and filter_error says why; the caller must put that in the report.
 */
export function publishableWebProjects(allPaths: readonly string[], read: (path: string) => string | null): { publish: string[]; excluded_fixtures: string[]; filter_error?: string } {
  const publish: string[] = [];
  const excludedFixtures: string[] = [];
  try {
    const skip = cdasSelfTestSkip(read);
    for (const p of allPaths) {
      if (!/\.csproj$/i.test(p) || !isLinuxWebProject(read(p) ?? "")) continue;
      if (skip?.(p)) excludedFixtures.push(p); else publish.push(p);
    }
  } catch (e) {
    logSwallowed("environment_execution.publish_filter_failed", e);
    return { publish: [], excluded_fixtures: [], filter_error: (e as Error).message };
  }
  return { publish, excluded_fixtures: excludedFixtures };
}

export function planCommands(
  resolution: EnvResolution,
  action: EnvironmentAction,
  boundPaths?: readonly string[],
  read?: (path: string) => string | null,
  packageEvidence?: ReadonlyMap<string, import("@cdas/runner").DedeNpmPackageEvidence>,
  selectedCmakePreset?: string,
): { commands: Stage15Command[]; reasons: string[]; configuration_blockers?: string[]; notes?: string[]; not_tested?: NotTestedProject[]; harness?: TestHarnessMetadata; harnesses?: TestHarnessMetadata[] } {
  if (resolution.units.length === 0) return { commands: [], reasons: ["Stage 15a supplied no ecosystem units"] };
  if (action === "test" && ["node", "python"].some(ecosystem => resolution.units.filter(u => u.ecosystem === ecosystem).length > 1)) {
    const roots = resolution.units.map(unit => ({ unit, dir: unit.id.slice(unit.id.indexOf(":") + 1).replace(/[^/]+$/, "") }));
    const planned = roots.map(({ unit, dir }) => {
      const paths = boundPaths?.filter(path => path.startsWith(dir) && !roots.some(other => other.unit.id !== unit.id && other.unit.ecosystem === unit.ecosystem && other.dir.length > dir.length && path.startsWith(other.dir)));
      return { unit, part: planCommands({ ...resolution, units: [unit] }, action, paths, read, packageEvidence, selectedCmakePreset) };
    });
    const parts = planned.map(({ unit, part }) => {
      const distinct = planned.filter(p => p.unit.ecosystem === unit.ecosystem && (p.part.harnesses?.length || p.part.harness)).length > 1;
      const harnesses = (part.harnesses ?? (part.harness ? [part.harness] : [])).map(h => ({ ...h, harness_path: distinct ? h.harness_path.replace(/\.(py|cjs)$/, `-${sha256Hex(unit.id).slice(0, 16)}.$1`) : h.harness_path }));
      const original = part.harnesses ?? (part.harness ? [part.harness] : []);
      const names = new Map(original.map((h, i) => [h.harness_path, harnesses[i]!.harness_path]));
      return { ...part, harness: harnesses[0], harnesses, commands: part.commands.map(command => ({ ...command, args: command.args.map(arg => names.get(arg) ?? arg), text: [...[command.executable], ...command.args.map(arg => names.get(arg) ?? arg)].join(" ") })) };
    });
    const harnesses = parts.flatMap(p => p.harnesses);
    return { commands: parts.flatMap(p => p.commands), reasons: parts.flatMap(p => p.reasons), configuration_blockers: parts.flatMap(p => p.configuration_blockers ?? []), notes: parts.flatMap(p => p.notes ?? []), not_tested: parts.flatMap(p => p.not_tested ?? []), ...(harnesses[0] ? { harness: harnesses[0], harnesses } : {}) };
  }
  const allCommands: Stage15Command[] = [];
  const reasons: string[] = [];
  const configurationBlockers: string[] = [];
  const notes: string[] = [];
  const notTested: NotTestedProject[] = [];
  const skipUnit = cdasSelfTestSkip(read);
  const skippedFixtures: string[] = [];
  for (const unit of resolution.units) {
    if (skipUnit?.(unit.id.slice(unit.id.indexOf(":") + 1))) { skippedFixtures.push(unit.id); continue; }
    if (unit.ecosystem === "dotnet" && read) {
      const csproj = unit.id.slice(unit.id.indexOf(":") + 1);
      const text = /\.csproj$/i.test(csproj) ? read(csproj) : null;
      const vs = text === null ? [] : detectVsOnlyReference(text);
      if (vs.length > 0) {
        notTested.push({
          project: csproj, code: "NOT_TESTED.VS_UNAVAILABLE",
          reason: `${csproj} references ${vs.join(", ")}, a Visual Studio C++ project. Building it needs MSVC (Microsoft.Cpp.props), which is not in the image, so the build was not attempted.`,
          instead: "CDAS never installs MSVC (it needs a paid licence), so this build is not tested. Instead the C++ files get a syntax-only Stage 5B review (see static_review in this answer). A clang syntax check of the .cpp files needs a C++ image, and this .NET image has no clang, so that is also NOT TESTED here. Run this build on a machine with Visual Studio C++ tools to test it.",
        });
        continue;
      }
    }
    if (unit.dependencies.status === "DEDE_INTEGRITY_REQUIRED" && unit.ecosystem !== "cmake" && !packageEvidence?.has(unit.id.slice(unit.id.indexOf(":") + 1))) {
      reasons.push(`${unit.id}: DEDE has not exported resolved package identities with artifact SHA hashes; the affected build route is unavailable and source review continues`);
      continue;
    }
    if (unit.ecosystem === "cmake" && read) {
      const preset = cmakePreset(unit.id.slice("cmake:".length), read, selectedCmakePreset);
      if (preset.status === "unsupported" || preset.status === "ambiguous") { configurationBlockers.push(`${unit.id}: ${preset.reason}`); continue; }
      if (preset.status === "available") {
        const add = (executable: string, args: string[], purpose: Stage15CommandScope["purpose"], cwd = ".") => {
          allCommands.push(scopeStage15Command({ executable, args, text: `${executable} ${args.join(" ")}`, presetSource: preset.path }, [unit], purpose, cwd));
        };
        add("cmake", ["-S", preset.dir, "-B", preset.binary, "--preset", preset.configure], "prepare");
        add("cmake", preset.build ? ["--build", "--preset", preset.build] : ["--build", preset.binary], "build", preset.build ? preset.dir : ".");
        if (action === "test" && (preset.test || unit.commands.test.length)) {
          add("ctest", preset.test ? ["--preset", preset.test] : ["--test-dir", preset.binary, "--output-on-failure"], "test", preset.test ? preset.dir : ".");
        }
        continue;
      }
    }
    // .NET, CMake and Make projects have no harness, so one with no tests is still built: a build is a real check, and the result says no tests exist.
    const buildOnly = action === "test" && unit.commands.test.length === 0 && unit.commands.build.length > 0 && (unit.ecosystem === "dotnet" || unit.ecosystem === "cmake" || unit.ecosystem === "make");
    if (buildOnly) notes.push(`${unit.id} has no test project, so only its build was run.`);
    const raw = action === "build" || buildOnly ? unit.commands.build : [...unit.commands.build, ...unit.commands.test];
    if (action === "test" && unit.commands.test.length === 0 && !buildOnly) {
      if (resolution.units.length === 1) reasons.push(`${unit.id}: no test command was discovered`);
      continue;
    }
    if (raw.length === 0) {
      if (resolution.units.length === 1) reasons.push(`${unit.id}: no ${action} command was discovered`);
      continue;
    }
    const parsedList = raw.map(parseStage15Command);
    if (parsedList.some((command) => command === null)) {
      reasons.push(`${unit.id}: the resolver emitted a command outside the Stage 15 execution allowlist`);
      continue;
    }
    const unitPath = unit.id.slice(unit.id.indexOf(":") + 1);
    const unitDir = unitPath && dirname(unitPath) !== "." ? dirname(unitPath) : "";
    const commandStart = allCommands.length;
    for (const cmd of parsedList as Stage15Command[]) {
      if (unitDir && unit.ecosystem === "cmake") {
        const buildDir = posix.join(unitDir.replace(/\\/g, "/"), "build");
        const args = cmd.args[0] === "-S" ? ["-S", unitDir, "-B", buildDir] :
          [cmd.args[0]!, buildDir, ...cmd.args.slice(2)];
        allCommands.push({ executable: cmd.executable, args, text: `${cmd.executable} ${args.join(" ")}` });
      } else if (unitDir && unit.ecosystem === "make") {
        const args = ["-C", unitDir.replace(/\\/g, "/"), ...cmd.args];
        allCommands.push({ executable: cmd.executable, args, text: `${cmd.executable} ${args.join(" ")}` });
      } else if (!unitDir && cmd.executable !== "dotnet") {
        allCommands.push(cmd);
      } else if (cmd.executable === "npm") {
        allCommands.push({ executable: "npm", args: ["--prefix", unitDir, ...cmd.args], text: `npm --prefix ${unitDir} ${cmd.args.join(" ")}` });
      } else if (cmd.executable === "dotnet") {
        // cdas self-test only: build the Roslyn helper where the tests look for it (tools/cdas-roslyn/bin, as scripts/build-roslyn.mjs does), not in bin/Debug/net8.0.
        const helperOut = skipUnit !== undefined && cmd.args[0] === "build" && unitPath === "tools/cdas-roslyn/CdasRoslyn.csproj" ? ["-c", "Release", "-o", "tools/cdas-roslyn/bin"] : [];
        const dargs = [cmd.args[0]!, unitPath, ...helperOut, ...cmd.args.slice(1)];
        allCommands.push({ executable: "dotnet", args: dargs, text: `dotnet ${dargs.join(" ")}` });
      } else {
        allCommands.push(cmd);
      }
    }
    for (let i = commandStart; i < allCommands.length; i++) {
      const command = allCommands[i]!;
      const isTest = !buildOnly && unit.commands.test.includes(raw[i - commandStart]!);
      const isConfigure = unit.ecosystem === "cmake" && command.executable === "cmake" && command.args[0] === "-S";
      allCommands[i] = scopeStage15Command(command, [unit], isConfigure ? "prepare" : isTest ? "test" : "build");
      // pytest resolves relative imports/configuration from its actual project directory.
      if (unit.ecosystem === "python" && unitDir) allCommands[i]!.scope!.cwd = unitDir.replace(/\\/g, "/");
    }
  }
  if (skippedFixtures.length > 0) notes.push(`No build or test command was planned for ${skippedFixtures.length} project(s) under fixtures/ (${skippedFixtures.slice(0, 5).join(", ")}${skippedFixtures.length > 5 ? ", ..." : ""}): they are deliberately unbuildable test inputs of this repository. The files are still in the workspace for the tests that read them.`);
  if (action === "test" && boundPaths) {
    const nodeHarness = planTestHarness(resolution, boundPaths, "node", read);
    const pyHarness = planTestHarness(resolution, boundPaths, "python");
    const nodeUnits = nodeHarness ? resolution.units.filter((u) => u.ecosystem === "node" && u.commands.test.length === 0) : [];
    const pyUnits = pyHarness ? resolution.units.filter((u) => u.ecosystem === "python" && u.commands.test.length === 0) : [];

    if (nodeHarness || pyHarness) {
      const existingCmdTexts = new Set(allCommands.map((c) => c.text));
      for (const u of nodeUnits) {
        const uPath = u.id.slice(u.id.indexOf(":") + 1);
        const uDir = uPath && dirname(uPath) !== "." ? dirname(uPath) : "";
        for (const rawCmd of u.commands.build) {
          const cmd = parseStage15Command(rawCmd);
          if (!cmd) continue;
          const stageCmd: Stage15Command = !uDir
            ? cmd
            : cmd.executable === "npm"
              ? { executable: "npm", args: ["--prefix", uDir, ...cmd.args], text: `npm --prefix ${uDir} ${cmd.args.join(" ")}` }
              : cmd;
          if (!existingCmdTexts.has(stageCmd.text)) {
            existingCmdTexts.add(stageCmd.text);
            allCommands.push(scopeStage15Command(stageCmd, [u], "build"));
          }
        }
      }
      for (const u of pyUnits) {
        for (const rawCmd of u.commands.build) {
          const cmd = parseStage15Command(rawCmd);
          if (cmd && !existingCmdTexts.has(cmd.text)) {
            existingCmdTexts.add(cmd.text);
            allCommands.push(scopeStage15Command(cmd, [u], "build"));
          }
        }
      }

      if (nodeHarness) {
        allCommands.push(scopeStage15Command(parseStage15Command("node .cdas-test-harness.cjs")!, nodeUnits, "test"));
      }
      if (pyHarness) {
        allCommands.push(scopeStage15Command(parseStage15Command("python3 .cdas-test-harness.py")!, pyUnits, "test"));
      }

      const harness = (nodeHarness ?? pyHarness)!;
      const harnesses = [nodeHarness, pyHarness].filter((h): h is TestHarnessMetadata => h !== null);
      return { commands: allCommands, reasons: [], configuration_blockers: configurationBlockers, ...(notes.length ? { notes } : {}), ...(notTested.length ? { not_tested: notTested } : {}), harness, harnesses };
    }
  }
  const ntField = notTested.length ? { not_tested: notTested } : {};
  const ntReasons = notTested.map((n) => `${n.code}: ${n.reason}`);
  if (configurationBlockers.length) return { commands: allCommands, reasons, configuration_blockers: configurationBlockers, ...(notes.length ? { notes } : {}), ...ntField };
  if (reasons.length > 0 && allCommands.length === 0) return { commands: [], reasons: [...reasons, ...ntReasons], ...ntField };
  if (allCommands.length === 0) return { commands: [], reasons: notTested.length ? ntReasons : [`no ${action} command was discovered across ${resolution.units.length} unit(s)`], ...ntField };
  return { commands: allCommands, reasons: [], ...(notes.length ? { notes } : {}), ...(notTested.length ? { not_tested: notTested } : {}) };
}

/**
 * npm workspaces: the lock lists each member as a "link" entry (node_modules/@scope/name -> packages/name). Those are the project's own source, so no
 * tarball is fetched for them, but the project's compiler and tests still resolve `@scope/name` through node_modules. This puts the same relative
 * symbolic links `npm ci` would make into the staged workspace. Only links the lock itself declares are created; a target that is outside the
 * workspace, missing, absolute or not a folder is refused and logged, never guessed at.
 */
export function stageWorkspaceLinks(workspaceDir: string, lockIdentity: string): number {
  if (typeof workspaceDir !== "string" || workspaceDir === "" || typeof lockIdentity !== "string" || lockIdentity === "") return 0;
  const lockDir = dirname(lockIdentity);
  const base = lockDir === "." ? workspaceDir : join(workspaceDir, lockDir);
  let lock: unknown;
  try { lock = readJsonBounded(join(workspaceDir, lockIdentity)); } catch (e) { logSwallowed("environment_execution.workspace_links_lock_unreadable", e, { lock: lockIdentity }, "WARN"); return 0; }
  const entries = (lock as { packages?: unknown } | null)?.packages;
  if (typeof entries !== "object" || entries === null || Array.isArray(entries)) return 0;
  let made = 0;
  for (const [path, value] of Object.entries(entries as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const v = value as { link?: unknown; resolved?: unknown } | null;
    if (typeof v !== "object" || v === null || v.link !== true) continue;
    const reject = (why: string): void => { logSwallowed("environment_execution.workspace_link_refused", new Error(why), { entry: path }, "WARN"); };
    if (!/^node_modules\/(?:@[A-Za-z0-9._-]+\/)?[A-Za-z0-9._-]+$/.test(path)) { reject("the link is not a plain node_modules/<name> entry"); continue; }
    if (typeof v.resolved !== "string" || v.resolved === "" || isAbsolute(v.resolved) || v.resolved.split(/[\\/]/).includes("..") || v.resolved.includes("node_modules")) { reject("its target is not a relative folder inside the project"); continue; }
    const from = join(base, ...path.split("/"));
    const to = join(base, ...v.resolved.split("/"));
    let isDir = false;
    try { isDir = statSync(to).isDirectory(); } catch (e) { logSwallowed("environment_execution.workspace_link_target_missing", e, { entry: path, target: v.resolved }, "WARN"); }
    if (!isDir) { reject(`its target '${v.resolved}' is not a folder in the workspace`); continue; }
    try {
      let existing = false;
      try { existing = lstatSync(from) !== undefined; } catch { /* nothing there yet: the normal case */ }
      if (existing) continue;
      mkdirSync(dirname(from), { recursive: true });
      symlinkSync(relative(dirname(from), to), from, "dir");
      made++;
    } catch (e) { logSwallowed("environment_execution.workspace_link_failed", e, { entry: path }, "WARN"); }
  }
  return made;
}

/** Stages verified npm tarballs from `envDir/packages/npm/<sha512>.tgz` into `workspaceDir` without running lifecycle scripts. */
export function stageOfflineNpmPackages(workspaceDir: string, envDir: string, recipe: EnvRecipeV1): void {
  for (const profile of recipe.ecosystems) {
    if (profile.name !== "node") continue;
    for (const lock of profile.packageSets) {
      const lockDir = dirname(lock.projectIdentity);
      const lockBase = lockDir === "." ? workspaceDir : join(workspaceDir, ...lockDir.split("/"));
      for (const pkg of lock.packages) {
        const tarball = join(envDir, "packages", "npm", `${pkg.sha512}.tgz`);
        if (!existsSync(tarball)) continue;
        const tarballBytes = readFileSync(tarball);
        // One copy per lock location: a package that exists in several versions lives at several paths, and each version must stay in its own folder. Recipes without paths use the top-level folder.
        for (const lockPath of pkg.paths ?? [`node_modules/${pkg.name}`]) {
        const segments = lockPath.split("/");
        const baseNodeModules = join(lockBase, ...segments.slice(0, segments.lastIndexOf("node_modules") + 1));
        const targetDir = join(lockBase, ...segments);
        mkdirSync(targetDir, { recursive: true });
        // The tarball goes in on stdin and tar runs inside the target folder, so no "E:\..." path reaches tar. A GNU tar earlier on PATH (Git for Windows) reads "E:" as a remote host.
        const untar = checkedSpawnSync("environment_execution.untar", `unpacking the verified npm package ${pkg.name} at ${lockPath}`, "tar", ["-xzf", "-", "--strip-components=1"], { input: tarballBytes, cwd: targetDir });
        if (!untar.ok) throw new Error(untar.explanation);
        try {
          const pkgJsonPath = join(targetDir, "package.json");
          if (existsSync(pkgJsonPath)) {
            const pkgJson = readJsonBounded(pkgJsonPath) as { bin?: unknown };
            const bins: Record<string, string> = {};
            if (typeof pkgJson.bin === "string" && pkgJson.bin.trim() !== "") {
              bins[pkg.name.split("/").pop()!] = pkgJson.bin.trim();
            } else if (pkgJson.bin && typeof pkgJson.bin === "object" && !Array.isArray(pkgJson.bin)) {
              for (const [k, v] of Object.entries(pkgJson.bin as Record<string, unknown>)) {
                if (typeof v === "string" && v.trim() !== "") bins[k] = v.trim();
              }
            }
            const binDir = join(baseNodeModules, ".bin");
            for (const [binName, relTarget] of Object.entries(bins)) {
              if (!/^[A-Za-z0-9._-]+$/.test(binName)) continue;
              mkdirSync(binDir, { recursive: true });
              const cleanRel = relTarget.replace(/^\.\//, "");
              const wrapperPath = join(binDir, binName);
              const script = `#!/bin/sh\nexec node "$(dirname "$0")/../${posix.join(pkg.name, cleanRel)}" "$@"\n`;
              writeFileSync(wrapperPath, script, { mode: 0o755 });
              try { chmodSync(wrapperPath, 0o755); } catch (e) { logSwallowed("environment_execution.stage_offline_npm_packages_failed", e); /* Windows host chmod best-effort */ }
            }
          }
        } catch (e) { logSwallowed("environment_execution.stage_offline_npm_packages_failed_2", e); /* ignore malformed package.json bin metadata */ }
        }
      }
      stageWorkspaceLinks(workspaceDir, lock.projectIdentity);
    }
  }
}

/** Stages verified NuGet `.nupkg` archives into `workspaceDir/.nuget/feed/<id>.<version>.nupkg` for offline restore. */
export function stageOfflineNugetPackages(workspaceDir: string, envDir: string, recipe: EnvRecipeV1): void {
  const feedDir = join(workspaceDir, ".nuget", "feed");
  for (const profile of recipe.ecosystems) {
    if (profile.name !== "dotnet") continue;
    for (const lock of profile.packageSets) {
      for (const pkg of lock.packages) {
        const nupkg = join(envDir, "packages", "nuget", `${pkg.sha512}.nupkg`);
        if (!existsSync(nupkg)) continue;
        guardedMkdir("environment_execution.feed_mkdir", feedDir);
        guardedCopyFile("environment_execution.feed_copy", nupkg, join(feedDir, `${pkg.name.toLowerCase()}.${pkg.version.toLowerCase()}.nupkg`));
      }
    }
  }
}

/** Only ecosystems with a complete offline dependency preparation path may reach project commands. */
export function environmentDependencyInstallBlockers(recipe: EnvRecipeV1): string[] {
  return recipe.ecosystems.flatMap((profile) => {
    if (profile.name === "node" || profile.name === "dotnet" || profile.name === "cpp" || profile.name === "python" && profile.packageSets.every(l => l.manager === "pip@wheel-lock-v1" && l.packages.every(p => "sha256" in p))) return [];
    return profile.packageSets.filter((lock) => lock.packages.length > 0).map((lock) => `${profile.name}:${lock.projectIdentity} is locked but its offline installation layer is not implemented`);
  });
}

function workspaceParent(cacheRoot: string, scratchDir?: string): string {
  const parent = scratchDir ?? join(realpathSync(cacheRoot), "workspaces");
  if (!existsSync(parent)) {
    mkdirSync(parent, { recursive: true });
  }
  return realpathSync(parent);
}

function sameOrInside(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${process.platform === "win32" ? "\\" : "/"}`) && !isAbsolute(rel));
}

/** The CDAS cache root (shared resolver). A relative CDAS_CACHE_ROOT is logged, never silently used. */
function resolveCacheRootLogged(): string {
  const root = currentDedeReview()?.storage ?? resolveCacheRoot();
  if (cacheRootRejected()) logEvent("env.cache_root", { source: "default", reason: "CDAS_CACHE_ROOT is set but is not an absolute path", configured: process.env.CDAS_CACHE_ROOT, root }, "WARN");
  return root;
}

/** Files that may hold tokens or passwords; they are never copied into any container workspace (Stage 10.9 safety floor). */
export function isCredentialFile(path: string): boolean {
  const base = (path.split(/[\\/]/).pop() ?? "").toLowerCase();
  return base === ".npmrc" || base === "nuget.config" || base === "pip.conf" || base === ".pypirc" || base === ".env" || base.startsWith(".env.");
}

/** An ASP.NET project (Web SDK) that can run in the Linux sandbox (no Windows-only target framework). */
export function isLinuxWebProject(csproj: string): boolean {
  if (!/<Project\s[^>]*Sdk\s*=\s*"Microsoft\.NET\.Sdk\.Web"/i.test(csproj)) return false;
  const tfms = [...csproj.matchAll(/<TargetFrameworks?>([^<]+)</gi)].flatMap((m) => m[1]!.split(";").map((t) => t.trim()).filter(Boolean));
  return tfms.length === 0 || tfms.some((t) => !/-windows/i.test(t));
}

interface BuiltApp { project: string; name: string; dll: string; dir: string }
export const BUILT_APPS_SCHEMA = "cdas.built_apps.v1";
/** What cdas_build published for one binding: the environment it was built in (to start it in the same image) and each app folder. */
export interface BuiltAppsRecord {
  schema: typeof BUILT_APPS_SCHEMA;
  binding_hash: string;
  recipe: EnvRecipeV1;
  recipe_hash: string;
  image_digest: string;
  apps: { project: string; name: string; dll: string; dir: string }[];
}

/** Copies the published apps into `<cache>/built-apps/<binding>/` (never into the repository) and records them. */
function saveBuiltApps(cacheRoot: string, bindingDigest: string, recipe: EnvRecipeV1, recipeHash: string, imageDigest: string, apps: BuiltApp[]): void {
  const dir = join(cacheRoot, "built-apps", bindingDigest);
  const record = loadBuiltApps(cacheRoot, bindingDigest);
  const kept = (record?.recipe_hash === recipeHash ? record.apps : []).filter((a) => !apps.some((n) => n.name === a.name));
  const saved = apps.map((a) => {
    const to = join(dir, a.name);
    rmSync(to, { recursive: true, force: true });
    guardedMkdir("environment_execution.built_apps_mkdir", dir);
    guardedCopyDir("environment_execution.built_apps_copy", a.dir, to);
    return { ...a, dir: to };
  });
  const next: BuiltAppsRecord = { schema: BUILT_APPS_SCHEMA, binding_hash: bindingDigest, recipe, recipe_hash: recipeHash, image_digest: imageDigest, apps: [...kept, ...saved] };
  guardedWriteFile("environment_execution.built_apps_record", join(dir, "record.json"), canonicalJson(next));
}

export function loadBuiltApps(cacheRoot: string | undefined, bindingDigest: string): BuiltAppsRecord | null {
  if (!cacheRoot || !isAbsolute(cacheRoot)) return null;
  try {
    const r = readJsonBounded(join(cacheRoot, "built-apps", bindingDigest, "record.json")) as BuiltAppsRecord;
    return r.schema === BUILT_APPS_SCHEMA && r.binding_hash === bindingDigest ? r : null;
  } catch (e) { logSwallowed("environment_execution.load_built_apps_failed", e, {}, "INFO"); return null; }
}

export const SOURCE_CODE_EXTENSIONS: ReadonlySet<string> = new Set([
  ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py", ".pyi", ".pyw", ".cs", ".fs", ".vb",
  ".c", ".cpp", ".cc", ".cxx", ".c++", ".h", ".hpp", ".hxx", ".hh", ".h++", ".java", ".kt", ".kts", ".go", ".rs",
  ".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd",
]);

/** Build/cache first, return exact Stage 15c identity, and run commands only after the user approves that cache. */
function countBy(values: string[]): string {
  const m = new Map<string, number>();
  for (const v of values) m.set(v, (m.get(v) ?? 0) + 1);
  return [...m.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, n]) => `${k}:${n}`).join(",");
}

function logResolution(event: string, resolution: EnvResolution): void {
  logEvent(event, {
    units: resolution.units.length, by_ecosystem: countBy(resolution.units.map((u) => u.ecosystem)),
    dependencies: countBy(resolution.units.map((u) => u.dependencies.status)), unit_status: countBy(resolution.units.map((u) => u.status)),
  });
}

function logCommand(text: string, run: { outcome: string; exit_code: number | null; stderr: string; stdout?: string; reasons: string[] }, startedAtIso: string): void {
  const ok = run.outcome === "EXITED" && run.exit_code === 0;
  const ms = Date.parse(systemClock.nowIso()) - Date.parse(startedAtIso);
  let diagnosticsFile: string | undefined;
  try {
    const dir = join(resolveCacheRoot(), "docker-diagnostics");
    mkdirSync(dir, { recursive: true });
    diagnosticsFile = join(dir, `container-command-${systemClock.nowIso().replace(/[:.]/g, "-")}-${randomUUID()}.json`);
    writeFileSync(diagnosticsFile, `${JSON.stringify({ at: systemClock.nowIso(), command: text, outcome: run.outcome, exit_code: run.exit_code, elapsed_ms: ms, reasons: run.reasons, output_bytes: (run.stdout ?? "").length + run.stderr.length, stdout: run.stdout ?? "", stderr: run.stderr }, null, 2)}\n`, "utf8");
  } catch (e) { logSwallowed("environment_execution.command_diagnostics_failed", e, { command: text, outcome: run.outcome }, "WARN"); }
  logEvent("env.command", { command: text, outcome: run.outcome, exit_code: run.exit_code, ms, diagnostics_file: diagnosticsFile, output_captured: diagnosticsFile !== undefined, ...(ok ? {} : { reasons: run.reasons.join("; ") || undefined, stderr_tail: run.stderr.slice(-400) || undefined, stdout_tail: (run.stdout ?? "").slice(-600) || undefined }) }, ok ? "INFO" : "WARN");
}

/**
 * A project that mixes ecosystems (for example .NET plus a web front end) is built one ecosystem at a time, each in its own image,
 * and the results are put together. A part that cannot run (for example it still needs your approval) is named in a note.
 */
export async function environmentExecutionTool(action: EnvironmentAction, args: EnvironmentExecutionArgs): Promise<{ ok: boolean; text: string }> {
  if (!isAbsolute(args.root)) return { ok: false, text: canonicalJson({ schema: "cdas.environment_execution_result.v1", action, status: "BLOCKED", reasons: ["INVALID_ARGUMENT: root must be an absolute path"] }) };
  if (!existsSync(args.root)) return { ok: false, text: canonicalJson({ schema: "cdas.environment_execution_result.v1", action, status: "BLOCKED", reasons: ["INVALID_ARGUMENT: repository root does not exist"] }) };
  try { requireStage0Dede(args.root); if (!currentDedeReview()) throw new Error("Current authorized DEDE review is unavailable"); }
  catch (e) { return { ok: false, text: canonicalJson({ status: "NEEDS_SPECIFICATION", reasons: [`STAGE0_DEDE_EXPORT_UNAVAILABLE: ${e instanceof Error ? e.message : String(e)}`] }) }; }
  const response = await environmentExecutionWithCleanup(action, args);
  if (!currentDedeReview()) return { ok: false, text: canonicalJson({ status: "EXECUTION_FAILED", reasons: ["Current authorized DEDE review was lost during execution"] }) };
  const parsed = JSON.parse(response.text) as EnvironmentExecutionResult;
  const indexRun = async (value: EnvironmentExecutionResult) => {
    try {
      const parts = value.environment_parts ?? [{ group: args.ecosystem ?? "review-worker", status: value.status, reason: value.reasons.join("; "), ...(value.image_progress ? { image_progress: value.image_progress } : {}), ...value.environment_specification }];
      const manifest = await publishRunManifest(parts);
      currentDedeReview()!.runManifest = manifest;
      // Open discovery requirements remain visible in the manifest and affect
      // review completeness, but do not rewrite a successful, measured command
      // into an execution failure. Execution and discovery coverage are distinct.
      return { ok: response.ok && manifest.executionComplete, text: canonicalJson({ ...value, environment_parts: parts, run_manifest: manifest, ...(!manifest.executionComplete && value.status === "EXECUTED" ? { status: "EXECUTION_FAILED", reasons: [...value.reasons, "Required run evidence or execution is incomplete"] } : {}) }) };
    } catch (error) {
      logSwallowed("environment_execution.run_manifest_failed", error, {}, "ERROR");
      return { ok: false, text: canonicalJson({ ...value, ...(value.status === "EXECUTED" ? { status: "EXECUTION_FAILED" } : {}), run_manifest_error: "Run evidence validation failed; inspect review diagnostics", reasons: [...value.reasons, "Complete run evidence could not be validated"] }) };
    }
  };
  if (parsed.environment_specification || parsed.status === "EXECUTED" || parsed.status === "EXECUTION_FAILED") return indexRun(parsed);
  try {
    const review = currentDedeReview()!;
    const selections = args.toolchainSelections ?? (args.toolchainManager ?? reviewToolchainManager()).selections();
    const published = await publishStoppedDede({ root: args.root, deny: args.deny ?? [], action, selections, overlays: {}, status: parsed.status, reasons: parsed.reasons, cmakePreset: args.cmakePreset,
      provenance: { ...dedeExecutionRequest(args, selections, review.profile), requestedImage: null } });
    return published ? indexRun({ ...parsed, environment_specification: { initial: published.path, final: published.path } }) : indexRun(parsed);
  } catch (error) {
    logSwallowed("environment_execution.partial_environment_export_failed", error, {}, "WARN");
    return { ...response, text: canonicalJson({ ...parsed, environment_specification_error: "Partial environment publication failed; inspect the review-scoped diagnostics" }) };
  }
}

async function environmentExecutionWithCleanup(action: EnvironmentAction, args: EnvironmentExecutionArgs): Promise<{ ok: boolean; text: string }> {
  const budget = args.runBudgetMs ?? runBudgetMs(process.env.CDAS_RUN_BUDGET_MS);
  const deadline = args.deadlineMs ?? Date.parse(systemClock.nowIso()) + budget;
  args = { ...args, deadlineMs: deadline };
  const manager = args.toolchainManager ?? reviewToolchainManager();
  if (args.automaticToolchainUpdates && !args.toolchainSelections) {
    for (const id of Object.keys(manager.selections())) {
      const updated = await manager.update(id, true);
      if (!updated.ok) return { ok: false, text: canonicalJson(result(action, "BLOCKED", [`${updated.error.code}: ${updated.error.message}`])) };
    }
  }
  args = { ...args, toolchainManager: manager, toolchainSelections: args.toolchainSelections ?? manager.selections() };
  if (args.ecosystem !== undefined) return environmentExecutionOnce(action, args);
  const leftOut: EnvironmentFallbackGroup[] = [];
  const first = await environmentExecutionOnce(action, { ...args, leftOutSink: leftOut, deadlineMs: deadline });
  if (leftOut.length === 0) return first;
  let merged: EnvironmentExecutionResult;
  try { merged = JSON.parse(first.text) as EnvironmentExecutionResult; } catch (e) {
    logSwallowed("environment_execution.first_result_unreadable", e, {}, "ERROR"); // the parts left out cannot be added; the first result is still returned as it is
    return first;
  }
  if (args.signal?.aborted) return first;
  const primaryReasons = merged.reasons;
  let ok = first.ok;
  const notes = [...(merged.dependency_notes ?? [])];
  const notRun: string[] = [];
  const parts: RunPart[] = [{ group: "primary", status: merged.status, reason: merged.reasons.join("; "), ...(merged.image_progress ? { image_progress: merged.image_progress } : {}), ...merged.environment_specification }];
  // Every requested later group remains in the denominator, even if it never starts.
  for (const group of leftOut) parts.push({ group: group.id, status: "DEFERRED", reason: "Group not yet attempted" });
  merged.environment_parts = parts;
  const skippedForTime: NotTestedProject[] = [];
  const approvals = merged.status === "AWAITING_APPROVAL" ? [...merged.reasons] : [];
  for (const [k, group] of leftOut.entries()) {
    const eco = group.id;
    if (merged.cleanup_unverified) {
      parts[k + 1]!.reason = "Earlier worker cleanup remains unverified";
      ok = false;
      continue;
    }
    if (args.signal?.aborted) {
      parts[k + 1]!.reason = "Request cancelled before group start";
      ok = false;
      continue;
    }
    // The ecosystems after this one keep their reserve; this one may use what is left before that.
    const ownDeadline = deadline - ECOSYSTEM_RESERVE_MS * (leftOut.length - k - 1);
    if (commandTimeout(MIN_COMMAND_MS, Date.parse(systemClock.nowIso()), ownDeadline) === null) {
      logEvent("env.not_tested", { project: eco, code: "NOT_TESTED.TIME_BUDGET", budget_ms: budget }, "WARN");
      skippedForTime.push(timeBudgetSkip(`the ${eco} part`, budget));
      parts[k + 1]!.reason = "Run time budget exhausted before group start";
      ok = false;
      continue;
    }
    const r = await environmentExecutionOnce(action, { ...args, ecosystem: group.ecosystem, unitIds: group.units, leftOutSink: undefined, deadlineMs: ownDeadline });
    let part: EnvironmentExecutionResult;
    try { part = JSON.parse(r.text) as EnvironmentExecutionResult; } catch (e) {
      logSwallowed("environment_execution.part_result_unreadable", e, { ecosystem: eco }, "ERROR");
      notRun.push(`${eco}: its result could not be read; its group remains deferred.`);
      parts[k + 1]!.reason = "Group result unreadable";
      ok = false;
      continue;
    }
    parts[k + 1] = { group: eco, status: part.status, reason: part.reasons.join("; "), ...(part.image_progress ? { image_progress: part.image_progress } : {}), ...part.environment_specification };
    if (part.status === "AWAITING_APPROVAL") approvals.push(...part.reasons);
    if (part.status !== "EXECUTED" && part.status !== "EXECUTION_FAILED") { notRun.push(`${eco}: ${part.status}. ${part.reasons.join(" ")}`.trim()); ok = false; }
    if (part.cleanup_unverified) merged.cleanup_unverified = true;
    merged.commands.push(...part.commands);
    if (part.cmake_configurations?.length) merged.cmake_configurations = [...(merged.cmake_configurations ?? []), ...part.cmake_configurations];
    merged.toolchains = [...(merged.toolchains ?? []), ...(part.toolchains ?? [])];
    if (part.not_tested?.length) merged.not_tested = [...(merged.not_tested ?? []), ...part.not_tested];
    if (part.tool_gaps?.length) merged.tool_gaps = [...new Set([...(merged.tool_gaps ?? []), ...part.tool_gaps])];
    notes.push(...(part.dependency_notes ?? []));
    merged.generated_locks = [...(merged.generated_locks ?? []), ...(part.generated_locks ?? [])];
    if (!merged.test_harness && part.test_harness) merged.test_harness = part.test_harness;
    if (part.status === "EXECUTION_FAILED") ok = false;
  }
  if (skippedForTime.length) {
    merged.not_tested = [...(merged.not_tested ?? []), ...skippedForTime];
    notes.push(...skippedForTime.map((n) => `${n.code}: ${n.reason} ${n.instead}`));
  }
  if (notRun.length) notes.push(`${LIMITED_PREFIX}these execution groups did not complete: ${notRun.join(" | ")}`);
  if (notRun.length || skippedForTime.length) ok = false;
  merged.status = approvals.length ? "AWAITING_APPROVAL" : ok ? "EXECUTED" : merged.commands.length ? "EXECUTION_FAILED" : merged.status;
  merged.reasons = ok ? [] : [...primaryReasons, ...notRun, ...skippedForTime.map(item => item.reason)];
  if (!ok && !merged.reasons.length) merged.reasons = ["One or more approved sandbox commands failed or did not complete."];
  const unique = [...new Set(notes)];
  if (unique.length) merged.dependency_notes = unique; else delete merged.dependency_notes;
  return { ok, text: canonicalJson(merged) };
}

/** Fallback chain for a C++ project that cannot be built (a .vcxproj needs MSVC, never installed): Stage 5B tree-sitter syntax analysis. Never throws; a failure is reported as NOT_TESTED. */
export async function cppStaticReview(root: string, deny: readonly string[] = []): Promise<NonNullable<EnvironmentExecutionResult["static_review"]>> {
  try {
    const intake = currentStage0()?.root === resolvePath(root) ? requireStage0Dede(root) : undefined;
    const scope = intake ? findingsScope(intake, deny) : { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...deny] };
    const { analysis, binding } = await runCppAnalysis(root, { scope, policy: cdasPolicy() });
    if (intake && !matchesFindingsBinding(intake, binding)) throw new Error("STALE_STAGE0_EXPORT: C++ review inputs changed after DEDE discovery");
    logEvent("env.static_review", { method: "stage5b", files: analysis.summary.files, parsed: analysis.summary.parsed, observations: analysis.summary.observations });
    return { method: "Stage 5B tree-sitter C++ syntax analysis (no compiler, nothing built or run)", summary: analysis.summary as unknown as Record<string, unknown>,
      observations: analysis.observations.slice(0, 50).map((o) => ({ kind: o.kind, api: o.api, path: o.location.path, line: o.location.line, detail: o.detail })),
      not_performed: analysis.gate.blockers.slice(0, 20) };
  } catch (error) {
    logSwallowed("environment_execution.static_review_cpp", error);
    return { method: "Stage 5B tree-sitter C++ syntax analysis", summary: {}, observations: [], not_performed: [`NOT_TESTED.STATIC_REVIEW_FAILED: ${errorText(error)}`] };
  }
}

async function environmentExecutionOnce(action: EnvironmentAction, args: EnvironmentExecutionArgs): Promise<{ ok: boolean; text: string }> {
  let passDeadline = args.deadlineMs;
  if (args.deadlineMs !== undefined) {
    const budgetSignal = AbortSignal.timeout(Math.max(1, args.deadlineMs - Date.parse(systemClock.nowIso())));
    args = { ...args, signal: args.signal ? AbortSignal.any([args.signal, budgetSignal]) : budgetSignal };
  }
  let followUpDirections: string[] | undefined;
  let stage0: Stage0Preflight | undefined;
  let dependencyNotes: string[] = [];
  let generatedLocks: NonNullable<EnvironmentExecutionResult["generated_locks"]> = [];
  let nativeItems: NativeItem[] = [];
  let nativeNotes: string[] = [];
  let reviewToolchains: ReviewToolchain[] = [];
  let imageProgress: ImageProgress = { decision: "BEFORE_CATALOG", unit_ids: [], base_reference: null, base_digest: null, recipe_hash: null, execution_digest: null, provisioning: null, reasons: [] };
  let containerBuildOutput: EnvironmentExecutionResult["container_build_output"];
  const blockedRaw = (status: EnvironmentExecutionResult["status"], message: string, binding?: string, recipe?: string, image?: string, testHarness?: TestHarnessMetadata) => ({ ok: false, text: canonicalJson({ ...result(action, status, [message], binding ?? null, recipe ?? null, image ?? null, followUpDirections, testHarness), image_progress: { ...imageProgress, reasons: [...imageProgress.reasons, message] }, ...(containerBuildOutput ? { container_build_output: containerBuildOutput } : {}), toolchains: reviewToolchains, ...(dependencyNotes.length || nativeNotes.length ? { dependency_notes: [...dependencyNotes, ...nativeNotes] } : {}), ...(nativeItems.length ? { native_dependencies: nativeItems } : {}), ...(generatedLocks.length ? { generated_locks: generatedLocks } : {}) }) });
  const blocked: typeof blockedRaw = (status, message, ...rest) => {
    logEvent("env.stop", { status, why: message, notes: dependencyNotes.length || undefined }, status === "BLOCKED" ? "WARN" : "INFO");
    logEvent("env.fallback.route_blocked", {
      action, status, reason: message, binding: rest[0] ?? null, recipe: rest[1] ?? null, image: rest[2] ?? null,
      dependency_notes: dependencyNotes, native_notes: nativeNotes, native_dependency_count: nativeItems.length,
      generated_lock_paths: generatedLocks.map(lock => lock.lockfile), selected_toolchains: args.toolchainSelections ?? {},
      remaining_source_routes: ["cdas_supply_chain_review", "cdas_inventory"],
    }, "DEBUG");
    return blockedRaw(status, message, ...rest);
  };
  const blockedBuildFallback = async (
    status: EnvironmentExecutionResult["status"], reason: string, bindingHashValue: string | null,
    sourceFiles: readonly { path: string }[], recipeHash?: string, notTested?: NotTestedProject[], testHarness?: TestHarnessMetadata,
  ): Promise<{ ok: boolean; text: string }> => {
    const intake = currentStage0();
    const cppApplicable = sourceFiles.some(file => (!intake || isFindingsPath(intake, file.path)) && /\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(file.path));
    const staticReview = cppApplicable ? await cppStaticReview(args.root, args.deny) : undefined;
    const plan: NonNullable<EnvironmentExecutionResult["fallback_plan"]> = [
      { route: "project-declared", outcome: "BLOCKED", reason },
      { route: "cdas-environment", outcome: "BLOCKED", reason },
      { route: "static-syntax", outcome: staticReview ? staticReview.not_performed.length ? "NOT_TESTED" : "COMPLETED" : "NOT_APPLICABLE",
        reason: staticReview ? staticReview.not_performed.join("; ") || "Stage 5B syntax analysis ran independently of the build route." : "No applicable in-process C++ syntax route was found." },
      { route: "not-tested", outcome: "NOT_TESTED", reason: "Build/test behavior was not exercised; resolve the primary blocker and rerun the requested operation." },
    ];
    logEvent("env.fallback.plan", { action, routes: plan }, "DEBUG");
    const response: EnvironmentExecutionResult = {
      ...result(action, status, [reason], bindingHashValue, recipeHash ?? null), image_progress: { ...imageProgress, reasons: [...imageProgress.reasons, reason] }, toolchains: reviewToolchains, fallback_plan: plan,
      ...(notTested?.length ? { not_tested: notTested } : {}),
      ...(testHarness ? { test_harness: testHarness } : {}),
      ...(staticReview ? { static_review: staticReview } : {}),
      ...(dependencyNotes.length || nativeNotes.length ? { dependency_notes: [...dependencyNotes, ...nativeNotes] } : {}),
      ...(nativeItems.length ? { native_dependencies: nativeItems } : {}),
      ...(generatedLocks.length ? { generated_locks: generatedLocks } : {}),
    };
    return { ok: status === "NOT_APPLICABLE", text: canonicalJson(response) };
  };
  const t0 = systemClock.nowIso();
  logEvent("env.start", { action, root: args.root, build_id: buildId(), dependency_source: args.dependencySource ?? "download_pinned", downloads: args.downloads ?? "ask_each_time", run_approval: args.runApproval ?? "ask_each_time", authorize: args.authorize === true });
  if (!isAbsolute(args.root) || !existsSync(args.root)) return blocked("BLOCKED", "root must be an existing absolute path");
  try {
    logEvent("stage0.start", { action, root: args.root, host_os: process.platform, architecture: process.arch, node: process.version, generated_files: false, repository_code_executed: false });
    const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...(args.deny ?? [])], tools: [REPO_INTEL_TOOL] };
    const intake = requireStage0Dede(args.root);
    logStage0DedeConsumption(intake, "stage15-execution", "project ownership, dependencies and command planning");
    const binding = captureInventoryBinding(args.root, { scope, policy: cdasPolicy() });
    const bindingDigest = bindingHash(binding);
    if (intake.dede!.inventory.binding !== bindingDigest) throw new Error("STALE_STAGE0_EXPORT: execution source binding differs from the Stage 0 DEDE export");
    const dedeProfile = intake.dede!;
    const languages: Record<string, number> = {};
    for (const project of dedeProfile.projects) for (const language of new Set(project.languages.map(item => item.value))) languages[language] = (languages[language] ?? 0) + 1;
    logEvent("env.inventory", { files: binding.files.length, binding: bindingDigest.slice(0, 12) });
    if (!binding.files.some((f) => SOURCE_CODE_EXTENSIONS.has(extname(f.path).toLowerCase()))) {
      return blocked("NOT_APPLICABLE", action === "test" ? "No codebase to test supplied" : "No codebase to build supplied", bindingDigest);
    }
    // The container copy leaves out earlier .NET build output (bin, obj), so a build starts clean. The review itself still reads those files.
    const prebuilt = new Set([...dotnetBuildOutputPaths(binding.files.map((f) => f.path)), ...nativeBuildOutput(binding.files.map((f) => f.path))]);
    const files = binding.files.filter((f) => {
      if (isCredentialFile(f.path) || prebuilt.has(f.path)) return false;
      try {
        return !lstatSync(join(args.root, ...f.path.split("/"))).isSymbolicLink();
      } catch {
        return true;
      }
    }).map((f) => ({ path: f.path, sha256: f.sha256 }));
    const reader = createReader(args.root, binding);
    // Explicitly declared .csproj build assets (e.g. <Content Include="Resources\tessdata\eng.traineddata" />)
    // whose extensions are outside the source-code allowlist are verified by SHA-256 and copied into the isolated workspace.
    const existingFileSet = new Set(files.map((f) => f.path));
    const projectAssets: Array<{ path: string; sha256: string }> = [];
    const seenAssets = new Set<string>();
    const MAX_DECLARED_ASSET_BYTES = 64 * 1024 * 1024;
    for (const relManifest of reader.files) {
      if (!/\.csproj$/i.test(relManifest)) continue;
      const xml = reader.read(relManifest);
      if (!xml) continue;
      const stripped = xml.replace(/<!--[\s\S]*?-->/g, "");
      const manifestDir = posix.dirname(relManifest);
      for (const m of stripped.matchAll(/<(?:Content|None|EmbeddedResource)\b([^>]*?)(?:\/>|>)/gi)) {
        const inc = /\bInclude\s*=\s*"([^"]+)"/i.exec(m[1] ?? "")?.[1];
        if (!inc) continue;
        for (const rawItem of inc.split(";")) {
          const item = rawItem.trim().replace(/\\/g, "/");
          if (!item || /[$*?]/.test(item) || item.startsWith("/") || /^[A-Za-z]:/.test(item) || item.split("/").includes("..")) continue;
          const relAsset = manifestDir === "." ? item : posix.join(manifestDir, item);
          if (existingFileSet.has(relAsset) || seenAssets.has(relAsset) || isCredentialFile(relAsset) || prebuilt.has(relAsset)) continue;
          const absAsset = join(args.root, ...relAsset.split("/"));
          try {
            const st = lstatSync(absAsset);
            if (!st.isFile() || st.isSymbolicLink() || st.size > MAX_DECLARED_ASSET_BYTES) continue;
            seenAssets.add(relAsset);
            projectAssets.push({ path: relAsset, sha256: sha256Hex(readFileSync(absAsset)) });
          } catch { /* missing asset will be diagnosed by the compiler inside the container */ }
        }
      }
    }
    // Stage 10.10: report native dependencies as notes. Reading only; the review never waits on this.
    try {
      logEvent("env.stage0_intake.consumed", { review_id: intake.review_id, source_binding_digest: bindingDigest, dede_export: intake.dede_export!.path, export_digest: intake.dede_export!.digest, environment_export: intake.dede_environment_export?.path, environment_digest: intake.dede_environment_export?.digest, projects: dedeProfile.projects.length, declared_facts: intake.declared_facts.length, declared_dependencies: intake.declared_facts.filter((f) => f.kind === "dependency").length, artifact: intake.artifact_path }, "DEBUG");
      const nat = detectNativeDependencies({ paths: reader.files, read: (p) => reader.read(p), listZip: (p) => listZipNames(join(args.root, p)) });
      nativeItems = nat.items;
      nativeNotes = nativeDependencyNotes(nat);
      logEvent("env.native", { items: nat.items.length, skipped_files: nat.skipped_files, by_ecosystem: countBy(nat.items.map((i) => i.ecosystem)) });
    } catch (e) { logSwallowed("environment_execution.optional_detection_failed", e); /* detection is a note, never a gate */ }
    // Stage 15 no longer imports CDAS-generated dependency locks from cache.
    // Only DEDE package identities and artifact hashes can populate installs.
    const dependencyOverlays: Record<string, string> = {};
    let allPaths = [...new Set([...reader.files, ...Object.keys(dependencyOverlays)])].sort();
    const readBound = (path: string): string | null => reader.has(path) ? reader.read(path) : (dependencyOverlays[path] ?? null);
    let sharedResolution = resolveReviewEnvironment(reader, dependencyOverlays, args.toolchainSelections, bindingDigest);
    let managed = { resolution: sharedResolution.resolution, records: sharedResolution.records };
    if (sharedResolution.exclusions.length) dependencyNotes.push(`${FIXTURES_NOTE_PREFIX}${sharedResolution.exclusions.length} project(s) under fixtures/ got no dependency download, build or test. The files stay in the workspace for the tests that read them.`);
    reviewToolchains = managed.records;
    let resolution = args.unitIds
      ? { ...managed.resolution, units: managed.resolution.units.filter(unit => args.unitIds!.includes(unit.id)) }
      : managed.resolution;
    if (args.unitIds && resolution.units.length !== args.unitIds.length) return blocked("BLOCKED", "A selected execution group no longer matches the bound resolution", bindingDigest);
    if (args.unitIds && managed.resolution.units.length > 1 && resolution.units.every(unit => unit.id.endsWith(":(inferred)"))) {
      imageProgress = { ...imageProgress, unit_ids: [...args.unitIds], parent_scope_identity: dedeProfile.inventory.scopeIdentity };
      return blocked("NEEDS_SPECIFICATION", "Project association or relationship requires resolution: source indicators in a mixed project need a declared project or test entry point before separate execution", bindingDigest);
    }
    logResolution("env.resolution", resolution);
    const stage0Requirements: Stage0Preflight["environment_requirements"] = resolution.units.map((u) => ({
      unit: u.id,
      ecosystem: u.ecosystem,
      status: u.status,
      dependencies: { status: u.dependencies.status, lockfiles: [...u.dependencies.lockfiles] },
      runtimes: u.components.map((c) => ({ name: c.name, version: c.version, status: c.status, decided_by: c.decided_by })),
      limitations: [...u.limitations],
    }));
    // Stage 0 checks only whether the Docker CLI is present on the MCP host. It deliberately starts no Docker process;
    // daemon readiness and image/mount/resource requirements are checked by the Stage 15 runner before use.
    const dockerCapability = detectDockerCapability(discoverDocker());
    const needsSpecification = resolution.units.length === 0 || resolution.units.some((u) => u.status === "NEEDS_SPECIFICATION" || u.status === "UNSUPPORTED" || u.status === "UNSUPPORTED_PLATFORM");
    const codeFiles = binding.files.filter((f) => SOURCE_CODE_EXTENSIONS.has(extname(f.path).toLowerCase()));
    stage0 = {
      schema: "cdas.stage0_preflight.v1",
      planned_at_stage: "STAGE_0_BEFORE_EXECUTION",
      status: codeFiles.length === 0 ? "NO_EXECUTABLE_UNITS" : needsSpecification ? "NEEDS_SPECIFICATION" : "READY",
      source_binding: {
        binding_hash: bindingDigest,
        files: binding.files.length,
        languages,
        projects: dedeProfile.projects.length,
      },
      discovery_evidence: stage0DiscoverySummary(intake),
      host: { os: process.platform, architecture: process.arch, node: process.version },
      docker: { state: dockerCapability.state, program: dockerCapability.program, reason: dockerCapability.reason, daemon_checked: false },
      environment_requirements: stage0Requirements,
      tasks: [
        { id: "validate-root-and-scope", depends_on: [], state: "COMPLETE", detail: "Absolute repository root and scoped source binding validated." },
        { id: "inventory-source-binding", depends_on: ["validate-root-and-scope"], state: "COMPLETE", detail: `${binding.files.length} bound files across ${Object.keys(languages).length} DEDE project language group(s); no repository code executed.` },
        { id: "resolve-environment", depends_on: ["inventory-source-binding"], state: "COMPLETE", detail: `${resolution.units.length} environment unit(s) resolved from the same working-tree binding (${bindingDigest.slice(0, 16)}).` },
        { id: "validate-external-workspace", depends_on: ["resolve-environment"], state: args.scratchDir === undefined ? "DEFERRED" : "READY", detail: args.scratchDir === undefined ? "The cache-derived workspace path is checked before creation by Stage 15." : "Configured workspace must be a real directory outside the reviewed repository." },
        { id: "check-docker-and-image-requirements", depends_on: ["resolve-environment"], state: "DEFERRED", detail: "Docker CLI " + dockerCapability.state.toLowerCase() + (dockerCapability.program ? " at " + dockerCapability.program : "") + "; daemon, image, OS, mount and resource checks are performed by Stage 15 before use." },
        { id: "build-environment", depends_on: ["validate-external-workspace", "check-docker-and-image-requirements"], state: "DEFERRED", detail: "No image build or dependency installation occurs in Stage 0." },
        { id: "execute-review-commands", depends_on: ["build-environment"], state: "DEFERRED", detail: "Runs only after Stage 15 authorization and sandbox gates." },
      ],
    };
    if (resolution.units.length === 0) {
      const reason = sharedResolution.exclusions.length > 0 ? "ALL_DISCOVERED_UNITS_EXCLUDED"
        : stage0.discovery_evidence?.empty_discovery_reason ?? "NO_RESOLVED_PROJECT_UNITS";
      return blocked("NEEDS_SPECIFICATION", String(reason), bindingDigest);
    }
    if (args.scratchDir !== undefined) {
      let workspaceProblem: string | undefined;
      try {
        if (!isAbsolute(args.scratchDir)) workspaceProblem = "configured temporary workspace path is not absolute";
        else if (!existsSync(args.scratchDir)) workspaceProblem = "configured temporary workspace directory does not exist";
        else {
          const workspaceStat = lstatSync(args.scratchDir);
          if (workspaceStat.isSymbolicLink() || !workspaceStat.isDirectory()) workspaceProblem = "configured temporary workspace must be a real directory, not a symlink or file";
          else if (sameOrInside(realpathSync(args.root), realpathSync(args.scratchDir))) workspaceProblem = "configured temporary workspace directory is inside the reviewed repository";
        }
      } catch (error) { workspaceProblem = "configured temporary workspace could not be validated: " + errorText(error); }
      const workspaceTask = stage0.tasks.find((t) => t.id === "validate-external-workspace");
      if (workspaceProblem) {
        stage0.status = "BLOCKED";
        if (workspaceTask) { workspaceTask.state = "COMPLETE"; workspaceTask.detail = "Failed: " + workspaceProblem + ". No Docker build, dependency installation or test command was started."; }
        logEvent("stage0.blocked", { action, reason: workspaceProblem, binding: bindingDigest.slice(0, 16) }, "WARN");
        return blocked("BLOCKED", workspaceProblem, bindingDigest);
      }
      if (workspaceTask) { workspaceTask.state = "COMPLETE"; workspaceTask.detail = "Configured temporary workspace is an existing real directory outside the reviewed repository."; }
    } else {
      const plannedWorkspace = resolvePath(resolveCacheRootLogged(), "workspaces");
      const workspaceTask = stage0.tasks.find((t) => t.id === "validate-external-workspace");
      if (sameOrInside(realpathSync(args.root), plannedWorkspace)) {
        const workspaceProblem = "cache-derived temporary workspace directory is inside the reviewed repository";
        stage0.status = "BLOCKED";
        if (workspaceTask) { workspaceTask.state = "COMPLETE"; workspaceTask.detail = "Failed: " + workspaceProblem + ". No Docker build, dependency installation or test command was started."; }
        logEvent("stage0.blocked", { action, reason: workspaceProblem, planned_workspace: plannedWorkspace, binding: bindingDigest.slice(0, 16) }, "WARN");
        return blocked("BLOCKED", workspaceProblem, bindingDigest);
      }
      if (workspaceTask) { workspaceTask.state = "COMPLETE"; workspaceTask.detail = "Resolved cache-derived workspace path is outside the reviewed repository; Stage 15 validates and creates it before use."; }
    }
    logEvent("stage0.complete", { action, status: stage0.status, binding: bindingDigest.slice(0, 16), files: binding.files.length, languages, projects: dedeProfile.projects.length, environment_units: resolution.units.length, requirements: stage0Requirements.length, docker_state: dockerCapability.state, docker_program: dockerCapability.program, task_count: stage0.tasks.length });
    // Stage 10.9 dependency rungs: when a Node, .NET, or Python unit declares dependencies without a committed
    // lockfile, resolve exact registry-pinned package identities and SHA hashes through CDAS's sealed faucet
    // (or registry-verified host fetch) so offline workers can install, build, and test deterministically.
    const unresolvedPackageUnits = resolution.units.filter((u) => u.dependencies.status === "DEDE_INTEGRITY_REQUIRED" && (u.ecosystem === "node" || u.ecosystem === "dotnet" || u.ecosystem === "python") && !sharedResolution.npmEvidence.has(u.id.slice(u.id.indexOf(":") + 1)));
    // A skip id that matches no download in this review is reported, never silently ignored.
    if (args.skipDownloads?.length) {
      const valid = [WINDOWS_BASE_IMAGE_ID, NUGET_PACKAGES_ID, ...unresolvedPackageUnits.map((u) => dependencyListId(u.id))];
      const unknown = args.skipDownloads.filter((id) => !valid.includes(id));
      if (unknown.length) dependencyNotes.push(unknownSkipNote([...new Set(unknown)].sort(), valid));
    }
    if (unresolvedPackageUnits.length) {
      logEvent("env.dependency_rungs.start", { units: unresolvedPackageUnits.map((u) => u.id), dependency_source: args.dependencySource ?? "download_pinned", downloads: args.downloads ?? "ask_each_time", approved: args.approveDownload === true });
      const rungScratch = join(resolveCacheRootLogged(), "faucet-scratch", randomUUID());
      mkdirSync(rungScratch, { recursive: true });
      const rungs = await prepareMissingLocks({
        cli: discoverDocker(),
        resolution: { ...resolution, units: unresolvedPackageUnits },
        read: readBound,
        dependencySource: args.dependencySource ?? "download_pinned",
        downloads: args.downloads ?? "ask_each_time",
        approved: args.approveDownload === true,
        scratchDir: rungScratch,
        skipDownloads: args.skipDownloads,
      });
      logEvent("env.dependency_rungs.result", { status: rungs.status, rung: rungs.rung, generated: rungs.generated.length, notes: rungs.notes.length }, rungs.status === "LOCKS_READY" ? "INFO" : "WARN");
      if (rungs.notes.length) dependencyNotes.push(...rungs.notes);
      if (rungs.download_record) {
        try {
          const fetchLogDir = join(resolveCacheRootLogged(), "fetch-log");
          mkdirSync(fetchLogDir, { recursive: true });
          writeFileSync(join(fetchLogDir, `fetch-${systemClock.nowIso().replace(/[:.]/g, "-")}-${randomUUID().slice(0, 8)}.json`), `${JSON.stringify({ at: systemClock.nowIso(), ...rungs.download_record }, null, 2)}\n`, "utf8");
        } catch (e) { logSwallowed("environment_execution.fetch_log_write_failed", e, {}, "WARN"); }
      }
      if (rungs.status === "AWAITING_APPROVAL") {
        return blocked("AWAITING_APPROVAL", rungs.approval_text ?? "Approval required to fetch declared dependencies.", bindingDigest);
      }
      if (rungs.status === "LOCKS_READY") {
        Object.assign(dependencyOverlays, rungs.locks);
        allPaths = [...new Set([...reader.files, ...Object.keys(dependencyOverlays)])].sort();
        generatedLocks = [...generatedLocks, ...rungs.generated.map((g) => ({ lockfile: g.lockfile, sha256: g.sha256, generated_by: g.generated_by }))];
        sharedResolution = resolveReviewEnvironment(reader, dependencyOverlays, args.toolchainSelections, bindingDigest);
        managed = { resolution: sharedResolution.resolution, records: sharedResolution.records };
        reviewToolchains = managed.records;
        resolution = args.unitIds
          ? { ...managed.resolution, units: managed.resolution.units.filter(unit => args.unitIds!.includes(unit.id)) }
          : managed.resolution;
        logResolution("env.resolution.after_rungs", resolution);
      } else if (rungs.status === "LIMITED" && resolution.units.every((u) => unresolvedPackageUnits.includes(u))) {
        return blockedBuildFallback("NOT_APPLICABLE", `${dependencyNotes.join(" ")} Nothing was built or run.`.trim(), bindingDigest, binding.files);
      }
    }
    followUpDirections = action === "test" ? buildReviewerTestDirections(resolution) : undefined;
    // Stage 10.11: Windows-targeted parts run in a Windows container when either the active Docker daemon
    // or a running Windows Docker context (e.g. desktop-windows) provides Windows Hyper-V containment.
    const hooks = { ...defaultWindowsHooks, ...(args.windowsHooks ?? {}) };
    const noWindowsRoute: Awaited<ReturnType<WindowsHooks["probe"]>> = { schema: "cdas.env_windows_containment.v1", status: "WINDOWS_CONTAINMENT_UNAVAILABLE", daemon_os: null, isolation: "hyperv", network: "none", user: "ContainerUser", reasons: [] };
    const mode = shouldProbeWindowsContainment(resolution) ? await hooks.probe() : noWindowsRoute;
    if (mode.daemon_os === null && mode.reasons.length === 0) logEvent("env_windows.probe_skipped", { reason: "no Windows-targeted or Windows-compatible portable execution unit" });
    const winUnits = windowsUnits(resolution, mode.status === "AVAILABLE" && !mode.docker_context);
    if (winUnits.length && args.ecosystem === undefined) {
      const linuxLeft = resolution.units.filter((u) => !winUnits.includes(u) && u.status !== "UNSUPPORTED_PLATFORM");
      // Mixed and not clear: ask through the MCP client. No client support or no answer: say what was found and carry on in each set's own OS.
      let scope: PlatformScope | null = null;
      if (linuxLeft.length) {
        const question = mixedPlatformQuestion(winUnits, linuxLeft);
        scope = args.askPlatformScope ? await args.askPlatformScope(mixedPlatformSets(winUnits, linuxLeft), question).catch((e: unknown) => { logSwallowed("environment_execution.ask_platform_scope_failed", e, {}); return null; }) : null;
        if (scope) dependencyNotes.push(`You answered the Windows/Linux question: Windows set ${scope.windows ? "tested on Windows" : "left out of the run"}; Linux set ${scope.linux ? "tested on Linux" : "left out of the run"}. ${scope.windows && !scope.linux ? "You chose Windows only, so the Linux set was not tested. " : scope.linux && !scope.windows ? "You chose Linux only, so the Windows set was not tested. " : ""}Left-out sets are still reviewed as source.`);
        else dependencyNotes.push(question);
      }
      const leaveWindowsOut = scope?.windows === false;
      const leaveLinuxOut = scope?.linux === false;
      if (!leaveWindowsOut && mode.status === "AVAILABLE") {
        const dualOsAvailable = linuxLeft.length > 0 && !leaveLinuxOut && Boolean(mode.docker_context);
        if (linuxLeft.length && !leaveLinuxOut && !dualOsAvailable) dependencyNotes.push(linuxSwitchQuestion());
        const winResolution = { ...resolution, units: winUnits };
        const winPlan = planCommands(winResolution, action, allPaths, readBound, sharedResolution.npmEvidence, args.cmakePreset);
        if (winPlan.commands.length === 0) return blockedBuildFallback(winPlan.configuration_blockers?.length ? "NEEDS_SPECIFICATION" : "NOT_APPLICABLE", `${[...dependencyNotes, ...(winPlan.configuration_blockers ?? []), ...winPlan.reasons].join(" ")} Nothing was built or run for the Windows part.`.trim(), bindingDigest, binding.files);
        const winCache = join(resolveCacheRootLogged(), "execution", randomUUID());
        mkdirSync(winCache, { recursive: true });
        let winWorkspaceParent: string;
        try {
          winWorkspaceParent = workspaceParent(winCache, args.scratchDir);
          if (sameOrInside(realpathSync(args.root), winWorkspaceParent)) return blocked("BLOCKED", `temporary workspace directory '${winWorkspaceParent}' is inside the reviewed repository; configure temp_dir outside the repository`, bindingDigest);
        } catch (error) {
          logSwallowed("environment_execution.workspace_parent_failed", error);
          return blocked("BLOCKED", `temporary workspace directory is unavailable: ${(error as Error).message}`, bindingDigest);
        }
        // The Windows container has no network, so the locked NuGet packages are fetched on the host and restored from an offline feed.
        const winNuget: RecipePackageArtifact[] = [];
        const winResolvedPackages: ReturnType<typeof resolvedPackageEvidence> = [];
        for (const u of winUnits) if (u.ecosystem === "dotnet") for (const lockPath of u.dependencies.lockfiles) {
          if (!lockPath.endsWith("packages.lock.json")) continue;
          const lockText = readBound(lockPath);
          const csprojPath = u.id.startsWith("dotnet:") ? u.id.slice("dotnet:".length) : "";
          const parsed = lockText === null ? null : parseNugetPackageLock(lockText, (csprojPath ? readBound(csprojPath) : null) ?? undefined);
          if (parsed?.ok) {
            winNuget.push(...parsed.packages);
            winResolvedPackages.push(...parsed.packages.map(pkg => ({ project: u.id, ecosystem: "dotnet" as const, name: pkg.name, resolvedVersion: pkg.version, source: pkg.url,
              integrity: `sha512-${Buffer.from(pkg.sha512, "hex").toString("base64")}`, integrityAlgorithm: "sha512", dependencyFile: lockPath,
              dependencyFileDigest: sha256Hex(lockText!), recordOrigin: "repository-file-normalized-for-environment" })));
          }
        }
        // Node packages: the Windows container has no network, so the locked packages are installed on the host (downloads only, no package
        // scripts) into the container's workspace, like the NuGet offline feed. Only with the user's download permission. Packages that happen to
        // be installed in the project folder are never used (the use_installed option was removed).
        let stageUserNode: ((workspaceDir: string) => void) | undefined;
        const winNodeUnits = winResolution.units.filter((u) => u.ecosystem === "node");
        if ((args.dependencySource ?? "download_pinned") === "none") {
          logEvent("env.windows.npm_ci", { status: "not_applied", reason: "dependency_source is none" });
        } else if (winNodeUnits.length === 0) {
          logEvent("env.windows.npm_ci", { status: "not_applied", reason: "no npm project in the Windows set" });
        } else {
          const winNodePlan = planDedeEnvironmentSubset(requireStage0Dede(args.root).dede!, { ...winResolution, units: winNodeUnits }, readBound);
          logEvent("env.plan", { platform: "windows", ecosystem: "node", status: winNodePlan.status, recipe: winNodePlan.recipe_hash?.slice(0, 12), blockers: (winNodePlan.blockers ?? []).map((b) => b.code).join(",") || undefined }, winNodePlan.status === "READY_FOR_FETCH" ? "INFO" : "WARN");
          const winNodeProfile = winNodePlan.recipe?.ecosystems.find((p) => p.name === "node") ?? null;
          if (winNodePlan.recipe) winResolvedPackages.push(...resolvedPackageEvidence(winNodePlan.recipe, requireStage0Dede(args.root).dede!));
          if (!winNodeProfile) {
            const why = (winNodePlan.blockers ?? []).map((b) => b.message).join("; ") || `planning ended with ${winNodePlan.status}`;
            dependencyNotes.push(`The npm packages were not installed for the Windows part because the dependency profile could not be planned: ${why}`);
            logEvent("env.windows.npm_ci", { status: "not_applied", reason: `the npm dependency profile could not be planned: ${why}` }, "WARN");
          } else if (winNodeProfile.packageSets.length === 0) {
            logEvent("env.windows.npm_ci", { status: "not_applied", reason: "no npm package lock in the Windows set" });
          } else {
            const downloads = args.downloads ?? "ask_each_time";
            if (downloads === "registry_only" || (downloads === "ask_each_time" && args.approveDownload === true)) {
              const lockDirs = winNodeProfile.packageSets.map((l) => dirname(l.projectIdentity));
              stageUserNode = (workspaceDir) => {
                for (const lockDir of lockDirs) {
                  const dir = lockDir === "." ? workspaceDir : join(workspaceDir, lockDir);
                  const installStarted = Date.parse(systemClock.nowIso());
                  logEvent("env.windows.npm_ci", { lock_dir: lockDir, working_directory: dir, status: "start", command: "npm ci --ignore-scripts --no-audit --no-fund --loglevel=error", timeout_ms: 900_000, scripts: "disabled", lockfile: winNodeProfile.packageSets.find((l) => dirname(l.projectIdentity) === lockDir)?.projectIdentity });
                  try {
                    const ci = checkedSpawnSync("environment_execution.npm_ci", `installing the locked npm packages for ${lockDir}`, process.platform === "win32" ? "npm.cmd" : "npm", ["ci", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"], { cwd: dir, timeout: 900_000, maxBuffer: 8 * 1024 * 1024, shell: process.platform === "win32" });
                    let installDiagnostics: string | undefined;
                    try {
                      const diagnosticsDir = join(cacheRoot, "docker-diagnostics");
                      mkdirSync(diagnosticsDir, { recursive: true });
                      installDiagnostics = join(diagnosticsDir, `windows-npm-install-${systemClock.nowIso().replace(/[:.]/g, "-")}-${randomUUID()}.json`);
                      writeFileSync(installDiagnostics, `${JSON.stringify({ at: systemClock.nowIso(), platform: "windows-host-package-stage", lock_dir: lockDir, lockfile: winNodeProfile.packageSets.find((l) => dirname(l.projectIdentity) === lockDir)?.projectIdentity, cwd: dir, argv: ["ci", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"], timeout_ms: 900_000, scripts: "disabled", exit_code: ci.status, signal: ci.signal, timed_out: ci.timedOut, stdout: ci.stdout, stderr: ci.stderr, explanation: ci.explanation }, null, 2)}\n`, "utf8");
                    } catch (diagnosticError) { logSwallowed("environment_execution.npm_ci_diagnostics_failed", diagnosticError, { lock_dir: lockDir }, "WARN"); }
                    if (!ci.ok) throw new Error(ci.explanation);
                    logEvent("env.windows.npm_ci", { lock_dir: lockDir, status: "done", elapsed_ms: Date.parse(systemClock.nowIso()) - installStarted, exit_code: ci.status, stdout_bytes: ci.stdout.length, stderr_bytes: ci.stderr.length, timeout_ms: 900_000, diagnostics_file: installDiagnostics });
                  } catch (error) {
                    logEvent("env.windows.npm_ci", { lock_dir: lockDir, status: "failed", elapsed_ms: Date.parse(systemClock.nowIso()) - installStarted, timeout_ms: 900_000, working_directory: dir, reason: errorText(error) }, "ERROR");
                    throw new Error(`The locked npm packages for ${lockDir} could not be installed on the host for the Windows part: ${errorText(error)}`);
                  }
                }
              };
              dependencyNotes.push(`The locked npm packages (${lockDirs.length} lock(s)) were installed on the host with scripts disabled and copied into the Windows workspace; the container itself had no network.`);
            } else {
              dependencyNotes.push(`The locked npm packages were not installed for the Windows part because downloads are ${downloads === "never" ? "set to never" : "waiting for your approval (approve_download)"}.`);
            }
          }
        }
        // The CDAS-generated harness is written into the Windows workspace the same way the Linux part writes it.
        const winHarnesses = winPlan.harnesses ?? (winPlan.harness ? [winPlan.harness] : []);
        const winHarnessOverlays = Object.fromEntries(winHarnesses.map(h => [h.harness_path, renderTestHarness(h)]));
        const winOverlays = mergeStage15Overlays([
          { name: "dependency", files: dependencyOverlays },
          { name: "test-harness", files: winHarnessOverlays },
        ], new Set(reader.files), intake.review_id);
        const stageHarness = winHarnesses.length ? (dir: string) => { for (const h of winHarnesses) writeTestHarness(dir, h); } : undefined;
        const winInject = Object.entries(dependencyOverlays).filter(([path]) => !path.endsWith("packages.lock.json")).map(([path, content]) => ({ path, content }));
        const part = await runWindowsPart({
          action, resolution: winResolution, commands: winPlan.commands, cacheRoot: winCache, nugetPackages: winNuget, stageUserNode, stageHarness, ...(args.signal ? { signal: args.signal } : {}), ...(passDeadline !== undefined ? { deadlineMs: passDeadline } : {}),
          dede: { profile: requireStage0Dede(args.root).dede!, root: args.root, deny: args.deny ?? [], overlays: winOverlays, selections: args.toolchainSelections ?? {}, exclusions: sharedResolution.exclusions, generated: [...generatedLocks.map(lock => lock.lockfile), ...winHarnesses.map(h => h.harness_path)], provenance: { ...dedeExecutionRequest(args, args.toolchainSelections ?? {}, requireStage0Dede(args.root).dede!), generatedLocks, nativeDependencyAcquisitions: nativeItems, nativeDependencyNotes: nativeNotes, resolvedPackages: winResolvedPackages } },
          runApproved: args.authorize === true || args.runApproval === "all_local_reviews" || process.env.CDAS_LOCAL_REVIEW === "1" || process.env.CDAS_LOCAL_REVIEW === "true",
          downloads: args.downloads ?? "ask_each_time", approveDownload: args.approveDownload === true, skipDownloads: args.skipDownloads,
          makeWorkspace: () => createWorkspace({ root: args.root, files, ...(projectAssets.length ? { assets: projectAssets } : {}), parent: winWorkspaceParent, name: `env-win-${randomUUID()}`, limits: binding.limits, ...(winInject.length ? { inject: winInject } : {}) }),
        }, hooks);
        dependencyNotes.push(...part.notes);
        if (part.status !== "EXECUTED" && part.status !== "EXECUTION_FAILED") return blocked(part.status, part.reasons.join(" "), bindingDigest, part.recipe_hash ?? undefined, part.image_digest ?? undefined);
        const passedWin = part.status === "EXECUTED";
        const winResponse: EnvironmentExecutionResult = {
          ...result(action, part.status, part.reasons, bindingDigest, part.recipe_hash, part.image_digest, followUpDirections), commands: part.commands,
          toolchains: managed.records.filter((r) => winUnits.some((u) => u.components.some((c) => c.version === r.selected_version))).map((r) => {
            const tool = r.component_id.startsWith("dotnet-sdk-") ? "dotnet" : r.component_id.split("-")[0];
            const actual = part.runtime_records?.find(record => record.tool === tool)?.version ?? null;
            return { ...r, executed_version: actual, relationship: actual && actual !== r.selected_version ? "SUBSTITUTED" as const : r.relationship, image_digest: part.image_digest };
          }),
          ...(part.environment_specification ? { environment_specification: part.environment_specification } : {}),
          ...(dependencyNotes.length || nativeNotes.length ? { dependency_notes: [...dependencyNotes, ...nativeNotes] } : {}), ...(nativeItems.length ? { native_dependencies: nativeItems } : {}),
          ...(generatedLocks.length ? { generated_locks: generatedLocks } : {}),
        };
        logEvent("env.result", { status: winResponse.status, platform: "windows", commands: part.commands.length, ms: Date.parse(systemClock.nowIso()) - Date.parse(t0) }, passedWin ? "INFO" : "WARN");
        if (dualOsAvailable) {
          logEvent("env.dual_os.linux_start", { linux_units: linuxLeft.map((u) => u.id), windows_status: winResponse.status });
          const linuxPass = await environmentExecutionOnce(action, { ...args, unitIds: linuxLeft.map((u) => u.id), ...(passDeadline !== undefined ? { deadlineMs: passDeadline } : {}) });
          const linuxParsed = JSON.parse(linuxPass.text) as EnvironmentExecutionResult;
          const bothOk = passedWin && linuxPass.ok && linuxParsed.status === "EXECUTED";
          const combinedCommands = [...(linuxParsed.commands ?? []), ...(winResponse.commands ?? [])];
          const combinedReasons = [...(linuxParsed.reasons ?? []), ...(winResponse.reasons ?? [])];
          const combinedNotes = [...new Set([...(linuxParsed.dependency_notes ?? []), ...(winResponse.dependency_notes ?? [])])];
          const combinedLocks = [...(linuxParsed.generated_locks ?? []), ...(winResponse.generated_locks ?? [])].filter((lock, idx, arr) => arr.findIndex((x) => x.lockfile === lock.lockfile && x.sha256 === lock.sha256) === idx);
          const combinedToolchains = [...(linuxParsed.toolchains ?? []), ...(winResponse.toolchains ?? [])].filter((tc, idx, arr) => arr.findIndex((x) => x.component_id === tc.component_id && x.executed_version === tc.executed_version) === idx);
          const combinedParts: RunPart[] = [
            ...(linuxParsed.environment_parts ?? (linuxParsed.environment_specification ? [{ group: "linux-worker", status: linuxParsed.status, reason: linuxParsed.reasons.join("; "), initial: linuxParsed.environment_specification.initial, final: linuxParsed.environment_specification.final }] : [])),
            ...(winResponse.environment_specification ? [{ group: "windows-worker", status: winResponse.status, reason: winResponse.reasons.join("; "), initial: winResponse.environment_specification.initial, final: winResponse.environment_specification.final }] : []),
          ];
          const combinedStatus: EnvironmentExecutionResult["status"] =
            linuxParsed.status === "AWAITING_APPROVAL" ? "AWAITING_APPROVAL"
              : bothOk ? "EXECUTED"
                : combinedCommands.length > 0 ? "EXECUTION_FAILED"
                  : linuxParsed.status;
          const merged: EnvironmentExecutionResult = {
            ...linuxParsed,
            status: combinedStatus,
            reasons: bothOk ? [] : combinedReasons,
            commands: combinedCommands,
            toolchains: combinedToolchains,
            ...(combinedParts.length ? { environment_parts: combinedParts } : {}),
            ...(combinedNotes.length ? { dependency_notes: combinedNotes } : {}),
            ...(combinedLocks.length ? { generated_locks: combinedLocks } : {}),
          };
          logEvent("env.result", { status: merged.status, platform: "linux+windows", commands: combinedCommands.length, ms: Date.parse(systemClock.nowIso()) - Date.parse(t0) }, bothOk ? "INFO" : "WARN");
          return { ok: bothOk, text: canonicalJson(merged) };
        }
        return { ok: passedWin, text: canonicalJson(winResponse) };
      }
      if (leaveLinuxOut) {
        if (!leaveWindowsOut) dependencyNotes.push(lastWindowsReason(mode));
        return blockedBuildFallback("NOT_APPLICABLE", `${dependencyNotes.join(" ")} Nothing was built or run, as you answered.`, bindingDigest, binding.files);
      } else if (leaveWindowsOut) {
        // The Windows set is out of this run; the Linux set continues below.
      } else if (linuxLeft.length) {
        dependencyNotes.push(mode.daemon_os === "windows" ? lastWindowsReason(mode) : windowsSwitchQuestion(winUnits.length));
      } else {
        const why = lastWindowsReason(mode);
        dependencyNotes.push(why);
        return blockedBuildFallback("NOT_APPLICABLE", `${dependencyNotes.join(" ")} Nothing was built or run for the unsupported Windows route.`, bindingDigest, binding.files);
      }
    }
    // Docker is in Windows containers mode and nothing above handled the remaining units, so the Linux images cannot be pulled.
    // Say that plainly and name what to do, instead of failing inside Docker with an image-pull error.
    if (mode.daemon_os === "windows" && !mode.docker_context && resolution.units.some((u) => u.status !== "UNSUPPORTED_PLATFORM" && (args.ecosystem === undefined || u.ecosystem === args.ecosystem))) {
      const which = resolution.units.filter((u) => u.status !== "UNSUPPORTED_PLATFORM" && (args.ecosystem === undefined || u.ecosystem === args.ecosystem)).map((u) => u.id).join(", ");
      logEvent("env.windows.linux_units_left", { units: which }, "WARN");
      return blockedBuildFallback("NOT_APPLICABLE", `${[...dependencyNotes, `${linuxSwitchQuestion()} Left to run in Linux containers: ${which}.`].join(" ")} Nothing was built or run for this platform route.`, bindingDigest, binding.files);
    }
    const runnableUnits = resolution.units.filter((u) => u.status !== "UNSUPPORTED_PLATFORM" && (args.ecosystem === undefined || u.ecosystem === args.ecosystem));
    const unitsToPlan = runnableUnits.length > 0 ? runnableUnits : resolution.units;
    const unitsForRecipe = (list: typeof unitsToPlan): EnvResolution => ({
      ...resolution,
      units: list.map((u) => u.ecosystem === "dotnet"
        ? { ...u, limitations: u.limitations.filter((l) => !l.startsWith("SDK selection was matched to declared target frameworks")) }
        : u),
    });
    let resolutionForRecipe = unitsForRecipe(unitsToPlan);
    const catalogEvaluations: NonNullable<ImageProgress["catalog_evaluations"]> = [];
    const evaluateCatalog = (candidate: EnvResolution) => {
      const plan = planDedeEnvironmentSubset(dedeProfile, candidate, readBound);
      catalogEvaluations.push({ unit_ids: candidate.units.map(unit => unit.id), status: plan.status,
        reference: plan.recipe?.baseImage.reference ?? null, reasons: (plan.blockers ?? []).map(blocker => `${blocker.code}: ${blocker.message}`) });
      return plan;
    };
    let plannedFirst = evaluateCatalog(resolutionForRecipe);
    // A project that mixes ecosystems (for example Node plus test fixtures in other languages) cannot be built in one image yet.
    // The review does not stop: build the ecosystem closest to the project root on its own and say plainly that the others were reviewed from source.
    const blockers = plannedFirst.blockers ?? [];
    const separable = blockers.length > 0 && blockers.every(blocker =>
      blocker.code === "ECOSYSTEM_PROFILE_CONFLICT" || unitsToPlan.some(unit => blocker.message.startsWith(`${unit.id}: `)),
    );
    if (args.ecosystem === undefined && plannedFirst.status !== "READY_FOR_FETCH" && separable) {
      const groups = environmentFallbackGroups(dedeProfile, unitsToPlan);
      if (groups.length > 1) {
        const selection = groups.map(group => {
          const candidate = unitsForRecipe(unitsToPlan.filter(unit => group.units.includes(unit.id)));
          return { group, candidate, plan: evaluateCatalog(candidate) };
        }).find(item => item.candidate.units.some(unit => !unit.id.endsWith(":(inferred)"))
          && item.plan.status === "READY_FOR_FETCH" && item.plan.recipe && item.plan.recipe_hash);
        if (selection) {
          resolutionForRecipe = selection.candidate;
          plannedFirst = selection.plan;
          const left = groups.filter(group => group.id !== selection.group.id);
          args.leftOutSink?.push(...left);
          logEvent("env.mixed_fallback", { primary: selection.group.id, additional: left.map(group => group.id) });
        }
      }
    }
    if (args.deadlineMs !== undefined) {
      passDeadline = args.deadlineMs - ECOSYSTEM_RESERVE_MS * (args.leftOutSink?.length ?? 0);
      const reserveSignal = AbortSignal.timeout(Math.max(1, passDeadline - Date.parse(systemClock.nowIso())));
      args = { ...args, deadlineMs: passDeadline, signal: args.signal ? AbortSignal.any([args.signal, reserveSignal]) : reserveSignal };
    }
    imageProgress = {
      ...imageProgress,
      decision: plannedFirst.recipe ? "BASE_SELECTED" : "CATALOG_EVALUATED",
      unit_ids: resolutionForRecipe.units.map(unit => unit.id),
      parent_scope_identity: dedeProfile.inventory.scopeIdentity,
      catalog_evaluations: catalogEvaluations,
      requirements: resolutionForRecipe.units.flatMap(unit => unit.components.map(component => ({
        unit: unit.id, component: component.name, version: component.version, status: component.status,
        sources: [...new Set(component.declarations.map(declaration => declaration.path))],
      }))),
      ...(plannedFirst.recipe?.platform ? { platform: plannedFirst.recipe.platform } : {}),
      base_reference: plannedFirst.recipe?.baseImage.reference ?? null,
      base_digest: plannedFirst.recipe?.baseImage.digest ?? null,
      recipe_hash: plannedFirst.recipe_hash ?? null,
      reasons: [
        ...(plannedFirst.blockers ?? []).map(blocker => `${blocker.code}: ${blocker.message}`),
        ...resolutionForRecipe.units.flatMap(unit => unit.components.filter(component => component.status !== "RESOLVED")
          .flatMap(component => component.reasons.map(reason => `${unit.id} ${component.name}: ${reason}`))),
      ],
    };
    logEvent("env.plan", { status: plannedFirst.status, recipe: plannedFirst.recipe_hash?.slice(0, 12), image: plannedFirst.recipe?.baseImage.reference, image_digest: plannedFirst.recipe?.baseImage.digest, os: plannedFirst.recipe?.platform, image_reason: "selected by Stage 15a resolver from pinned approved image policy and detected ecosystem requirements", languages: plannedFirst.recipe?.ecosystems.map((p) => p.name).join(","), requirements: plannedFirst.recipe?.ecosystems.flatMap((p) => p.requirements.map((r) => `${p.name}:${r.component}@${r.version}:${r.installMethod}`)).join(",").slice(0, 350), blockers: (plannedFirst.blockers ?? []).map((b) => b.code).join(",") || undefined });
    const packageProviders = plannedFirst.recipe?.ecosystems.flatMap(ecosystem => ecosystem.packageSets.map(set => ({ ecosystem: ecosystem.name, manager: set.manager, project_identity: set.projectIdentity, manifest_digest: set.sha256, packages: set.packages.slice(0, 30).map(pkg => ({ name: pkg.name, version: pkg.version, integrity: "sha512" in pkg ? pkg.sha512 : pkg.sha256 })), packages_truncated: set.packages.length > 30 }))) ?? [];
    logEvent("environment.provider.selected", { review_id: intake.review_id, consumer: "stage15-planner", dede_export: intake.dede_export!.path, dede_export_digest: intake.dede_export!.digest, environment_export: intake.dede_environment_export?.path, environment_export_digest: intake.dede_environment_export?.digest, source_binding_digest: bindingDigest, worker_identity: plannedFirst.recipe_hash ?? null, provider_status: plannedFirst.status, image_reference: plannedFirst.recipe?.baseImage.reference ?? null, image_digest: plannedFirst.recipe?.baseImage.digest ?? null, package_providers: packageProviders.slice(0, 50), package_provider_sets_truncated: packageProviders.length > 50 }, plannedFirst.status === "READY_FOR_FETCH" ? "DEBUG" : "WARN");
    if (plannedFirst.status !== "READY_FOR_FETCH" || !plannedFirst.recipe || !plannedFirst.recipe_hash) {
      const pyInstallUnsupportedOnly = (plannedFirst.blockers ?? []).length > 0 && (plannedFirst.blockers ?? []).every((b) => b.code === "PYTHON_DEPENDENCY_INSTALL_UNSUPPORTED" || (b.message.startsWith("python:") && b.code === "DEPENDENCY_INTEGRITY_MISSING"));
      if (pyInstallUnsupportedOnly) {
        const pyReasons = (plannedFirst.blockers ?? []).map((b) => `${b.code}: ${b.message}`);
        return blockedBuildFallback("NOT_APPLICABLE", `${[...dependencyNotes, ...pyReasons, "Stage 15b has no Python offline-install step yet, so this Python project with third-party packages was not run; run cdas_analyze_python, cdas_supply_chain_review and cdas_inventory for source-level results."].join(" ").trim()}`, bindingDigest, binding.files);
      }
      return blockedBuildFallback("NEEDS_SPECIFICATION", imageProgress.reasons.join("; ") || "The environment catalog could not produce an executable recipe", bindingDigest, binding.files);
    }
    let planned: typeof plannedFirst & { recipe: EnvRecipeV1; recipe_hash: string } = { ...plannedFirst, recipe: plannedFirst.recipe, recipe_hash: plannedFirst.recipe_hash };
    const generatedLockSet = new Set(generatedLocks.map((lock) => lock.lockfile));
    const commandsPlan = compileReviewCommands(resolutionForRecipe, action, allPaths, readBound, sharedResolution.npmEvidence, args.cmakePreset, generatedLockSet);
    const workerHasPython = planned.recipe.ecosystems.some(ecosystem => ecosystem.name === "python" && ecosystem.requirements.some(item => item.component === "python"));
    commandsPlan.commands = commandsPlan.commands.filter(command => {
      if (command.executable !== "ctest" || !command.scope) return true;
      const scope = command.scope;
      const owners = dedeProfile.projects.filter(project => scope.units.includes(project.id) && project.details?.components?.some(component => component.id.startsWith(`${project.id}:ctest:`)));
      if (!owners.length) return true;
      if (workerHasPython) {
        scope.tools = [...new Set([...scope.tools, "python3"])];
        return true;
      }
      const skipped = owners.map(project => ({
        ...ecosystemMismatch("python3", planned.recipe.ecosystems.map(ecosystem => ecosystem.name), command.text),
        project: project.id,
        reason: "This CTest configuration requires python3 for a bound script, and its worker has no approved interpreter requirement",
      }));
      commandsPlan.not_tested = [...(commandsPlan.not_tested ?? []), ...skipped];
      return false;
    });
    for (const command of commandsPlan.commands) {
      if (!cmakeConfigurePaths(command)) continue;
      command.args.push("-DCMAKE_EXPORT_COMPILE_COMMANDS=ON");
      command.text += " -DCMAKE_EXPORT_COMPILE_COMMANDS=ON";
    }
    if (commandsPlan.commands.length === 0 && commandsPlan.configuration_blockers?.length) {
      return blockedBuildFallback("NEEDS_SPECIFICATION", commandsPlan.configuration_blockers.join("; "), bindingDigest, binding.files, planned.recipe_hash);
    }
    if (commandsPlan.commands.length === 0 && (commandsPlan.not_tested?.length ?? 0) > 0) {
      // Nothing could be built (e.g. a .vcxproj needs MSVC).
      // The fallback chain continues with Stage 5B: tree-sitter C++ syntax analysis of the sources, which needs no compiler and no build.
      // The build itself stays NOT TESTED, never a pass.
      const ntReasons = (commandsPlan.not_tested ?? []).map((n) => `${n.code}: ${n.project} was not built or run (${n.reason})`);
      for (const nt of commandsPlan.not_tested ?? []) {
        logEvent("env.not_tested", { project: nt.project, code: nt.code, reason: nt.reason, instead: nt.instead }, "WARN");
      }
      return blockedBuildFallback("NOT_APPLICABLE", ntReasons.join("; "), bindingDigest, binding.files, planned.recipe_hash, commandsPlan.not_tested);
    }
    if (commandsPlan.commands.length === 0) return blocked("NOT_APPLICABLE", commandsPlan.reasons.join("; "), bindingDigest, planned.recipe_hash);
    const profile = requireStage0Dede(args.root).dede!;
    let proposal: ReturnType<typeof documentFor>['plan'];
    try { proposal = documentFor(profile, bindHostCommands(profile, hostPlanningInputs(args.toolchainSelections), commandsPlan.commands, action)).plan; }
    catch (error) {
      const reason = `DEDE did not export an unambiguous project association for the planned action. Project association or relationship requires resolution: ${errorText(error)}. No build or test was started; source review continues.`;
      if (args.ecosystem === undefined && args.leftOutSink?.length === 0) {
        const groups = environmentFallbackGroups(dedeProfile, resolutionForRecipe.units);
        if (groups.length > 1) args.leftOutSink.push(...groups);
      }
      logEvent("dede.command-preflight-rejected", { code: "PROJECT_ASSOCIATION_REQUIRED", correction: "recapture-or-resolve-dede-project-association", source: profile.sourceDigest, reason }, "WARN");
      return blockedBuildFallback("NEEDS_SPECIFICATION", reason, bindingDigest, binding.files, planned.recipe_hash, undefined, commandsPlan.harness);
    }
    if (!proposal.recipes.some(recipe => recipe.commands.length)) {
      const subjects = new Set(proposal.recipes.filter(recipe => recipe.unresolved.length).map(recipe => recipe.project));
      const blocking = profile.requirements.filter(requirement =>
        subjects.has(requirement.subject) && requirement.required && !["resolved", "waived"].includes(requirement.disposition),
      );
      const detail = [
        ...blocking.filter(requirement => requirement.id.startsWith("source-set:missing:")),
        ...blocking.filter(requirement => !requirement.id.startsWith("source-set:missing:")),
      ].map(requirement => `${requirement.subject}: ${requirement.reason}`);
      const reasons = [...detail, ...proposal.recipes.flatMap(recipe => recipe.unresolved.map(reason => `${recipe.project}: ${reason}`))];
      // Keep each detected ecosystem visible in the combined result when
      // source ownership prevents planning a mixed action. These follow-up
      // passes stop at the same ownership gate, so they do not acquire an
      // image or start a worker; omitting them made a multi-language review
      // look like one opaque combined failure.
      if (args.ecosystem === undefined && args.leftOutSink?.length === 0) {
        const groups = environmentFallbackGroups(dedeProfile, resolutionForRecipe.units);
        if (groups.length > 1) args.leftOutSink.push(...groups);
      }
      logEvent("dede.command-preflight-rejected", { code: "NO_BOUND_ACTIONS", correction: "resolve-project-association", source: profile.sourceDigest, reasons }, "WARN");
      return blocked("NEEDS_SPECIFICATION", `No source-bound executable actions: ${reasons.join("; ")}`, bindingDigest, planned.recipe_hash);
    }
    dependencyNotes = [...dependencyNotes, ...(commandsPlan.notes ?? []), ...(commandsPlan.configuration_blockers ?? [])];
    for (const nt of commandsPlan.not_tested ?? []) {
      logEvent("env.not_tested", { project: nt.project, code: nt.code, reason: nt.reason, instead: nt.instead }, "WARN");
      dependencyNotes.push(`${nt.code}: ${nt.reason} ${nt.instead}`);
    }
    const unresolvedPackageInstalls = environmentDependencyInstallBlockers(planned.recipe);
    if (unresolvedPackageInstalls.length) return blocked("NEEDS_SPECIFICATION", unresolvedPackageInstalls.join("; "), bindingDigest, planned.recipe_hash);
    // Every build/test call receives a fresh work root. Package archives,
    // generated recipe files, and image metadata from a previous action or
    // review are never read as reusable cache entries.
    const cacheRoot = join(resolveCacheRootLogged(), "execution", randomUUID());
    mkdirSync(cacheRoot, { recursive: true });
    if (!existsSync(cacheRoot)) {
      try { mkdirSync(cacheRoot, { recursive: true }); } catch (error) {
        logEvent("env.cache_root", { source: "create", root: cacheRoot, reason: (error as Error).message }, "WARN");
      }
    }
    if (!cacheRoot || !isAbsolute(cacheRoot)) return blocked("BLOCKED", "CDAS_CACHE_ROOT must be an absolute CDAS-owned cache directory", bindingDigest, planned.recipe_hash);
    let parent: string;
    try {
      parent = workspaceParent(cacheRoot, args.scratchDir);
      if (sameOrInside(realpathSync(args.root), parent)) return blocked("BLOCKED", `temporary workspace directory '${parent}' is inside the reviewed repository; configure temp_dir outside the repository`, bindingDigest, planned.recipe_hash);
    } catch (error) {
      logSwallowed("environment_execution.workspace_parent_failed", error);
      return blocked("BLOCKED", `temporary workspace directory is unavailable: ${(error as Error).message}`, bindingDigest, planned.recipe_hash);
    }
    const selectionError = await verifyReviewSelections(args.toolchainManager ?? reviewToolchainManager(), args.toolchainSelections ?? {}, managed.records);
    if (selectionError) return blocked("BLOCKED", selectionError, bindingDigest, planned.recipe_hash);
    try {
      const exportedPlan = await publishDedeProvisioningPlan({
        profile, root: args.root, deny: args.deny ?? [], storage: currentDedeReview()?.storage ?? resolveCacheRoot(),
        commands: commandsPlan.commands, action, overlays: dependencyOverlays, selections: args.toolchainSelections ?? {}, exclusions: sharedResolution.exclusions,
        recipe: planned.recipe, recipeHash: planned.recipe_hash,
      });
      planned = { ...planned, recipe: exportedPlan.recipe, recipe_hash: exportedPlan.recipe_hash };
      logEvent("env.dede_provisioning_export", { status: "VERIFIED", path: "recipes/cdas-provisioning.json", recipe_hash: planned.recipe_hash, image: planned.recipe.baseImage.reference, base_image_digest: planned.recipe.baseImage.digest, image_decision: "FRESH_BUILD_REQUIRED" }, "INFO");
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      logEvent("env.dede_provisioning_export", { status: "BLOCKED", reason, correction: "repair-or-recapture-dede-environment-export", source_binding: bindingDigest }, "ERROR");
      dependencyNotes.push(`DEDE did not publish a verified provisioning plan: ${reason}. Source review continues without image build.`);
      return blockedBuildFallback("NEEDS_SPECIFICATION", `DEDE provisioning export failed: ${reason}`, bindingDigest, binding.files, planned.recipe_hash);
    }
    const tBuild = systemClock.nowIso();
    const resolvedStorage = intake.runtime_storage ?? null;
    const recipeManifest = createEnvironmentFetchManifest(planned.recipe, planned.recipe_hash);
    logEvent("env.recipe_provenance", {
      recipe_hash: planned.recipe_hash,
      source_binding: bindingDigest,
      discovery_engine: intake.discovery_engine ?? null,
      dede_profile_digest: dedeProfile?.sourceDigest ?? null,
      dede_scope_identity: dedeProfile?.inventory.scopeIdentity ?? null,
      requirements: planned.recipe.ecosystems.flatMap(profile => profile.requirements.map(requirement => ({ ecosystem: profile.name, component: requirement.component, version: requirement.version, install_method: requirement.installMethod, sources: requirement.sources, artifact_ids: requirement.artifactIds }))),
      artifacts: recipeManifest.items.map(item => ({ id: item.id, kind: item.kind, digest: item.digest, destination: item.destination })),
    }, "DEBUG");
    logEvent("env.image_build.start", { recipe: planned.recipe_hash.slice(0, 12), image: planned.recipe.baseImage.reference, image_reason: "Stage 15a resolver selected the pinned approved base image for detected ecosystem requirements", os: planned.recipe.platform, architecture: "amd64", host_os: process.platform, host_architecture: process.arch, languages: planned.recipe.ecosystems.map((p) => p.name).join(","), codebase_files: binding.files.length, source_binding: bindingDigest, intended_action: action, intended_commands: commandsPlan.commands.map((c) => c.text).join(" | "), requirements: planned.recipe.ecosystems.flatMap((p) => p.requirements.map((r) => `${p.name}:${r.component}@${r.version}:${r.installMethod}`)).join(",").slice(0, 350), package_managers: planned.recipe.ecosystems.flatMap((p) => p.packageSets.map((l) => l.manager)).join(","), package_count: planned.recipe.ecosystems.reduce((n, p) => n + p.packageSets.reduce((m, l) => m + l.packages.length, 0), 0), diagnostics_root: join(cacheRoot, "docker-diagnostics"), resolved_storage: resolvedStorage });
    const imageBuildStarted = Date.parse(systemClock.nowIso());
    const dockerExecutionContext = { action, intended_commands: commandsPlan.commands.map((c) => c.text), harnesses: commandsPlan.harnesses?.map((h) => ({ path: h.harness_path, generated: h.generated })) ?? (commandsPlan.harness ? [{ path: commandsPlan.harness.harness_path, generated: commandsPlan.harness.generated }] : []), codebase_file_count: binding.files.length, source_binding: bindingDigest, languages: planned.recipe.ecosystems.map((p) => p.name), resolved_requirements: planned.recipe.ecosystems.flatMap((p) => p.requirements.map((r) => `${p.name}:${r.component}@${r.version}:${r.installMethod}`)), detected_package_managers: planned.recipe.ecosystems.flatMap((p) => p.packageSets.map((l) => l.manager)), resolved_storage: resolvedStorage, container_temp_policy: "bounded disposable /tmp tmpfs; host-persisted output uses verified workspace/cache mounts" };
    const built = await buildAndCacheEnvironment(planned.recipe, planned.recipe_hash, cacheRoot, { lockWaitMs: 30 * 60_000, ...(args.deadlineMs !== undefined ? { deadlineMs: args.deadlineMs } : {}), diagnosticsContext: dockerExecutionContext, ...(args.signal ? { signal: args.signal } : {}) }, runLogLogger);
    logEvent("env.image_build.end", { recipe: planned.recipe_hash.slice(0, 12), elapsed_ms: Date.parse(systemClock.nowIso()) - imageBuildStarted, status: built.status, image_digest: built.image_digest, failure_code: built.failure_code, failure_detail: built.failure_detail ?? built.build?.failure_code ?? null, diagnostics_root: join(cacheRoot, "docker-diagnostics") }, built.status === "BUILT_UNAPPROVED" ? "INFO" : "WARN");
    containerBuildOutput = built.build ? { status: built.build.status, diagnostics_file: built.build.diagnostics_file ?? null, build_log_file: built.build.build_log_file ?? null } : undefined;
    logEvent("env.build", { status: built.status, failure_code: built.failure_code, image: built.image_digest?.slice(0, 19), ms: Date.parse(systemClock.nowIso()) - Date.parse(tBuild) }, built.status === "BLOCKED" || !built.image_digest ? "WARN" : "INFO");
    imageProgress.provisioning = built.status;
    if (built.build?.probe) imageProgress.capability_probes = built.build.probe;
    if (built.status === "BLOCKED" || !built.image_digest) return blocked("BLOCKED", [built.failure_code ?? "environment cache build failed", built.failure_detail].filter(Boolean).join(": "), bindingDigest, planned.recipe_hash);
    imageProgress = { ...imageProgress, decision: "IMAGE_VERIFIED", execution_digest: built.image_digest };
    let executionPermit: object | null = null;
    if (args.authorize === true || args.runApproval === "all_local_reviews" || process.env.CDAS_LOCAL_REVIEW === "1" || process.env.CDAS_LOCAL_REVIEW === "true") {
      executionPermit = mintLocalReviewPermit(planned.recipe, planned.recipe_hash, built.image_digest);
    }
    logEvent("env.permit", { source: args.authorize === true ? "authorize flag" : executionPermit ? "local review setting" : "none yet" });
    if (!executionPermit) {
      return blocked(
        "AWAITING_APPROVAL",
        "Permission Required: Building or testing this project requires user authorization. All commands run in an isolated Docker container with network access disabled (--network=none). Reply 'Approve' or 'Proceed' to authorize container execution. [Parameter: {\"authorize\": true}]",
        bindingDigest,
        planned.recipe_hash,
        built.image_digest,
        commandsPlan.harness ?? undefined
      );
    }
    // Stage 10.11: acquire C++ package source archives before the offline
    // worker. vcpkg installs from its verified local asset cache as an
    // explicit DEDE install action before CMake configuration.
    const nativeFetched: NativeFetchResult[] = [];
    let inferredVcpkgManifest: string | null = null;
    let vcpkgManifestText: string | null = null;
    let vcpkgConfigurationText: string | null = null;
    const cmakeAdaptations = new Map<string, ReturnType<typeof adaptLinuxCmake>>();
    if (planned.recipe.ecosystems.some((p) => p.name === "cpp")) {
      if (resolutionForRecipe.units.some((unit) => unit.ecosystem === "cmake")) {
        const stagedPaths = new Set(files.map((file) => file.path));
        for (const path of stagedPaths) {
          if (!/(?:^|\/)CMakeLists\.txt$|\.cmake$/i.test(path)) continue;
          const source = readBound(path);
          if (source === null || !/[A-Za-z]:[/\\]/.test(source)) continue;
          const adaptation = adaptLinuxCmake(source, stagedPaths, basename(resolvePath(args.root)));
          if (adaptation.replacements.length || adaptation.unresolved.length) cmakeAdaptations.set(path, adaptation);
        }
      }
      const declaredVcpkg = planVcpkg(allPaths, readBound("vcpkg.json"));
      const conan = planConan(allPaths);
      const relocatedPorts = [...cmakeAdaptations.values()].flatMap((adaptation) => adaptation.ports);
      const inferred = declaredVcpkg || conan ? null : inferCmakeManifest(resolutionForRecipe, allPaths, readBound, relocatedPorts, dedeProfile.declarations ?? []);
      const inferredPlan = inferred?.manifest ? planVcpkg(["vcpkg.json"], inferred.manifest) : null;
      if (inferred?.unmapped.length) dependencyNotes.push(`CDAS has no download mapping for CMake packages: ${inferred.unmapped.join(", ")}. CMake will report whether configuration can proceed.`);
      const plans = [conan, declaredVcpkg ?? inferredPlan].filter((p): p is NativeFetchPlan => p !== null);
      if (plans.length && ((args.downloads ?? "ask_each_time") === "never" || args.dependencySource === "none")) dependencyNotes.push(`${LIMITED_PREFIX}the current dependency settings disable native package downloads. The container build may fail. The review continues.`);
      else if (plans.length && (args.downloads ?? "ask_each_time") === "ask_each_time" && args.approveDownload !== true) {
        return blocked("AWAITING_APPROVAL", plans.map((p) => p.approval).join(" "), bindingDigest, planned.recipe_hash, built.image_digest);
      } else for (const plan of plans) {
        const manifests: Record<string, string> = {};
        for (const n of plan.tool === "conan" ? ["conanfile.txt", "conanfile.py", "conan.lock"] : ["vcpkg.json", "vcpkg-configuration.json"]) if (allPaths.includes(n)) manifests[n] = readBound(n) ?? "";
        if (plan === inferredPlan) manifests["vcpkg.json"] = inferred!.manifest!;
        if (plan.tool === "vcpkg") {
          vcpkgManifestText = manifests["vcpkg.json"] ?? null;
          vcpkgConfigurationText = manifests["vcpkg-configuration.json"] || null;
        }
        const key = sha256Hex(canonicalJson(manifests)).slice(0, 24);
        const cacheDir = join(cacheRoot, "native", plan.tool, key);
        const tFetch = systemClock.nowIso();
        const nativeFetchTimeoutMs = args.deadlineMs === undefined ? undefined : Math.max(1, args.deadlineMs - Date.parse(systemClock.nowIso()));
        const out = await runNativeFetch(discoverDocker(), plan, { scratchDir: join(cacheRoot, "fetch-scratch"), manifests, cacheDir, recipeHash: planned.recipe_hash, ...(args.signal ? { signal: args.signal } : {}), ...(nativeFetchTimeoutMs !== undefined ? { timeoutMs: nativeFetchTimeoutMs } : {}) });
        logEvent("env.native.fetch", { tool: plan.tool, status: out.value?.status ?? "FAILED", pinned: plan.pinned, provider_revision: out.value?.provider_revision ?? null, asset_tree_sha256: out.value?.tree_sha256 ?? null, reasons: out.value?.reasons ?? (out.error ? [out.error] : []), ms: Date.parse(systemClock.nowIso()) - Date.parse(tFetch), removal_verified: out.removal_verified }, out.value?.status === "FETCHED" ? "INFO" : "WARN");
        if (out.value?.status === "FETCHED") {
          nativeFetched.push(out.value);
          if (plan === inferredPlan) {
            inferredVcpkgManifest = manifests["vcpkg.json"]!;
            dependencyNotes.push(`CDAS inferred a vcpkg manifest from required CMake dependencies: ${inferredVcpkgManifest}`);
          }
          dependencyNotes.push(out.value.note);
          generatedLocks = [...generatedLocks, { lockfile: `${plan.tool}-packages`, sha256: out.value.tree_sha256 ?? "", generated_by: "CDAS" as const }];
        } else dependencyNotes.push(`${LIMITED_PREFIX}the ${plan.tool} packages could not be fetched (${(out.value?.reasons ?? [out.error ?? "unknown reason"]).join("; ")}). Builds that need them may fail. The review continues.`);
      }
      if (nativeFetched.length) for (let i = 0; i < dependencyNotes.length; i++) dependencyNotes[i] = dependencyNotes[i]!.replace("CDAS did not fetch, build or run them. The review continues from source.", "CDAS fetched the native source archives in an isolated step; the worker installed them from the verified local cache and then ran with no network.");
    }
    const needsMakeAudit = commandsPlan.commands.some(command => command.executable === "node" && command.args[0] === ".cdas-tools/audit_cdas_cpp_makefile.mjs");
    const needsMakeReconstruction = commandsPlan.commands.some(command => command.executable === "make" && command.scope?.units.includes("make:(inferred)"));
    const reconstructedMakefile = needsMakeReconstruction ? renderReconstructedMakefile(allPaths) : null;
    const linuxOverlayInject = Object.entries(dependencyOverlays).filter(([path]) => !path.endsWith("packages.lock.json")).map(([path, content]) => ({ path, content }));
    const workspace = createWorkspace({ root: args.root, files, ...(projectAssets.length ? { assets: projectAssets } : {}), parent, name: `env-${planned.recipe_hash.slice(0, 24)}-${randomUUID()}`, limits: binding.limits,
      ...(linuxOverlayInject.length || needsMakeAudit || needsMakeReconstruction ? { inject: [
        ...linuxOverlayInject,
        ...(needsMakeAudit ? [{ path: ".cdas-tools/audit_cdas_cpp_makefile.mjs", content: CPP_MAKE_AUDIT_SCRIPT }] : []),
        ...(reconstructedMakefile ? [{ path: "Makefile", content: reconstructedMakefile }] : []),
      ] } : {}) });
    if (needsMakeAudit) logEvent("environment_execution.cpp_makefile_auditor_staged", { review_id: currentStage0()?.review_id, path: ".cdas-tools/audit_cdas_cpp_makefile.mjs", sha256: sha256Hex(CPP_MAKE_AUDIT_SCRIPT), workspace_manifest_sha256: workspace.manifest_sha256, purpose: "GNU Make grammar, collision, build, incremental, cleanup, and parallel audit before build" }, "DEBUG");
    if (reconstructedMakefile) logEvent("environment_execution.cpp_makefile_reconstructed", { review_id: currentStage0()?.review_id, path: "Makefile", source_count: allPaths.filter(path => /\.(?:c|cc|cpp|cxx|c\+\+|m|mm)$/i.test(path)).length, sha256: sha256Hex(reconstructedMakefile), workspace_manifest_sha256: workspace.manifest_sha256 }, "DEBUG");
    try {
      const diagnosticsDir = join(cacheRoot, "docker-diagnostics");
      mkdirSync(diagnosticsDir, { recursive: true });
      const workspaceEvidenceFile = join(diagnosticsDir, `worker-staging-${planned.recipe_hash.slice(0, 12)}-${randomUUID()}.json`);
      writeFileSync(workspaceEvidenceFile, `${JSON.stringify({ schema: "cdas.worker_staging.v1", recipe_hash: planned.recipe_hash, binding_hash: bindingDigest, manifest_sha256: workspace.manifest_sha256, file_count: workspace.file_count, total_bytes: workspace.total_bytes, source_files: files.map((f) => ({ path: f.path, sha256: f.sha256 })), excluded_credential_file_count: binding.files.filter((f) => isCredentialFile(f.path)).length, access: "working-tree inputs copied directly and digest-verified before mounting the isolated workspace at /work" }, null, 2)}\n`, "utf8");
      logEvent("env.workspace_staged", { recipe: planned.recipe_hash.slice(0, 12), manifest_sha256: workspace.manifest_sha256, file_count: workspace.file_count, bytes: workspace.total_bytes, diagnostics_file: workspaceEvidenceFile });
    } catch (e) { logSwallowed("environment_execution.workspace_staging_diagnostics_failed", e, {}, "WARN"); }
    let dbDataDir: string | null = null;
    let workerSession: SandboxSession | undefined;
    try {
      const manifest = createEnvironmentFetchManifest(planned.recipe, planned.recipe_hash);
      const envDir = join(cacheRoot, "environments", planned.recipe_hash);
      const executionItems = manifest.items;
      const artifactBytes = executionItems.reduce((sum, item) => sum + statSync(join(envDir, item.destination)).size, 0);
      const snapshotBytes = workspace.total_bytes;
      const initialEstimate = estimateEnvironmentResources({ recipe: planned.recipe, snapshotBytes, fetchedArtifactBytes: artifactBytes, expectedOutputBytes: 128 * 1024 * 1024 });
      // Existing history includes policy estimates mislabeled as measured peaks.
      // Preserve those files, but do not use them to select execution limits.
      const estimate = initialEstimate;
      const timeoutFor = (): number | null => {
        const now = Date.parse(systemClock.nowIso());
        const limit = passDeadline === undefined ? estimate.limits.timeout_ms : Math.max(0, passDeadline - now);
        return commandTimeout(limit, now, passDeadline);
      };
      logEvent("env.resource_history.ignored", { reason: "prior records lack trustworthy observed-peak provenance", source: estimate.source });
      logEvent("env.workspace", { snapshot_bytes: snapshotBytes, artifact_bytes: artifactBytes, memory_mb: estimate.limits.memory_mb, cpus: estimate.limits.cpus, timeout_ms: estimate.limits.timeout_ms, limits_hit: estimate.limitations.length || undefined });
      if (estimate.limitations.length) return blocked("RESOURCE_LIMIT", estimate.limitations.join("; "), bindingDigest, planned.recipe_hash, built.image_digest);
      stageOfflineNpmPackages(workspace.dir, envDir, planned.recipe);
      stageOfflineNugetPackages(workspace.dir, envDir, planned.recipe);
      for (const [path, adaptation] of cmakeAdaptations) {
        if (adaptation.replacements.length) {
          try {
            guardedWriteFile("environment_execution.cmake_container_paths", join(workspace.dir, path), adaptation.source);
          } catch (error) {
            dependencyNotes.push(`CDAS could not adapt staged ${path}: ${errorText(error)}.`);
            logSwallowed("environment_execution.cmake_container_paths_failed", error, { path }, "WARN");
            continue;
          }
          dependencyNotes.push(`CDAS adapted staged ${path} for Linux: ${adaptation.replacements.join(", ")}.`);
        }
        if (adaptation.unresolved.length) dependencyNotes.push(`CDAS found host paths without a Linux mapping in ${path}: ${adaptation.unresolved.join(", ")}.`);
        logEvent("env.cmake.container_paths", { path, replacements: adaptation.replacements, unresolved: adaptation.unresolved }, adaptation.unresolved.length ? "WARN" : "INFO");
      }
      const conanName = allPaths.includes("conanfile.txt") ? "conanfile.txt" : "conanfile.py";
      const nativeStaging = stageNativePackages(workspace.dir, nativeFetched, readBound(conanName), conanName);
      if (commandsPlan.harnesses) {
        for (const h of commandsPlan.harnesses) writeTestHarness(workspace.dir, h);
      } else if (commandsPlan.harness) {
        writeTestHarness(workspace.dir, commandsPlan.harness);
      }
      const config = { ...DEFAULT_SANDBOX, image: `cdas-env:${planned.recipe_hash}`, memory_mb: estimate.limits.memory_mb, cpus: estimate.limits.cpus, pids: estimate.limits.pids, tmpfs_mb: estimate.limits.tmpfs_mb };
      const outcomes: EnvironmentExecutionResult["commands"] = [];
      const startIso = systemClock.nowIso();
      const sandboxEnv = { CI: "true", CDAS_TEMP_DIR: "/tmp", TMPDIR: "/tmp", DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER: "1", DOTNET_CLI_HOME: "/tmp", DOTNET_CLI_TELEMETRY_OPTOUT: "1", DOTNET_NOLOGO: "1", DOTNET_SKIP_FIRST_TIME_EXPERIENCE: "1", DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1", HOME: "/tmp", NUGET_PACKAGES: "/work/.nuget/packages", npm_config_audit: "false", npm_config_fund: "false" };
      Object.assign(sandboxEnv, nativeStaging.env);
      if (vcpkgManifestText !== null) {
        const manifestDirectory = join(workspace.dir, ".cdas-native", "vcpkg");
        mkdirSync(manifestDirectory, { recursive: true });
        writeFileSync(join(manifestDirectory, "vcpkg.json"), vcpkgManifestText, { flag: "wx" });
        if (vcpkgConfigurationText !== null) writeFileSync(join(manifestDirectory, "vcpkg-configuration.json"), vcpkgConfigurationText, { flag: "wx" });
        for (const command of commandsPlan.commands) {
          if (command.executable !== "cmake" || command.args[0] !== "-S") continue;
          const vcpkgArgs = vcpkgCmakeIntegrationArgs();
          command.args.push(...vcpkgArgs);
          command.text += ` ${vcpkgArgs.join(" ")}`;
        }
      }
      // Task 7: scripts that insist on a cache folder (CDAS_CACHE_ROOT, NUGET_PACKAGES, DOTNET_CLI_HOME) get fixed folders inside the sandbox.
      let toolchainEnvNames: string[] = [];
      try {
        const tc = detectToolchainEnv(allPaths.filter((p) => p === "package.json" || (p.endsWith("/package.json") && !p.includes("node_modules/"))), readBound);
        if (tc.env_names.length > 0) {
          for (const d of TOOLCHAIN_ENV_DIRS) mkdirSync(join(workspace.dir, d), { recursive: true });
          Object.assign(sandboxEnv, tc.env);
          toolchainEnvNames = tc.env_names;
        }
        dependencyNotes.push(...tc.notes);
      } catch (error) {
        logEvent("toolchain_env.failed", { error: error instanceof Error ? error.message : String(error) }, "WARN");
        dependencyNotes.push(`${LIMITED_PREFIX}CDAS could not prepare the cache folders the project's scripts may need (${error instanceof Error ? error.message : String(error)}). The commands ran without them.`);
      }
      // Compute loopback configuration before starting application code. DEDE
      // sessions own one companion set for the worker's lifetime and verify it
      // before every action. The worker joins the first companion's isolated
      // network namespace; subsequent companions join that same namespace.
      // Legacy and migration-backed execution retain the per-command lifecycle
      // below, with run-owned data directories until migrations are exported.
      const dbDetection = detectDbCandidates(args.root, args.deny);
      // Every detected engine gets a companion, in detection order, all sharing the first one's loopback (see createMultiDbBeforeCreateHook).
      const dbCandidates = dbDetection.candidates.filter((c) => c.engine !== "sqlite");
      const dbCandidate = dbCandidates[0];
      const dbNotTested: string[] = [...dbDetection.not_tested];
      const dbCli = dbCandidate ? discoverDocker() : null;
      if (dbCandidate) {
        Object.assign(sandboxEnv, buildDbTargetEnvAll(dbCandidates));
        const dbDataRoot = dirname(workspace.dir);
        await cleanupStaleDatabaseDirectories(dbDataRoot, dbCli!);
        const dbRunId = randomUUID();
        dbDataDir = databaseRunDataDirectory(workspace.dir, planned.recipe_hash, dbRunId);
        mkdirSync(dbDataDir);
        try {
          writeFileSync(join(dbDataDir, ".cdas-owner.json"), `${JSON.stringify({ schema: "cdas.db_run_owner.v1", run_id: dbRunId, owner_pid: process.pid, created_at: systemClock.nowIso(), recipe_hash: planned.recipe_hash })}\n`, { flag: "wx" });
        } catch (error) {
          rmSync(dbDataDir, { recursive: true, force: true });
          throw new Error(`could not record ownership for the per-run database directory: ${errorText(error)}`);
        }
        logEvent("env.db_data_directory.created", { path: dbDataDir, recipe: planned.recipe_hash.slice(0, 16), run_id: dbRunId, owner_pid: process.pid, storage_root: "configured sandbox scratch parent" });
      }
      const sessionDbOutcomes: { value: DbProvisionOutcome[] } = { value: [] };
      // Migration commands still require an exported, source-bound action adapter.
      // Preserve their existing lifecycle until that adapter is available.
      if (!dbCandidate || !dbDetection.migration) {
        const companions = dbCandidate ? createDbSessionCompanions(dbCandidates, systemClock, dbNotTested, sessionDbOutcomes, dbDataDir ?? undefined) : undefined;
        workerSession = await openSandboxSession({ config, signal: args.signal, environmentPermit: executionPermit, workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256, env: sandboxEnv, argv: ["sh"], timeoutMs: timeoutFor() ?? MIN_COMMAND_MS, maxOutputBytes: 1024 * 1024 }, undefined, runLogLogger, Math.max(1, (args.deadlineMs ?? Date.parse(systemClock.nowIso()) + runBudgetMs(process.env.CDAS_RUN_BUDGET_MS)) - Date.parse(systemClock.nowIso())), companions);
      } else if (dbCandidate) dependencyNotes.push("Migration-backed companion execution uses the existing per-command lifecycle; exported migration session acceptance remains pending.");
      const runReview: typeof runInSandbox = workerSession ? spec => workerSession!.run(spec) : runInSandbox;
      if (nativeStaging.pre.length) {
        const owners = resolutionForRecipe.units.filter(u => u.ecosystem === "cmake" || u.ecosystem === "make");
        commandsPlan.commands.unshift(...nativeStaging.pre.map(step => scopeStage15Command(step, owners, step.purpose ?? "prepare")));
      }
      const stage0Profile = requireStage0Dede(args.root).dede!;
      const fetchedVcpkg = nativeFetched.find(item => item.tool === "vcpkg" && item.status === "FETCHED" && item.tree_sha256);
      const resolvedNativeProfile = fetchedVcpkg && vcpkgManifestText
        ? resolveCmakeVcpkgExecutionProfile(stage0Profile, vcpkgManifestText, `sha256:${fetchedVcpkg.tree_sha256!.replace(/^sha256:/, "")}`)
        : null;
      const sharedProfile = resolveOverlayLockRequirements(resolvedNativeProfile ?? stage0Profile, dependencyOverlays);
      if (resolvedNativeProfile && fetchedVcpkg) {
        const stage0 = requireStage0Dede(args.root);
        logEvent("dede.consumer.used", { consumer: "native-vcpkg-execution-plan", review_id: stage0.review_id, artifact: stage0.dede_export?.path, digest: stage0.dede_export?.digest, environment_artifact: stage0.dede_environment_export?.path, environment_digest: stage0.dede_environment_export?.digest, source_binding_digest: stage0.source_binding_digest, provider: "vcpkg", provider_revision: fetchedVcpkg.provider_revision ?? null, manifest_digest: sha256Hex(vcpkgManifestText!), asset_tree_digest: fetchedVcpkg.tree_sha256, validation: "VERIFIED", evidence: "Stage 0 CMake declarations mapped to fetched provider manifest; installation remains a required worker action" }, "DEBUG");
      }
      const nativeProviderRecords: Array<Record<string, unknown>> = nativeFetched.map(({ tool, status, pinned, provider_revision, tree_sha256 }) => ({ tool, status, pinned, provider_revision: provider_revision ?? null, asset_tree_sha256: tree_sha256 ?? null }));
      const nativeProviderOverlays = vcpkgManifestText === null ? {} : {
        ".cdas-native/vcpkg/vcpkg.json": vcpkgManifestText,
        ...(vcpkgConfigurationText === null ? {} : { ".cdas-native/vcpkg/vcpkg-configuration.json": vcpkgConfigurationText }),
      };
      const nativeProviderGenerated = Object.keys(nativeProviderOverlays);
      const harnesses = commandsPlan.harnesses ?? (commandsPlan.harness ? [commandsPlan.harness] : []);
      const harnessOverlays = Object.fromEntries(harnesses.map(h => [h.harness_path, renderTestHarness(h)]));
      const workerOverlays = mergeStage15Overlays([
        { name: "dependency", files: dependencyOverlays },
        { name: "native-provider", files: nativeProviderOverlays },
        { name: "test-harness", files: harnessOverlays },
      ], new Set(reader.files), intake.review_id);
      const dedeExecution = await createDedeExecution({
        profile: sharedProfile, root: args.root, deny: args.deny ?? [], storage: currentDedeReview()?.storage ?? cacheRoot,
        ...(workerSession ? { sandboxRunner: runReview } : {}),
        commands: commandsPlan.commands, action, overlays: workerOverlays, selections: args.toolchainSelections ?? {}, exclusions: sharedResolution.exclusions, generated: [...generatedLocks.map(lock => lock.lockfile), ...nativeProviderGenerated, ...harnesses.map(h => h.harness_path)], provisioning: planned.recipe,
        provenance: {
          ...dedeExecutionRequest(args, args.toolchainSelections ?? {}, sharedProfile),
          requestedImage: planned.recipe.baseImage,
          generatedLocks,
          nativeProviderRecords,
          resolvedPackages: resolvedPackageEvidence(planned.recipe, sharedProfile),
          nativeDependencyAcquisitions: nativeItems,
          nativeDependencyNotes: nativeNotes,
        },
        sandbox: { config, signal: args.signal, environmentPermit: executionPermit, workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256, env: sandboxEnv, timeoutMs: timeoutFor() ?? MIN_COMMAND_MS, maxOutputBytes: 1024 * 1024 },
      });
      for (const step of dedeExecution ? [] : nativeStaging.pre) {
        const tStep = systemClock.nowIso();
        const stepRun = await runReview({ config, signal: args.signal, environmentPermit: executionPermit, purpose: `native dependency preparation: ${step.text}`, workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256,
          argv: [step.executable, ...step.args], env: sandboxEnv, timeoutMs: timeoutFor() ?? MIN_COMMAND_MS, maxOutputBytes: 1024 * 1024 }, undefined, runLogLogger);
        logCommand(step.text, stepRun, tStep);
        outcomes.push({ command: step.text, outcome: stepRun.outcome, exit_code: stepRun.exit_code, stdout: stepRun.stdout, stderr: stepRun.stderr, reasons: stepRun.reasons });
      }
      const hasNugetLocks =planned.recipe.ecosystems.some((p) => p.name === "dotnet" && p.packageSets.length > 0);
      let commandsCompleted = 0;
      // Run-level budget (see runBudgetMs): the ecosystems still waiting keep their reserve, so this pass stops early enough for them.
      const runtimeNotTested: NotTestedProject[] = [];
      const cmakeConfigurations: CmakeObservation[] = [];
      const cmakeCompileContexts: Array<{ paths: NonNullable<ReturnType<typeof cmakeConfigurePaths>>; observation: CmakeObservation }> = [];
      const boundFileDigests = new Map(binding.files.map(file => [file.path, file.sha256]));
      let skippedCommands = 0;
      let toolGaps: string[] | null = null;
      const imageEcosystems = planned.recipe.ecosystems.map((p) => p.name);
      // Is the program in this image? One tiny container run per program, remembered for the rest of the run. `command -v` exits 0 (found) or 3 (not found; the `|| exit 3` below);
      // anything else, including 127 when sh itself is missing, says nothing about the program, so the command is then run as before.
      const probed = new Map<string, boolean>();
      const failedMakeAudits = new Set<string>();
      const hasProgram = async (exe: string): Promise<boolean> => {
        const known = probed.get(exe);
        if (known !== undefined) return known;
        let present = true;
        try {
          const probe = await runReview({ config, signal: args.signal, environmentPermit: executionPermit, purpose: `check required executable availability: ${exe}`, workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256,
            argv: ["sh", "-c", 'command -v "$1" >/dev/null 2>&1 || exit 3', "cdas-probe", exe], env: sandboxEnv, timeoutMs: 15_000, maxOutputBytes: 4096 }, undefined, runLogLogger);
          if (probe.outcome === "EXITED" && probe.exit_code === 3) present = false;
          else if (probe.outcome !== "EXITED" || probe.exit_code !== 0) logEvent("env.probe_inconclusive", { program: exe, outcome: probe.outcome, exit_code: probe.exit_code }, "WARN");
        } catch (e) { logSwallowed("environment_execution.program_probe_failed", e, { program: exe }, "WARN"); }
        probed.set(exe, present);
        logEvent("env.probe", { program: exe, present, image_ecosystems: imageEcosystems.join(",") }, present ? "INFO" : "WARN");
        return present;
      };
      for (const i of dedeExecution?.commandOrder ?? commandsPlan.commands.map((_, index) => index)) {
        const command = commandsPlan.commands[i]!;
        const tCmd = systemClock.nowIso();
        const commandUnits = command.scope?.units ?? [];
        if (command.executable === "make" && commandUnits.some(unit => failedMakeAudits.has(unit))) {
          outcomes.push({ command: command.text, ...(command.scope ? { purpose: command.scope.purpose } : {}), outcome: "PREREQUISITE_BLOCKED", exit_code: null, stdout: "", stderr: "", reasons: ["GNU Make preflight failed; build/test target was not run"] });
          skippedCommands += 1;
          continue;
        }
        if (!(await hasProgram(command.executable))) {
          const nt = ecosystemMismatch(command.executable, imageEcosystems, command.text);
          logEvent("env.not_tested", { project: nt.project, code: nt.code, reason: nt.reason }, "WARN");
          if (command.executable === "node" && command.args[0] === ".cdas-tools/audit_cdas_cpp_makefile.mjs") for (const unit of commandUnits) failedMakeAudits.add(unit);
          runtimeNotTested.push(nt); skippedCommands += 1;
          continue;
        }
        if (timeoutFor() === null) {
          const nt = timeBudgetSkip(`"${command.text}"`, args.runBudgetMs ?? runBudgetMs(process.env.CDAS_RUN_BUDGET_MS));
          logEvent("env.not_tested", { project: nt.project, code: nt.code }, "WARN");
          runtimeNotTested.push(nt); skippedCommands += 1;
          continue;
        }
        if (!dedeExecution && command.executable === "dotnet" && (command.args[0] === "build" || command.args[0] === "test")) {
          const projArg = command.args[1] && !command.args[1].startsWith("-") ? [command.args[1]] : [];
          const feedArgs = hasNugetLocks ? ["--source", "/work/.nuget/feed", "--packages", "/work/.nuget/packages"] : [];
          const restoreArgs = ["restore", ...projArg, ...feedArgs];
          const restoreRun = await runReview({ config, signal: args.signal, environmentPermit: executionPermit, purpose: `restore locked dependencies before ${command.text}`, workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256,
            argv: ["dotnet", ...restoreArgs], env: sandboxEnv, timeoutMs: timeoutFor() ?? MIN_COMMAND_MS, maxOutputBytes: 1024 * 1024 }, undefined, runLogLogger);
          logCommand(`dotnet ${restoreArgs.join(" ")}`, restoreRun, tCmd);
          outcomes.push({ command: `dotnet ${restoreArgs.join(" ")}`, outcome: restoreRun.outcome, exit_code: restoreRun.exit_code, stdout: restoreRun.stdout, stderr: restoreRun.stderr, reasons: restoreRun.reasons });
          if (restoreRun.outcome !== "EXITED" || restoreRun.exit_code !== 0) continue;
        }
        const cmakePaths = cmakeConfigurePaths(command);
        const presetIndex = command.args.indexOf("--preset");
        const configurePreset = presetIndex >= 0 ? command.args[presetIndex + 1] : undefined;
        const cmakeContext = cmakePaths ? {
          ...(configurePreset ? { preset: configurePreset } : {}),
          unit_ids: command.scope?.units ?? [], command: command.text, command_index: i, source_binding: bindingDigest,
          recipe: planned.recipe_hash, execution_image: built.image_digest,
        } : undefined;
        if (cmakePaths) {
          try { requestCmakeCodemodel(workspace.dir, cmakePaths); }
          catch (error) { logSwallowed("env.cmake.query_unavailable", error, {}, "WARN"); }
        }
        const dbOutcomeOut: { value: DbProvisionOutcome[] } = workerSession ? sessionDbOutcomes : { value: [] };
        let run: Awaited<ReturnType<typeof runInSandbox>>;
        try {
          // Diagnostic for TASKS-LIVE 10g/10n/10t (dotnet lost from PATH inside `npm test`): record exactly what CDAS hands the container for this command. Values only for PATH-related names; no secrets are in this env.
          logEvent("env.command.sandbox_env", { command: command.text, argv: [command.executable, ...command.args].join(" "), env_names: Object.keys(sandboxEnv).sort().join(","), path_override: (sandboxEnv as Record<string, string>).PATH ?? "unset (image PATH applies)", dotnet_root: (sandboxEnv as Record<string, string>).DOTNET_ROOT ?? "unset (image value applies)" }, "INFO");
          const sandbox = { config, signal: args.signal, environmentPermit: executionPermit, workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256, env: sandboxEnv,
            timeoutMs: timeoutFor() ?? MIN_COMMAND_MS, maxOutputBytes: 1024 * 1024,
            ...(dbCandidate && dbCli && !workerSession ? { beforeCreate: createMultiDbBeforeCreateHook(dbCli, dbCandidates, systemClock, dbNotTested, dbOutcomeOut, dbDataDir ?? undefined) } : {}) };
          if (dedeExecution) {
            try { run = await dedeExecution.execute(i, sandbox, () => dbOutcomeOut.value.map(value => ({ engine: value.engine, ready: value.handle.ready, image: value.handle.image, requestedImage: value.readiness?.requestedImage ?? null, startedAt: value.readiness?.startedAt ?? null, endedAt: value.readiness?.endedAt ?? null, reasons: value.handle.reasons }))); }
            catch (error) {
              if (cmakeContext) cmakeConfigurations.push({ ...cmakeContext, status: "CONFIGURE_NOT_RUN", reason: errorText(error) });
              outcomes.push({ command: command.text, ...(command.scope ? { purpose: command.scope.purpose } : {}), outcome: "PREREQUISITE_BLOCKED", exit_code: null, stdout: "", stderr: "", reasons: [errorText(error)] });
              skippedCommands += 1;
              continue;
            }
          } else run = await runReview({ ...sandbox, purpose: `${action} project command: ${command.text}`, argv: [command.executable, ...command.args] }, undefined, runLogLogger);
        } finally {
          // Always remove the companions, even if the run throws (they have no --rm).
          if (!workerSession && dbOutcomeOut.value.length && dbCli) await teardownDbCompanions(dbCli, dbOutcomeOut.value);
        }
        if (cmakePaths && cmakeContext) {
          if (run.outcome === "EXITED" && run.exit_code === 0) {
            const observation = observeCmakeConfiguration(workspace.dir, cmakePaths, boundFileDigests, cmakeContext);
            const threads = dedeProfile.projects.filter(project => cmakeContext.unit_ids.includes(project.id)
              && project.details?.dependencySetup?.kind === "none"
              && dedeProfile.declarations?.some(declaration => declaration.subject === project.id && declaration.kind === "cmake.find_package" && declaration.value === "Threads"));
            if (threads.length) observation.native_capabilities = threads.map(project => ({ name: "Threads", status: "CONFIGURE_SATISFIED", manifest: project.manifest.path }));
            cmakeConfigurations.push(observation);
            cmakeCompileContexts.push({ paths: cmakePaths, observation });
          } else {
            cmakeConfigurations.push({ ...cmakeContext, status: "CONFIGURE_FAILED", reason: run.stderr.split(/\r?\n/).find(line => /cannot find source file|could not find package/i.test(line))?.trim() ?? run.reasons[0] ?? `${run.outcome}, exit ${String(run.exit_code)}` });
          }
        }
        if (command.text === "Record installed vcpkg package names, versions, and triplets" && run.outcome === "EXITED" && run.exit_code === 0) {
          const provider = nativeProviderRecords.find(record => record.tool === "vcpkg");
          if (provider) {
            provider.installed_package_list_sha256 = sha256Hex(run.stdout);
            provider.installed_packages = run.stdout.split(/\r?\n/).map(line => line.trim()).filter(Boolean).slice(0, 1000);
            const installed = nativeInstalledTreeDigest(join(workspace.dir, ".cdas-native", "vcpkg", "vcpkg_installed"));
            if (installed.ok) {
              provider.installed_tree_sha256 = installed.sha256;
              provider.installed_tree_file_count = installed.files;
              logEvent("env.native.install_verified", { review_id: intake.review_id, provider_revision: provider.provider_revision, manifest_digest: vcpkgManifestText ? sha256Hex(vcpkgManifestText) : null, installed_tree_sha256: installed.sha256, installed_tree_file_count: installed.files, package_list_sha256: provider.installed_package_list_sha256 }, "INFO");
            } else {
              provider.installation_hash_status = "UNAVAILABLE";
              provider.installation_hash_reason = installed.reason;
              logEvent("env.native.install_hash_unavailable", { review_id: intake.review_id, reason: installed.reason }, "WARN");
              dependencyNotes.push(`CDAS installed vcpkg packages, but could not hash the installed tree: ${installed.reason}.`);
            }
          }
        }
        logCommand(command.text, run, tCmd);
        outcomes.push({ command: command.text, ...(command.scope ? { purpose: command.scope.purpose } : {}), outcome: run.outcome, exit_code: run.exit_code, stdout: run.stdout, stderr: run.stderr, reasons: run.reasons });
        if (command.executable === "node" && command.args[0] === ".cdas-tools/audit_cdas_cpp_makefile.mjs" && (run.outcome !== "EXITED" || run.exit_code !== 0)) {
          for (const unit of commandUnits) failedMakeAudits.add(unit);
          logEvent("environment_execution.cpp_makefile_audit_failed", { review_id: currentStage0()?.review_id, units: commandUnits, outcome: run.outcome, exit_code: run.exit_code, reasons: run.reasons }, "ERROR");
        }
        commandsCompleted += 1;
        if (command.text === "npm test" && cdasSelfTestSkip(readBound)) {
          const skipped = skippedTestLines(run.stdout, run.stderr);
          if (skipped.length) {
            logEvent("env.tests_not_run", { count: skipped.length, reason: "docker_or_machine_paths_not_available_in_sandbox" }, "WARN");
            const note = skippedTestNote(run.stdout, run.stderr);
            dependencyNotes.push(`${LIMITED_PREFIX}${note}${skipped.length ? ` ${skipped.join(" | ")}` : ""} Run them on the CDAS machine with: npx vitest run`);
          }
        }
        // D-Q1 follow-up: once dependencies are installed/restored (i===0, the step that just ran), apply the
        // repo's own migrations against a fresh companion bound to the same `dbDataDir`, before any later build/test
        // command's own fresh companion reads from it. Best-effort: a failed migration is recorded as
        // `db_not_tested`, never as a failed build.
        const migrationNeedsDotnet = dbDetection.migration?.command[0] === "dotnet";
        if (i === 0 && run.outcome === "EXITED" && run.exit_code === 0 && dbCandidate && dbCli && dbDetection.migration && migrationNeedsDotnet && !planned.recipe.ecosystems.some((p) => p.name === "dotnet")) {
          // The migration runner is dotnet, but this image holds no dotnet (a node-only recipe): running it can only fail with "dotnet: not found".
          const m = dbDetection.migration;
          dbNotTested.push(`NOT_TESTED.DOTNET_UNAVAILABLE: the ${m.runner} migration (${m.path}) was not run because the environment built for this run has no dotnet. The code was reviewed from source instead.`);
          logEvent("env.not_tested", { project: m.path, code: "NOT_TESTED.DOTNET_UNAVAILABLE", reason: "migration needs dotnet, image has none" }, "WARN");
        } else if (i === 0 && run.outcome === "EXITED" && run.exit_code === 0 && dbCandidate && dbCli && dbDetection.migration) {
          const m = dbDetection.migration;
          const tMig = systemClock.nowIso();
          const migOutcomeOut: { value: DbProvisionOutcome[] } = { value: [] };
          let migRun: Awaited<ReturnType<typeof runInSandbox>>;
          try {
            migRun = await runReview({ config, signal: args.signal, environmentPermit: executionPermit, purpose: `apply discovered database migration ${m.path}`, workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256,
              argv: [...m.command], env: sandboxEnv, timeoutMs: timeoutFor() ?? MIN_COMMAND_MS, maxOutputBytes: 1024 * 1024,
              beforeCreate: createMultiDbBeforeCreateHook(dbCli, dbCandidates, systemClock, dbNotTested, migOutcomeOut, dbDataDir ?? undefined) }, undefined, runLogLogger);
          } finally {
            if (migOutcomeOut.value.length) await teardownDbCompanions(dbCli, migOutcomeOut.value);
          }
          logCommand(m.command.join(" "), migRun, tMig);
          if (migRun.outcome !== "EXITED" || migRun.exit_code !== 0) {
            dbNotTested.push(`${m.runner} migration (${m.path}) did not complete (${migRun.outcome}, exit ${String(migRun.exit_code)}); the companion DB may be unmigrated for later commands`);
          }
        }
        if (run.outcome !== "EXITED" || run.exit_code !== 0) {
          // A failure or timeout in any run (single or mixed language): say which tools the image lacks, once. A possible cause only; the command's own status stands.
          if (toolGaps === null) {
            toolGaps = [];
            for (const tool of TOOL_GAP_CANDIDATES) if (!(await hasProgram(tool))) toolGaps.push(tool);
            if (toolGaps.length) {
              logEvent("env.tool_gaps", { gaps: toolGaps.join(","), after: command.text, image_ecosystems: imageEcosystems.join(",") }, "WARN");
              dependencyNotes.push(`${LIMITED_PREFIX}"${command.text}" ${run.outcome === "TIMEOUT" ? "timed out" : "failed"} in an image without ${toolGaps.join(", ")}. If the project's own tests use ${toolGaps.length === 1 ? "it" : "them"}, that may be the cause; this is not proven.`);
            }
          }
          if (dedeExecution) {
            // Exact exported prerequisites block dependents. An ordinary action
            // failure does not remove independent projects from the denominator.
            if (run.outcome !== "EXITED" || args.signal?.aborted) break;
            continue;
          }
          const nextCmd = commandsPlan.commands[i + 1];
          // The generated script checks what a Node build wrote, so it is skipped only after a failed Node build; a failed .NET build says nothing about it.
          if (!nextCmd || (nextCmd.text.includes(".cdas-test-harness") && command.executable === "npm")) break;
        }
      }
      // A built ASP.NET web project is published once more into the CDAS cache, so the adversarial tools can start it in this same
      // environment image when the repository has no .cdas/adversary.json. A failed publish is a note; the build result is unchanged.
      if (planned.recipe.ecosystems.some((p) => p.name === "dotnet") && outcomes.every((o) => o.outcome === "EXITED" && o.exit_code === 0)) {
        const { publish: webProjects, excluded_fixtures: fixtureWeb, filter_error: publishFilterError } = publishableWebProjects(allPaths, (p) => readBound(p));
        if (fixtureWeb.length) logEvent("env.publish_fixtures_excluded", { projects: fixtureWeb.length });
        if (publishFilterError !== undefined) {
          logEvent("env.publish_filter_failed", { reason: publishFilterError }, "WARN");
          dependencyNotes.push(`${LIMITED_PREFIX}NOT_PERFORMED: the step that publishes web projects for the adversarial tools could not choose which projects to publish (${publishFilterError}); nothing was published.`);
        }
        const apps: BuiltApp[] = [];
        for (const proj of webProjects) {
          const name = proj.replace(/\.csproj$/i, "").replace(/[^A-Za-z0-9._-]/g, "_");
          const tPub = systemClock.nowIso();
          const pub = await runReview({ config, signal: args.signal, environmentPermit: executionPermit, purpose: `publish application for integration tests: ${proj}`, workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256,
            argv: ["dotnet", "publish", proj, "--no-restore", "-c", "Debug", "-o", `/work/.cdas-app/${name}`], env: sandboxEnv, timeoutMs: timeoutFor() ?? MIN_COMMAND_MS, maxOutputBytes: 1024 * 1024 }, undefined, runLogLogger);
          logCommand(`dotnet publish ${proj} (for the adversarial tools)`, pub, tPub);
          const dll = `${posix.basename(proj).replace(/\.csproj$/i, "")}.dll`;
          const out = join(workspace.dir, ".cdas-app", name);
          if (pub.outcome !== "EXITED" || pub.exit_code !== 0 || !existsSync(join(out, dll))) {
            dependencyNotes.push(`${LIMITED_PREFIX}publishing ${proj} for the adversarial tools failed (${pub.outcome}, exit ${String(pub.exit_code)}); those tools cannot start it until a build publishes it.`);
            continue;
          }
          apps.push({ project: proj, name, dll, dir: out });
        }
        if (apps.length) {
          try { saveBuiltApps(resolveCacheRootLogged(), bindingDigest, planned.recipe, planned.recipe_hash, built.image_digest, apps); }
          catch (error) { logSwallowed("environment_execution.nuget_source_failed_2", error);  dependencyNotes.push(`${LIMITED_PREFIX}the published web apps could not be saved for the adversarial tools: ${(error as Error).message}`); }
        }
      }
      for (const { paths, observation } of cmakeCompileContexts) {
        const compilation = observation.compilation;
        if (!compilation || compilation.status !== "OBSERVED") continue;
        const timeout = timeoutFor();
        if (!compilation.paths.length || timeout === null || args.signal?.aborted) {
          compilation.semantic = { analyzer: null, status: "NOT_PERFORMED", processed: [],
            reasons: [!compilation.paths.length ? "No uniquely bound translation units" : "Run budget exhausted or request cancelled"] };
          continue;
        }
        const current = observeCmakeConfiguration(workspace.dir, paths, boundFileDigests, observation).compilation;
        if (current?.digest !== compilation.digest || current.paths.join("\0") !== compilation.paths.join("\0")) {
          compilation.semantic = { analyzer: null, status: "COMPILE_CONTEXT_CHANGED", processed: [], reasons: ["Compilation database or source changed after configuration"] };
          continue;
        }
        const clang = built.build?.probe.find(probe => probe.component === "clang" && probe.status === "PASS");
        const analyzer = "/opt/clang/bin/clang-check";
        const argv = [analyzer, "-p", posix.join("/work", paths.build), ...compilation.paths.map(path => posix.join("/work", path))];
        try {
          const check = await runReview({ config, signal: args.signal, environmentPermit: executionPermit, workspaceDir: workspace.dir,
            workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256, env: sandboxEnv,
            argv, purpose: "Clang compilation-context semantic checks", timeoutMs: Math.min(timeout, 60_000), maxOutputBytes: 64 * 1024 }, undefined, runLogLogger);
          const ok = check.outcome === "EXITED" && check.exit_code === 0;
          const unavailable = check.outcome === "SPAWN_ERROR" || check.exit_code === 126 || check.exit_code === 127;
          compilation.semantic = { analyzer: clang?.actual ? `clang-check ${clang.actual}` : "clang-check",
            status: ok ? "PROCESSED" : unavailable ? "ANALYZER_UNAVAILABLE" : "ANALYSIS_FAILED", processed: ok ? compilation.paths : [],
            reasons: ok ? [] : [`${check.outcome}, exit ${String(check.exit_code)}`, ...check.reasons], command: argv };
        } catch (error) {
          compilation.semantic = { analyzer: "clang-check", status: "ANALYSIS_FAILED", processed: [], reasons: [errorText(error)], command: argv };
        }
      }
      const endIso = systemClock.nowIso();
      const elapsedMs = Math.max(1, Date.parse(endIso) - Date.parse(startIso));
      // A command that was not started (program missing, no time left) is NOT TESTED: it neither fails the run nor counts as passed.
      // When nothing at all could be started, the run did not test anything, which is NOT_APPLICABLE, never EXECUTED.
      const nothingStarted = skippedCommands > 0 && commandsCompleted === 0;
      let passed = !nothingStarted && skippedCommands === 0 && commandsCompleted === commandsPlan.commands.length && outcomes.every((run) => run.outcome === "EXITED" && run.exit_code === 0);
      const allNotTested = [...(commandsPlan.not_tested ?? []), ...runtimeNotTested];
      // Wall time is measured; memory/PID/tmpfs peaks are not. Never feed
      // estimated limits back into a database of claimed observed peaks.
      logEvent("env.resources.unmeasured", { elapsed_ms: elapsedMs, peak_memory_mb: "not-measured", peak_pids: "not-measured", peak_tmpfs_mb: "not-measured", estimate_source: estimate.source });
      const sessionResult = await workerSession?.close();
      if (sessionResult && sessionResult.outcome !== "EXITED") passed = false;
      if (sessionResult && !sessionResult.evidence.cleanup_verified) {
        return { ok: false, text: canonicalJson({
          ...result(action, "BLOCKED", ["Worker session cleanup unverified"], bindingDigest, planned.recipe_hash, built.image_digest),
          cleanup_unverified: true, image_progress: imageProgress, ...(containerBuildOutput ? { container_build_output: containerBuildOutput } : {}), commands: outcomes, cmake_configurations: cmakeConfigurations,
        }) };
      }
      const environmentExport = await dedeExecution?.finish(sessionResult, cmakeConfigurations);
      const response: EnvironmentExecutionResult = {
        ...(environmentExport && dedeExecution ? { environment_specification: { initial: dedeExecution.initialExport.path, final: environmentExport.path } } : {}),
        ...(sessionResult?.evidence.session ? { worker_session: { container_id: sessionResult.evidence.session.container_id, cleanup_verified: sessionResult.evidence.cleanup_verified } } : {}),
        schema: "cdas.environment_execution_result.v1",
        action,
        status: nothingStarted ? "NOT_APPLICABLE" : passed ? "EXECUTED" : "EXECUTION_FAILED",
        binding_hash: bindingDigest,
        recipe_hash: planned.recipe_hash,
        image_digest: built.image_digest,
        ...(containerBuildOutput ? { container_build_output: containerBuildOutput } : {}),
        ...(cmakeConfigurations.length ? { cmake_configurations: cmakeConfigurations } : {}),
        image_progress: { ...imageProgress, decision: outcomes.some(command => command.outcome !== "PREREQUISITE_BLOCKED") ? "COMMANDS_RECORDED" : imageProgress.decision },
        toolchains: managed.records.filter((r) => planned.recipe.ecosystems.some((p) => p.requirements.some((c) => c.version === r.selected_version))).map((r) => {
          const tool = r.component_id.startsWith("dotnet-sdk-") ? "dotnet" : r.component_id.split("-")[0];
          const actual = dedeExecution ? dedeExecution.runtimeRecords.find(record => record.tool === tool)?.version ?? null : outcomes.some(c => c.outcome === "EXITED") ? r.selected_version : null;
          return { ...r, executed_version: actual, relationship: actual && actual !== r.selected_version ? "SUBSTITUTED" as const : r.relationship, image_digest: built.image_digest };
        }),
        commands: outcomes,
        reasons: [...(nothingStarted ? outcomes.flatMap(command => command.reasons).slice(0, 12) : passed ? [] : ["one or more approved sandbox commands failed or did not complete"]), ...allNotTested.map((n) => `${n.code}: ${n.project} was not built or run (${n.reason})`)],
        ...(followUpDirections && followUpDirections.length > 0 ? { follow_up_directions: followUpDirections } : {}),
        ...(commandsPlan.harness ? { test_harness: commandsPlan.harness } : {}),
        ...(dependencyNotes.length || nativeNotes.length ? { dependency_notes: [...dependencyNotes, ...nativeNotes] } : {}), ...(nativeItems.length ? { native_dependencies: nativeItems } : {}),
        ...(generatedLocks.length ? { generated_locks: generatedLocks } : {}),
        ...(dbNotTested.length ? { db_not_tested: dbNotTested } : {}),
        ...(allNotTested.length ? { not_tested: allNotTested } : {}),
        ...(commandsPlan.not_tested?.length ? { static_review: await cppStaticReview(args.root, args.deny) } : {}),
        ...(toolGaps && toolGaps.length ? { tool_gaps: toolGaps } : {}),
        ...(toolchainEnvNames.length ? { env_names: toolchainEnvNames } : {}),
      };
      logEvent("env.result", {
        status: response.status,
        commands: outcomes.length,
        failed: outcomes.filter((o) => o.outcome !== "PREREQUISITE_BLOCKED" && (o.outcome !== "EXITED" || o.exit_code !== 0)).length,
        prerequisite_blocked: outcomes.filter((o) => o.outcome === "PREREQUISITE_BLOCKED").length,
        ms: Date.parse(systemClock.nowIso()) - Date.parse(t0),
      }, passed ? "INFO" : "WARN");
      return { ok: passed, text: canonicalJson(response) };
    } finally {
      await workerSession?.close();
      if (dbDataDir) {
        try {
          rmSync(dbDataDir, { recursive: true, force: true });
          if (existsSync(dbDataDir)) throw new Error("directory remains after removal");
          logEvent("env.db_data_directory.cleanup", { path: dbDataDir, verified_absent: true });
        } catch (e) {
          logEvent("env.db_data_directory.cleanup", { path: dbDataDir, verified_absent: false, condition: "CLEANUP_UNVERIFIED", error: errorText(e) }, "ERROR");
          logSwallowed("environment_execution.db_data_directory_cleanup_failed", e, { path: dbDataDir }, "WARN");
        }
      }
      workspace.destroy();
    }
  } catch (error) {
    if (args.signal?.aborted) {
      const detail = error instanceof Error ? error.message : String(error);
      const callerReason = args.signal.reason instanceof Error ? args.signal.reason.message : String(args.signal.reason ?? "caller cancelled the request");
      return blocked("BLOCKED", `Stage 15 was cancelled by the caller (${callerReason}). CDAS stopped the active step and cleaned up its resources. ${detail}`);
    }
    if (error instanceof GitSafetyError || error instanceof InventoryError || error instanceof Error) return blocked("BLOCKED", error.message);
    logEvent("env.error", { error: String(error) }, "ERROR");
    throw error;
  }
}
