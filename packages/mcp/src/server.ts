import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readdirSync, statSync } from "node:fs";
import { normalizeInRoot } from "@cdas/store";
import { isAbsolute, join, relative, resolve } from "node:path";
import { z } from "zod";
import { canonicalJson, logSwallowed, sha256Hex, systemClock } from "@cdas/core";
import { resolveNvdKey, createToolchainManager, baselineToolchainInventory, withDockerActionRoot } from "@cdas/runner";
import { resolveCacheRoot } from "./cache-root.js";
import { MUTATION_FAMILIES } from "@cdas/adversary";
import { endpointCoverageTool, mutateTool, type AdversaryLocation, runAdversarialTool, testAuthorizationTool, testBufferTool, testConcurrencyTool, testContractTool, testCrashTool, testOfflineLicenseTool, testTransportTool, testWebhooksTool, testWorkflowTool } from "./adversary.js";
import { NO_CONFIG, persistTempDirectory, type LoadedConfig } from "./config.js";
import { contextTool } from "./context.js";
import { attackGraphTool, traceDataflowTool } from "./dataflow.js";
import { environmentExecutionTool } from "./environment-execution.js";
import type { AskPlatformScope } from "./environment-windows.js";
import { acknowledgeSubmissionTool, recordInceptionSnapshotTool, submissionReportTool } from "./intake.js";
import { inventoryTool } from "./inventory.js";
import { environmentPlanTool, stage0PreflightTool } from "./environment.js";
import { pythonAnalysisTool } from "./python.js";
import { planChallengeTool } from "./planChallenge.js";
import { sandboxTool } from "./sandbox.js";
import { chainFindingsTool, runPocTool, validateFindingTool } from "./stage12.js";
import { evaluateDesignTool, evaluateDesignSpec } from "./stage13.js";
import { supplyChainReviewSpec, supplyChainReviewTool } from "./stage11.js";
import {
  requestHumanDecisionSpec,
  requestHumanDecisionTool,
  submitHumanDecisionSpec,
  submitHumanDecisionTool,
  verifyReleaseAuthorizationSpec,
  verifyReleaseAuthorizationTool,
  getDecisionReceiptSpec,
  getDecisionReceiptTool,
  revokeDecisionSpec,
  revokeDecisionTool,
} from "./stage14.js";
import { viewReportsSpec, viewReportsTool } from "./report-viewer.js";
import { recordAndReportDetailed, recordForRoot, saveSweep } from "./report-record.js";
import { activeRun, beginRun, endRun, runRecord } from "./run-state.js";
import { buildId, loadedDedeArtifact } from "./build-id.js";
import { buildResultFromTest } from "./build-from-test.js";
import { TOOL_DEDE } from "./tool-purpose.js";
import { getStatus, TOOL_NAMES } from "./status.js";
import { configureRunLog, logEvent, loggedCall, loggingEnabled, runLogDirectory, runLogEnabled } from "./run-log.js";
import { runTestSweep, sweepResultRecord, type SweepEntry, type SweepRegistration } from "./test-sweep.js";
import { SETUP_FORM_PROPERTIES, SETUP_INSTRUCTIONS, SetupSchema, effectiveSetup, saveSetup, setupReport, type SetupInput } from "./setup.js";
import { currentStage0, validateStage0Dede, withStage0 } from "./stage0.js";
import { captureReviewStage0, withDedeReview, dedePolicyIdentity } from "./dede.js";
import { applyRuntimeTempEnvironment, createRuntimeStorageContext, ensureRuntimeDirectory, ensureRuntimeStorage } from "./runtime-paths.js";

/** Shared bounded input schemas: every text input has a maximum length and every list a maximum size (Windows paths are at most 260, long-path forms 1024). */
const ROOT_PATH = z.string().min(1).max(1024);
const REL_PATH = z.string().min(1).max(500);
const ID_TEXT = z.string().min(1).max(200);
const DENY_GLOBS = z.array(z.string().min(1).max(500)).max(1000);
const FINDINGS_PATH = z.string().min(1).max(500).regex(/^[^\/:*?\[\]\\]+(?:\/[^\/:*?\[\]\\]+)*$/).optional().describe("Directory relative to the supplied root to select for findings.");
const FINDINGS_TOOLS = new Set(["cdas_stage0_preflight", "cdas_environment_plan", "cdas_test", "cdas_build", "cdas_inventory", "cdas_get_context", "cdas_analyze_python", "cdas_trace_dataflow", "cdas_get_attack_graph"]);
const PROJECT_DECLARATIONS = /^(?:CMakeLists\.txt|GNUmakefile|[Mm]akefile|meson\.build|package\.json|pyproject\.toml|Cargo\.toml|go\.mod|[^/]+\.(?:sln|csproj|fsproj|vbproj|vcxproj))$/i;
export function discoverProjectRoot(requestedRoot: string): { root: string; findingsPath?: string } {
  const requested = resolve(requestedRoot);
  let candidate = requested;
  while (true) {
    let hasDeclaration = false;
    try { hasDeclaration = readdirSync(candidate, { withFileTypes: true }).some(entry => entry.isFile() && PROJECT_DECLARATIONS.test(entry.name)); }
    catch { return { root: requested }; }
    if (hasDeclaration) {
      const relativeScope = relative(candidate, requested).replace(/\\/g, "/");
      return { root: candidate, ...(relativeScope && relativeScope !== "." ? { findingsPath: relativeScope } : {}) };
    }
    const parent = resolve(candidate, "..");
    if (parent === candidate) return { root: requested };
    candidate = parent;
  }
}
const CMAKE_PRESET = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$/).optional().describe("Explicit CMake configure preset from CMakePresets.json.");
const TOOLCHAIN_INPUT = {
  operation: z.enum(["baseline", "inventory", "updates", "install", "select", "resolve", "revert"]),
  component_id: ID_TEXT.optional(), version: ID_TEXT.optional(),
  check_vulnerabilities: z.boolean().optional(),
  install_updates: z.boolean().optional(),
};
const SweepToolchainSchema = z.strictObject(TOOLCHAIN_INPUT);

export function createServer(config: LoadedConfig = NO_CONFIG): McpServer {
  const server = new McpServer(
    { name: "cdas-codebase-deep-analysis-system", version: "0.0.0" },
    {
      instructions: SETUP_INSTRUCTIONS,
    },
  );
  let liveSetup: SetupInput | null = config.setup ?? null;
  const stage0DenyIdentity = new WeakMap<object, string>();
  if (!process.env.NVD_ENV_FILE && liveSetup?.nvd_env_file) process.env.NVD_ENV_FILE = liveSetup.nvd_env_file;
  let setupPrompted = false;
  // Run log: every tool call is wrapped so its start, end, duration and headline result are recorded. Never a gate.
  configureRunLog({
    enabled: () => loggingEnabled(effectiveSetup(liveSetup).logging),
    dir: () => join(config.cache_dir ?? resolveCacheRoot(), "logs"),
  });
  const registerTool = server.registerTool.bind(server) as (name: string, spec: { inputSchema?: unknown; _meta?: Record<string, unknown> }, handler: (...a: unknown[]) => unknown) => unknown;
  const sweepTools: SweepRegistration[] = [];
  (server as unknown as { registerTool: typeof registerTool }).registerTool = (name, spec, handler) => {
    const dedeRequirement = TOOL_DEDE[name as keyof typeof TOOL_DEDE];
    if (!dedeRequirement) throw new Error(`Missing DEDE declaration for MCP tool ${name}`);
    const registeredSpec = {
      ...spec,
      ...(FINDINGS_TOOLS.has(name) ? { inputSchema: { ...spec.inputSchema as Record<string, unknown>, findings_path: FINDINGS_PATH } } : {}),
      _meta: { ...spec._meta, "cdas/dede": dedeRequirement },
    };
    const wrapped = (...a: unknown[]) => {
      let args = spec.inputSchema ? a[0] as Record<string, unknown> : {};
      const t0 = Date.parse(systemClock.nowIso());
      // After any completed request the project's report is rewritten from every result stored so far. The result is unchanged
      // except that the report's path is added as one more line, so every run ends by showing where its report is.
      return loggedCall(name, args, async () => {
        let root = args.root;
        if (FINDINGS_TOOLS.has(name) && typeof root === "string" && isAbsolute(root)) {
          const suppliedRoot = resolve(root);
          const discovered = discoverProjectRoot(root);
          if (discovered.root !== resolve(root)) {
            const suppliedFindings = typeof args.findings_path === "string" && args.findings_path !== "." ? args.findings_path : undefined;
            const combined = [discovered.findingsPath, suppliedFindings].filter(Boolean).join("/");
            if (combined && (!normalizeInRoot(discovered.root, combined) || normalizeInRoot(discovered.root, combined) !== combined)) {
              throw new Error("INVALID_FINDINGS_PATH: source directory could not be safely mapped under the discovered project root");
            }
            args = { ...args, root: discovered.root, ...(combined ? { findings_path: combined } : {}) };
            a = [args, ...a.slice(1)];
            root = discovered.root;
            logEvent("review.project_root.discovered", { tool: name, supplied_root: suppliedRoot, project_root: discovered.root, findings_path: combined ?? "." }, "DEBUG");
          }
        }
        const deny = args.deny;
        const inheritedIntake = currentStage0();
        const denyIdentity = canonicalJson(Array.isArray(deny) ? deny.filter((x): x is string => typeof x === "string") : []);
        const requestedFindings = (args as { findings_path?: string } | null)?.findings_path
          ?? (typeof root === "string" && inheritedIntake?.root === resolve(root) ? inheritedIntake.findings_path : undefined);
        let intake;
        try {
          let selection: string | undefined;
          if (typeof root === "string" && isAbsolute(root) && requestedFindings && requestedFindings !== ".") {
            const normalized = normalizeInRoot(root, requestedFindings);
            if (!normalized || normalized !== requestedFindings || !statSync(join(root, normalized), { throwIfNoEntry: false })?.isDirectory()) {
              throw new Error("INVALID_FINDINGS_PATH: select an existing directory inside the supplied project root");
            }
            selection = normalized;
          }
          const canReuseIntake = typeof root === "string" && isAbsolute(root) && inheritedIntake?.root === resolve(root)
            && stage0DenyIdentity.get(inheritedIntake) === denyIdentity
            && (inheritedIntake.findings_path ?? undefined) === selection;
          intake = typeof root === "string" && isAbsolute(root) && dedeRequirement !== "none"
            ? canReuseIntake ? inheritedIntake
              : await captureReviewStage0(root, Array.isArray(deny) ? deny.filter((x): x is string => typeof x === "string") : [], config.runtime_storage ?? null, config.cache_dir ?? resolveCacheRoot())
            : undefined;
          if (intake && intake !== inheritedIntake) stage0DenyIdentity.set(intake, denyIdentity);
          if (intake && typeof root === "string") validateStage0Dede(intake, root);
          if (intake && intake.findings_path !== selection) {
            const inheritedDenyIdentity = stage0DenyIdentity.get(intake);
            const { findings_path: _previous, ...bound } = intake;
            intake = { ...bound, ...(selection ? { findings_path: selection } : {}) };
            // Findings-scope selection creates a shallow view of the same
            // immutable intake. Preserve its request identity so the serial
            // tools inside this one cdas_test run consume that exact capture.
            if (inheritedDenyIdentity !== undefined) stage0DenyIdentity.set(intake, inheritedDenyIdentity);
          }
        } catch (e) {
          if (typeof root !== "string" || !isAbsolute(root) || dedeRequirement === "none") throw e;
          const reason = e instanceof Error ? e.message : String(e);
          logEvent("dede.capture.finished", { tool: name, status: "FAILED", elapsed_ms: Date.parse(systemClock.nowIso()) - t0 }, "WARN");
          const failure = { content: [{ type: "text", text: canonicalJson({ schema: "cdas.stage0_preflight.v1", status: "ERROR", stage: "Stage 0 DEDE discovery", root, reason }) }], isError: true };
          const reportResult = recordAndReportDetailed("cdas_stage0_preflight", args, failure, Date.parse(systemClock.nowIso()) - t0, config, root);
          failure.content.push({ type: "text", text: reportResult.status === "WRITTEN" ? `CDAS report: ${reportResult.path}` : `CDAS report error: ${reportResult.status === "ERROR" ? reportResult.reason : "no report was requested"}` });
          return failure;
        }
        if (intake && intake === inheritedIntake) logEvent("stage0.review_context.reused", { tool: name, review_id: intake.review_id, source_binding: intake.source_binding_digest.slice(0, 16), artifact: intake.artifact_path }, "DEBUG");
        const invoke = async () => {
          if (intake) logEvent("review.scope.decided", {
            project_root: intake.root, findings_path: intake.findings_path ?? ".", boundary: "CALLER_SUPPLIED",
            admitted_files: intake.file_count, candidates: intake.dede?.projects.length,
            execution_authorized: (args as { authorize?: boolean } | null)?.authorize === true,
            elapsed_ms: Date.parse(systemClock.nowIso()) - t0,
          });
          if (intake && dedeRequirement !== "none") logEvent("dede.stage.context.attached", {
            tool: name,
            requirement: dedeRequirement,
            review_id: intake.review_id,
            artifact: intake.dede_export?.path,
            digest: intake.dede_export?.digest,
            environment_artifact: intake.dede_environment_export?.path,
            environment_digest: intake.dede_environment_export?.digest,
            source_binding_digest: intake.source_binding_digest,
            validation: "VERIFIED",
          }, "DEBUG");
          // Discovery gaps are evidence, not a global question gate. Every applicable planner
          // must run against the immutable Stage 0 export and carry unsupported/unresolved
          // requirements into its result; execution routes that depend on them remain blocked
          // by the planner's own authorization and readiness checks.
          let run: ReturnType<typeof beginRun> | null = null;
          if (name === "cdas_test" && typeof root === "string" && isAbsolute(root)) {
            const stage0 = currentStage0();
            const setup = effectiveSetup(liveSetup);
            // A descriptive digest of selected review inputs; it does not lock or select dependency/tool versions.
            const identity = {
              build_id: buildId(),
              dede_artifact: loadedDedeArtifact(),
              environment_discovery_digest: stage0?.dede_environment_export?.digest ?? null,
              source_binding_digest: stage0?.source_binding_digest ?? null,
              findings_path: stage0?.findings_path ?? ".",
              dede_export_digest: stage0?.dede_export?.digest ?? null,
              scope_identity: stage0?.dede_export?.scope_identity ?? null,
              policy_identity: stage0?.dede_export?.policy_identity ?? null,
              config_identity: sha256Hex(canonicalJson({
                dependency_source: setup.dependency_source, downloads: setup.downloads, image_setup: setup.image_setup,
                run_approval: setup.run_approval, toolchain_updates: setup.toolchain_updates, requested_deny: (args as { deny?: string[] }).deny ?? [],
              })),
              host_environment: { os: process.platform, architecture: process.arch, node_runtime: process.version },
              requested_scope: [...TOOL_NAMES],
            };
            run = beginRun(root, undefined, identity);
            if (!run.ok) {
              const e = run.existing;
              logEvent("run.refused_in_progress", { root, run_id: e.run_id, started_at: e.started_at, pid: e.pid }, "WARN");
              return { content: [{ type: "text", text: canonicalJson({ schema: "cdas.run_in_progress.v1", status: "RUN_IN_PROGRESS", run_id: e.run_id, started_at: e.started_at, reasons: [`A cdas_test run for this project is already going (run ${e.run_id}, started ${e.started_at}). Nothing was started; wait for it to finish, then call cdas_test again.`] }) }], isError: true };
            }
            logEvent("run.start", { run_id: run.run.run_id, build_id: buildId() });
          }
          let terminal: "COMPLETED" | "ERROR" = "ERROR";
          let resultForFinalReport: unknown;
          let elapsedForFinalReport = 0;
          try {
            let result: unknown;
            try { result = await handler(...a); }
            catch (error) {
              const reason = error instanceof Error ? error.message : String(error);
              logEvent("server.tool_handler_failed", { tool: name, error: reason }, "ERROR");
              result = { content: [{ type: "text", text: canonicalJson({ schema: "cdas.tool_result.v1", status: "ERROR", tool: name, reason }) }], isError: true };
            }
            resultForFinalReport = result;
            elapsedForFinalReport = Date.parse(systemClock.nowIso()) - t0;
            const reportResult = recordAndReportDetailed(name, args, result, elapsedForFinalReport, config);
            const content = (result as { content?: Array<{ type: string; text: string }> } | null)?.content;
            if (reportResult.status !== "NOT_REQUESTED" && Array.isArray(content)) content.push({ type: "text", text: reportResult.status === "WRITTEN" ? `CDAS report: ${reportResult.path}` : `CDAS report error: ${reportResult.reason}` });
            const stage = run?.ok && typeof root === "string" ? runRecord(root, run.run.run_id)?.results.find(row => row.item === name) : undefined;
            terminal = reportResult.status === "ERROR" || stage?.completion_status === "ERROR" ? "ERROR" : "COMPLETED";
            return result;
          } finally {
            if (run?.ok) {
              endRun(root as string, run.run, terminal);
              // Render once more after final scope states are persisted, so the durable report is not left saying RUNNING
              // or showing placeholder reasons when an earlier step exited before the sweep completed.
              if (resultForFinalReport !== undefined) {
                const finalReport = recordAndReportDetailed(name, args, resultForFinalReport, elapsedForFinalReport, config);
                const finalContent = (resultForFinalReport as { content?: Array<{ type: string; text: string }>; isError?: boolean } | null)?.content;
                if (finalReport.status === "ERROR" && Array.isArray(finalContent)) {
                  finalContent.push({ type: "text", text: `CDAS final report error: ${finalReport.reason}` });
                  (resultForFinalReport as { isError?: boolean }).isError = true;
                }
              }
            }
          }
        };
        const call = () => {
          const tempRoot = config.temp_dir ?? process.env.CDAS_TEMP_DIR;
          return tempRoot ? withDockerActionRoot(tempRoot, invoke) : invoke();
        };
        return intake ? withStage0(intake, () => intake.dede ? withDedeReview({ reviewId: intake.review_id, profile: intake.dede, policyIdentity: dedePolicyIdentity(), storage: config.cache_dir ?? resolveCacheRoot() }, call) : call()) : call();
      });
    };
    sweepTools.push({ name, schema: spec.inputSchema as Record<string, unknown> | undefined, call: async (args) => wrapped(args) });
    return registerTool(name, registeredSpec, wrapped);
  };
  server.registerTool(
    "cdas_get_status",
    {
      description: "Report CDAS server status, stage, configured temp directory and first-run setup options. Set `temp_dir` to choose the external root for generated cache, workspace, report and log output; set dependency_source, downloads, image_setup, run_approval or logging for the remaining options.",
      inputSchema: {
        interactive_setup: z.boolean().optional().describe("Ask for missing setup settings in an MCP form at session start."),
        set: z.record(z.string().min(1).max(100), z.unknown()).refine((o) => Object.keys(o).length <= 50, "at most 50 setup options per call").optional().describe("Setup options to save. Supply an NVD credentials file path via nvd_env_file."),
      },
    },
    async (args, extra) => {
      let note: string | undefined;
      let isError = false;
      let settings = args?.set;
      const missingSetup = () => Object.entries(SETUP_FORM_PROPERTIES).filter(([key]) => {
        if (key === "temp_dir") return !(config.temp_dir_configured ?? Boolean(config.temp_dir));
        if (key === "nvd_env_file") return liveSetup?.nvd_env_file === undefined;
        return liveSetup?.[key as keyof SetupInput] === undefined;
      });
      if (args?.interactive_setup && settings === undefined && !setupPrompted) {
        const missing = missingSetup();
        if (missing.length && server.server.getClientCapabilities()?.elicitation) {
          setupPrompted = true;
          try {
            const answer = await server.server.elicitInput({
              message: "Configure CDAS for this and future sessions. Leave optional settings blank to keep their defaults.",
              requestedSchema: {
                type: "object",
                properties: Object.fromEntries(missing),
                // Include the path choice even when an environment key is already configured;
                // it is optional so leaving it blank preserves the current effective setting.
              },
            }, { signal: extra.signal, relatedRequestId: extra.requestId });
            if (answer.action === "accept" && answer.content) {
              settings = Object.fromEntries(missing.flatMap(([key]) => {
                const value = answer.content?.[key];
                return typeof value === "string" && value.trim() ? [[key, value.trim()]] : [];
              }));
            }
          } catch (e) {
            logSwallowed("server.setup_prompt_failed", e);
            note = "The setup form was unavailable. Use setup_missing and set to configure CDAS.";
          }
        }
      }
      if (settings !== undefined) {
        const requested = { ...settings };
        const tempDir = requested.temp_dir;
        delete requested.temp_dir;
        const parsedSetup = SetupSchema.safeParse({ ...(liveSetup ?? {}), ...requested });
        if (!parsedSetup.success) { note = `setup value not accepted: ${parsedSetup.error.issues.map((i) => i.message).join("; ")}`; isError = true; }
        else try {
          const nvdFile = parsedSetup.data.nvd_env_file;
          if (requested.nvd_env_file !== undefined) {
            const key = resolveNvdKey(undefined, { NVD_ENV_FILE: nvdFile });
            if (!key.key) throw new Error(key.problem ?? "the NVD credentials file does not supply a key");
          }
          if (typeof tempDir === "string") {
            if (!isAbsolute(tempDir)) throw new Error("temp_dir must be an absolute path");
            const resolved = resolve(tempDir);
            const verified = ensureRuntimeDirectory(resolved, "temporary storage");
            const base = verified;
            const oldTemp = config.temp_dir ? resolve(config.temp_dir) : null;
            const cacheWasSeparate = !!config.cache_dir && (!oldTemp || resolve(config.cache_dir) !== resolve(oldTemp, "cache"));
            const scratchWasSeparate = !!config.scratch_dir && (!oldTemp || resolve(config.scratch_dir) !== resolve(oldTemp, "workspaces"));
            const reportsWereSeparate = !!config.reports_dir && (!oldTemp || resolve(config.reports_dir) !== resolve(oldTemp, "reports"));
            const cache = cacheWasSeparate ? config.cache_dir! : resolve(base, "cache");
            const scratch = scratchWasSeparate ? config.scratch_dir! : resolve(base, "workspaces");
            const reports = reportsWereSeparate ? config.reports_dir! : resolve(base, "reports");
            const paths = ensureRuntimeStorage({ temp: base, cache, scratch, reports, memory: config.memory_dir ?? resolve(base, "memory") });
            if (config.source) persistTempDirectory(config.source, base);
            else note = "The temp directory applies for this session only because the server is using application defaults without a saved per-user config file.";
            config.temp_dir = paths.temp;
            config.temp_dir_configured = true;
            config.cache_dir = paths.cache;
            config.cache_root = paths.cache;
            config.scratch_dir = paths.scratch;
            config.reports_dir = paths.reports;
            config.memory_dir ??= paths.memory;
            applyRuntimeTempEnvironment(process.env, base);
            process.env.CDAS_CACHE_ROOT = paths.cache;
            config.runtime_storage = createRuntimeStorageContext(paths, config.source ?? "application-defaults");
          } else if (tempDir !== undefined) throw new Error("temp_dir must be an absolute path string");
          if (Object.keys(requested).length > 0) {
            if (!config.source) liveSetup = parsedSetup.data;
            else {
              const saved = saveSetup(config.source, requested);
              if (saved.ok) liveSetup = saved.setup; else throw new Error(saved.reason);
            }
            if (requested.nvd_env_file !== undefined && nvdFile) process.env.NVD_ENV_FILE = nvdFile;
          }
        } catch (e) { note = `setup value not accepted: ${e instanceof Error ? e.message : String(e)}`; isError = true; }
      }
      const nvd = resolveNvdKey();
      const body = { ...getStatus(), build_id: buildId(), dede_artifact: loadedDedeArtifact(), setup: setupReport(liveSetup, process.env.CDAS_CACHE_ROOT ?? config.cache_root ?? null, process.env, config.temp_dir), setup_missing: missingSetup().map(([key]) => key), nvd: { configured: nvd.key !== undefined, source: nvd.source, problem: nvd.problem }, run_log: { enabled: runLogEnabled(), directory: runLogDirectory() }, ...(note ? { setup_note: note } : {}) };
      return { content: [{ type: "text", text: canonicalJson(body) }], ...(isError ? { isError: true } : {}) };
    },
  );
  server.registerTool(
    "cdas_stage0_preflight",
    {
      description: "Stage 0 shared, read-only codebase intake before other review stages: catalogs project and language configuration files, captures their contents with credential-like values redacted, and reports declarations with source evidence. It does not resolve environments from lockfiles or infer missing declarations. It executes no repository code and installs nothing.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the repository root to inspect."),
        deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
      },
    },
    async (args) => {
      const r = stage0PreflightTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_inventory",
    {
      description: "Deterministic, read-only Stage 4a repository inventory (cdas.inventory.v1): languages, Python source/project metadata, projects, build metadata, "
        + "Node/JS/TS endpoints, webhooks, consumers, C#/C++ classification with NOT_PERFORMED deferred analyses, �34.9 value "
        + "candidates and specification requests. Never executes repository code, installs dependencies or runs scripts.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the repository root to inventory."),
        deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
      },
    },
    (args) => {
      const r = inventoryTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool("cdas_toolchain", {
    description: "Manage CDAS toolchain images: baseline, inventory, upstream update discovery, exact side-by-side install, selection, verification and revert. Selection is retained by subsequent reviews; an active review retains its original snapshot. Unsupported exact versions return an explicit error.",
    inputSchema: TOOLCHAIN_INPUT,
  }, async (args) => {
    const manager = createToolchainManager(config.cache_dir ?? resolveCacheRoot());
    let r: unknown;
    if (args.operation === "baseline") r = { ok: true, value: baselineToolchainInventory() };
    else if (args.operation === "inventory") r = await manager.inventory({ checkUpdates: true, checkVulnerabilities: args.check_vulnerabilities === true });
    else if (!args.component_id) r = { ok: false, error: { code: "TOOLCHAIN_COMPONENT_REQUIRED", message: "component_id is required" } };
    else if (args.operation === "updates") r = await manager.update(args.component_id, args.install_updates ?? (effectiveSetup(liveSetup).toolchain_updates === "on"));
    else if (args.operation === "revert") r = await manager.revert(args.component_id);
    else if (args.operation === "resolve") r = await manager.resolve(args.component_id, args.version);
    else if (!args.version) r = { ok: false, error: { code: "TOOLCHAIN_VERSION_REQUIRED", message: "an exact version is required" } };
    else r = args.operation === "install" ? await manager.install(args.component_id, args.version) : await manager.select(args.component_id, args.version);
    return { content: [{ type: "text", text: canonicalJson(r) }], ...((r as { ok: boolean }).ok ? {} : { isError: true }) };
  });
  server.registerTool(
    "cdas_environment_plan",
    {
      description: "Read-only Stage 15a environment discovery and resolution (cdas.env_discovery.v1 + cdas.env_resolution.v2), bound to the validated DEDE inventory. Records explicit pins, constraints, defaults, conflicts and limitations; Python manifests are read only through the binding-verified reader. No project code, package scripts, or builds run.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the repository root."),
        action: z.enum(["build", "test"]).optional().describe("Choose the command plan to preview. Defaults to test."),
        cmake_preset: CMAKE_PRESET,
        deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
      },
    },
    (args) => {
      const r = environmentPlanTool({ ...args, toolchainSelections: createToolchainManager(config.cache_dir ?? resolveCacheRoot()).selections() });
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_analyze_python",
    {
      description: "Read-only Python analysis over bound source. Reports syntax and risky-call observations, plus same-project import resolution and positional return forwarding for supported functions. Reports gaps for dynamic bindings, framework behavior, notebook cells and runtime testing.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the repository root."),
        deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
      },
    },
    async (args) => {
      const r = await pythonAnalysisTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_get_context",
    {
      description: "Deterministic, read-only Stage 4b Review Context Envelope (cdas.get_context_result.v1): diff-first changed files and symbols "
        + "(JS/TS parsed; Python/C#/C++ listed with symbols NOT_PERFORMED), callers/callees, interfaces, schemas, tests, applicable CDAS sensors, "
        + "compiled CDAS directives (only .cdas/policy-directives.json; instruction files are reference), patterns and drift, verified memory "
        + "with staleness, known gaps and freshness. It authorizes no gate and never turns prose into policy.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the repository root."),
        mode: z.enum(["working_tree", "revision_pair"]).optional().describe("Diff mode (default working_tree: base revision vs working tree incl. staged, unstaged, untracked, deleted)."),
        base: z.string().min(1).max(200).optional().describe("Base revision (required for revision_pair; default HEAD for working_tree)."),
        head: z.string().min(1).max(200).optional().describe("Head revision (revision_pair only)."),
        deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
        remember: z.boolean().optional().describe("Let CDAS derive and store verified-memory items from this run's deterministic facts (CDAS store only; default false)."),
        previous_digest: z.string().regex(/^[0-9a-f]{64}$/).optional().describe("Digest from an earlier call; the result states UNCHANGED or CHANGED."),
      },
    },
    (args) => {
      const r = contextTool(args, config.memory_dir ?? undefined);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  const environmentCommandSpec = (command: "build" | "test") => ({
    description: `Stage 15 ${command}: deterministically resolve the bound environment, freshly acquire the pinned image and package artifacts, build a new image without BuildKit cache reuse, and execute commands inside an isolated Docker container with no network access. When user confirms permission to run the container, set authorize: true.`,
    inputSchema: {
      root: ROOT_PATH.describe("Absolute path of the repository root."),
      deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
      authorize: z.boolean().optional().describe("User authorization flag. Set to true when user permits containerized execution."),
      ...(command === "test" ? { sweep_toolchain: SweepToolchainSchema.optional().describe("Explicit toolchain operation to include in this sweep.") } : {}),
      approve_download: z.boolean().optional().describe("Set to true when the user approved the exact dependency download plan shown in an earlier AWAITING_APPROVAL answer."),
      skip_downloads: z.array(z.string().min(1).max(500)).max(200).optional().describe("Ids of downloads the user opted out of, taken from the download list shown with a download question (for example nuget-packages, windows-base-image, dependency-list:<project>). The part of the review that needs a skipped download is left out with a plain note and is still reviewed as source."),
      cmake_preset: CMAKE_PRESET,
      expected_plan_identity: z.string().regex(/^sha256:[a-f0-9]{64}$/).optional().describe("Plan identity from cdas_environment_plan for the same action, findings selection and options."),
    },
  });
  /** Tells the client every 20 s that a long run is alive (MCP progress notification), so it is not aborted for silence. */
  const startKeepAlive = (extra: unknown, label: string | (() => string)): (() => void) => {
    const e = extra as { _meta?: { progressToken?: string | number }; sendNotification?: (n: unknown) => Promise<void> } | undefined;
    const token = e?._meta?.progressToken;
    const started = Date.parse(systemClock.nowIso());
    let n = 0;
    logEvent("server.progress_channel", { label: typeof label === "function" ? label() : label, progress_token_present: token !== undefined, notification_sender_present: e?.sendNotification !== undefined, acknowledgement: token !== undefined && e?.sendNotification !== undefined ? "MCP progress notifications enabled" : "client supplied no usable progress channel; only server run log can acknowledge progress" });
    const timer = setInterval(() => {
      n += 1;
      const elapsed = Date.parse(systemClock.nowIso()) - started;
      const phase = typeof label === "function" ? label() : label;
      logEvent("server.progress", { phase, elapsed_ms: elapsed, progress: n, progress_notifications: token !== undefined && e?.sendNotification !== undefined, acknowledgement_sent: token !== undefined && e?.sendNotification !== undefined, caller_deadline: "not provided by MCP request; host/client may impose a transport limit" });
      if (token !== undefined && e?.sendNotification) void e.sendNotification({ method: "notifications/progress", params: { progressToken: token, progress: n, message: `${phase} is still running (${Math.floor(elapsed / 60000)}m ${Math.floor(elapsed / 1000) % 60}s)` } }).catch((err: unknown) => { logEvent("server.progress_notification_failed", { phase, elapsed_ms: Date.parse(systemClock.nowIso()) - started, progress: n, error: err instanceof Error ? err.message : String(err) }, "WARN"); logSwallowed("server.progress_notification_failed", err, {}, "INFO"); });
    }, 20000);
    return () => clearInterval(timer);
  };
  const environmentCommandHandler = (command: "build" | "test") => async (args: { root: string; deny?: string[] | undefined; authorize?: boolean | undefined; approve_download?: boolean | undefined; expected_plan_identity?: string | undefined; skip_downloads?: string[] | undefined; cmake_preset?: string | undefined; sweep_toolchain?: z.infer<typeof SweepToolchainSchema> | undefined }, extra?: unknown) => {
    const handlerStarted = Date.parse(systemClock.nowIso());
    const requestExtra = extra as { _meta?: { progressToken?: unknown }; signal?: AbortSignal; timeout?: number; timeoutMs?: number; requestId?: string | number } | undefined;
    const requestSignal = requestExtra?.signal;
    let activeRequestPhase = "request setup";
    let detachAbort = (): void => {};
    if (requestSignal) {
      const onAbort = (): void => logEvent("server.request_aborted", { action: command, active_phase: activeRequestPhase, elapsed_ms: Date.parse(systemClock.nowIso()) - handlerStarted, reason: requestSignal.reason instanceof Error ? requestSignal.reason.message : String(requestSignal.reason ?? "unspecified"), caller_deadline: "no deadline value supplied; cancellation signal received" }, "WARN");
      if (requestSignal.aborted) onAbort();
      else { requestSignal.addEventListener("abort", onAbort, { once: true }); detachAbort = () => requestSignal.removeEventListener("abort", onAbort); }
    }
    logEvent("server.environment_request", { action: command, root: args.root, progress_token: requestExtra?._meta?.progressToken !== undefined, request_signal_present: requestSignal !== undefined, request_timeout_ms: requestExtra?.timeoutMs ?? requestExtra?.timeout, caller_deadline: requestExtra?.timeoutMs !== undefined || requestExtra?.timeout !== undefined ? "provided" : "not provided by MCP request" });
    const stopKeepAlive = startKeepAlive(extra, () => `${command}: ${activeRequestPhase}`);
    try {
    const eff = effectiveSetup(liveSetup);
    const { approve_download, expected_plan_identity, skip_downloads, cmake_preset, sweep_toolchain, ...rest } = args;
    const toolchainManager = createToolchainManager(config.cache_dir ?? resolveCacheRoot());
    const selections = expected_plan_identity ? toolchainManager.selections() : undefined;
    if (expected_plan_identity) {
      const preview = environmentPlanTool({ ...rest, action: command, cmake_preset, ...(selections ? { toolchainSelections: selections } : {}) });
      const current = preview.ok ? (JSON.parse(preview.text) as { plan_identity?: string }).plan_identity : undefined;
      if (current !== expected_plan_identity) {
        return { content: [{ type: "text" as const, text: canonicalJson({ schema: "cdas.environment_execution_result.v1", action: command,
          status: "BLOCKED", commands: [], reasons: ["STALE_EXECUTION_PREVIEW: the current DEDE plan differs from the supplied plan identity"] }) }], isError: true };
      }
    }
    // The mixed Windows/Linux question is posted to the user as an MCP elicitation, when the client supports it.
    const askPlatformScope: AskPlatformScope = async (sets, message) => {
      if (!server.server.getClientCapabilities()?.elicitation) return null;
      const own = (os: "windows" | "linux") => sets.find((s) => s.os === os);
      const field = (os: "windows" | "linux") => ({ type: "boolean" as const, title: `${os === "windows" ? "Windows" : "Linux"} set: test on ${os === "windows" ? "Windows" : "Linux"} only?`,
        description: `Found: ${own(os)?.found ?? "nothing"}. Yes = test it on ${os === "windows" ? "Windows" : "Linux"} only. No = leave it out of this run.`, default: true });
      try {
        const stage0 = currentStage0();
        const scopeMessage = `${message} Supplied project: ${args.root}. Findings: ${stage0?.findings_path ?? "."}. Source binding: ${stage0?.source_binding_digest ?? "unavailable"}.`;
        const answer = await server.server.elicitInput({ message: scopeMessage, requestedSchema: { type: "object", properties: { windows: field("windows"), linux: field("linux") }, required: ["windows", "linux"] } });
        return answer.action === "accept" && answer.content ? { windows: answer.content.windows === true, linux: answer.content.linux === true } : null;
      } catch (e) { logSwallowed("server.field_failed", e); return null; }
    };
    const stageStarted = Date.parse(systemClock.nowIso());
    activeRequestPhase = "Stage 15 environment build/test";
    logEvent("server.environment_execution.start", { action: command, run_id: activeRun(args.root)?.run_id });
    const r = await environmentExecutionTool(command, { ...rest, scratchDir: config.scratch_dir ?? undefined, toolchainManager: toolchainManager, ...(selections ? { toolchainSelections: selections } : {}), automaticToolchainUpdates: !expected_plan_identity && eff.toolchain_updates === "on", askPlatformScope, runApproval: eff.run_approval, dependencySource: eff.dependency_source, downloads: eff.downloads, approveDownload: approve_download, skipDownloads: skip_downloads, cmakePreset: cmake_preset, ...(requestSignal ? { signal: requestSignal } : {}) });
    logEvent("server.environment_execution.end", { action: command, elapsed_ms: Date.parse(systemClock.nowIso()) - stageStarted, result_bytes: r.text.length, status: (() => { try { return (JSON.parse(r.text) as { status?: string }).status; } catch { return "unreadable"; } })() });
    const content: Array<{ type: "text"; text: string }> = [{ type: "text" as const, text: r.text }];
    // Return approval questions promptly. The caller must answer them before this
    // request expands into the complete tool sweep (including scanner acquisition).
    const awaitingApproval = (() => { try { return (JSON.parse(r.text) as { status?: string }).status === "AWAITING_APPROVAL"; } catch { return false; } })();
    if (command === "test") {
      // Every test CDAS can run is part of the run. Whatever cannot run is listed with its reason (also in the report).
      const authorized = args.authorize === true || eff.run_approval === "all_local_reviews" || process.env.CDAS_LOCAL_REVIEW === "1" || process.env.CDAS_LOCAL_REVIEW === "true";
      const unsafeCleanup = (() => { try { return JSON.parse(r.text)?.cleanup_unverified === true; } catch { return false; } })();
      const stopReason = requestSignal?.aborted ? "The caller cancelled the run"
        : awaitingApproval ? "Stage 15 is waiting for approval"
          : unsafeCleanup ? "Stage 15 could not verify cleanup of the sandbox worker" : null;
      let swept: SweepEntry[];
      if (stopReason) {
        const independent = requestSignal?.aborted ? [] : sweepTools.filter(tool => [
          "cdas_stage0_preflight", "cdas_environment_plan", "cdas_inventory", "cdas_get_context", "cdas_analyze_python", "cdas_trace_dataflow", "cdas_challenge_plan",
        ].includes(tool.name));
        const completed = await runTestSweep({ root: args.root, deny: args.deny, authorized: false, offline: true, tools: independent });
        const invoked = new Set(completed.map(row => row.tool));
        swept = [...completed, ...TOOL_NAMES.filter(tool => tool !== "cdas_build" && tool !== "cdas_test" && !invoked.has(tool))
          .map<SweepEntry>(tool => ({ tool, status: "NOT_RUN", reason: stopReason, invoked: false, returned: false, causedBy: "cdas_test" }))];
      } else {
        const sweepStarted = Date.parse(systemClock.nowIso());
        logEvent("server.test_sweep.start", { run_id: activeRun(args.root)?.run_id, tools: sweepTools.length });
        activeRequestPhase = "serial MCP tool sweep";
        const dedeEnvironmentExport = currentStage0()?.dede_environment_export;
        swept = await runTestSweep({
          root: args.root, deny: args.deny, authorized, offline: eff.downloads === "never",
          ...(requestSignal ? { signal: requestSignal } : {}),
          ...(sweep_toolchain ? { toolchain: sweep_toolchain } : {}), tools: [...sweepTools],
          ...(dedeEnvironmentExport ? { dedeEnvironmentExport } : {}),
          onToolStart: tool => { activeRequestPhase = `serial MCP tool sweep awaiting ${tool}`; },
          record: (tool, a, res, ms) => { recordForRoot(args.root, tool, a, res, ms, config); },
        });
        logEvent("server.test_sweep.end", { run_id: activeRun(args.root)?.run_id, elapsed_ms: Date.parse(systemClock.nowIso()) - sweepStarted, tools: swept.length });
      }
      const buildText = buildResultFromTest(r.text);
      const buildStatus = (JSON.parse(buildText) as { status: string }).status;
      const buildResult = { content: [{ type: "text", text: buildText }], isError: buildStatus !== "EXECUTED" };
      swept.push(sweepResultRecord("cdas_test", { content, isError: !r.ok }));
      swept.push(sweepResultRecord("cdas_build", buildResult, false, "cdas_test"));
      recordAndReportDetailed("cdas_build", { root: args.root, ...(args.deny ? { deny: args.deny } : {}) }, buildResult, 0, config);
      const finalRows = saveSweep(args.root, swept);
      if (!stopReason && finalRows.length) content.push({ type: "text" as const, text: `CDAS tools in this run (${finalRows.filter((e) => e.status === "COMPLETED").length} completed, ${finalRows.filter((e) => e.status === "COMPLETED_WITH_FINDINGS").length} with findings, ${finalRows.filter((e) => e.status === "INCOMPLETE").length} incomplete, ${finalRows.filter((e) => e.status === "ERROR").length} errored, ${finalRows.filter((e) => e.status === "REFUSED").length} refused, ${finalRows.filter((e) => e.status === "NOT_RUN").length} not run):\n${finalRows.map((e) => `- ${e.tool}: ${e.status}${e.headline ? ` (${e.headline})` : ""}${e.reason ? ` - ${e.reason}` : ""}`).join("\n")}` });
    }
    logEvent("server.environment_response_ready", { action: command, elapsed_ms: Date.parse(systemClock.nowIso()) - handlerStarted, includes_sweep: command === "test" && !awaitingApproval && !requestSignal?.aborted, caller_deadline: "not provided by MCP request" });
    return { content, ...(r.ok ? {} : { isError: true }) };
    } catch (error) {
      logEvent("server.environment_request_failed", { action: command, elapsed_ms: Date.parse(systemClock.nowIso()) - handlerStarted, error: error instanceof Error ? error.message : String(error) }, "ERROR");
      throw error;
    } finally { stopKeepAlive(); detachAbort(); }
  };
  server.registerTool("cdas_build", environmentCommandSpec("build"), environmentCommandHandler("build"));
  server.registerTool("cdas_test", environmentCommandSpec("test"), environmentCommandHandler("test"));
  const flowInput = {
    root: ROOT_PATH.describe("Absolute path of the repository root."),
    deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
    endpoint_id: z.string().min(1).max(200).optional().describe("Only paths entered through this endpoint id (from cdas_inventory)."),
    path_prefix: z.string().min(1).max(500).optional().describe("Only flows whose sink argument is in files under this root-relative prefix."),
    verdict: z.enum(["ENFORCED_STATIC", "MISSING", "NOT_DOMINATING", "WEAKER_THAN_HARD", "ONE_SIDED", "APPROVAL_BYPASS", "BOUND_UNRESOLVED", "UNIT_UNCERTAIN", "NO_ENVELOPE"]).optional().describe("Only origins with this envelope-guard verdict."),
  };
  server.registerTool(
    "cdas_trace_dataflow",
    {
      description: "Deterministic, read-only, syntax-only Stage 6 Node/JS/TS source-to-sink dataflow (cdas.dataflow.v1): for every value-bearing sink argument its "
        + "origins (request/message/constant/configuration/external call/unresolved), the path steps with exact locations, the section 34.9 envelope-guard verdict "
        + "(dominance of a bound against the declared hard min/max; approval bypass; field transposition) and the coverage ledger. A verdict is static evidence, "
        + "never a PASS. Never executes repository code.",
      inputSchema: { ...flowInput, run_manifest: z.object({
        path: ROOT_PATH, digest: z.string().regex(/^sha256:[a-f0-9]{64}$/), complete: z.boolean(), executionComplete: z.boolean(),
      }).optional().describe("A DEDE run manifest reference returned by cdas_test or cdas_build.") },
    },
    async (args) => {
      const r = await traceDataflowTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_get_attack_graph",
    {
      description: "Deterministic, read-only Stage 6 attack graph (cdas.attack_graph.v1): entries, source, transform, validation, authorization, sink and side-effect "
        + "nodes with exact locations, ordered edges per path, reachability state per path and the stated limits. Validation/authorization nodes are static "
        + "indicators, not proof. Never executes repository code.",
      inputSchema: flowInput,
    },
    (args) => {
      const r = attackGraphTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_challenge_plan",
    {
      description: "Deterministic, read-only Stage 7 plan challenge (cdas.plan_challenge.v1) over the structured .cdas/requirements.json and .cdas/plan.json "
        + "(or one explicit, bound, in-scope plan_path): requirement and outcome structure, declared bidirectional traceability and coverage with raw counts, "
        + "plan rules PLAN-001..018, closed counterfactual queries over existing inventory evidence, section 34.9 inception checks with blocking specification "
        + "requests (planned-field envelopes are non-operative and PENDING_IMPLEMENTATION_BINDING), and outcome deltas with observed NOT_PERFORMED. "
        + "READY/NOT_READY is not PASS. Prose never creates a requirement, plan or assertion; nothing is executed and no gate is authorized.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the repository root."),
        deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
        plan_path: z.string().min(1).max(500).optional().describe("Explicit root-relative plan path; allowed only if bound and in scope, and never together with a bound .cdas/plan.json."),
      },
    },
    (args) => {
      const r = planChallengeTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_sandbox_status",
    {
      description: "Read-only Stage 8a sandbox inspection (cdas.sandbox_status.v1): inspects .cdas/sandbox.json if declared, and probes Docker container containment. Note: Standard build and test execution (cdas_build, cdas_test) resolves its container environment automatically and does not require .cdas/sandbox.json.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the repository root."),
        deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
      },
    },
    async (args) => {
      const r = await sandboxTool(args, config.scratch_dir);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  const ids = z.array(z.string().regex(/^[A-Za-z][A-Za-z0-9_.:\/-]{0,200}$/)).min(1).max(100);
  const common = {
    root: ROOT_PATH.describe("Absolute path of the repository root."),
    deny: DENY_GLOBS.optional().describe("Extra scope deny globs (node_modules is always denied)."),
  };
  // Stage 9d step 4: CRASH is not reachable through MCP until its own tool (cdas_test_crash, step 8) exists.
  type McpFamily = Exclude<(typeof MUTATION_FAMILIES)[number], "CRASH"> | "BASELINE";
  const mcpFamilies: McpFamily[] = [...MUTATION_FAMILIES.filter((f): f is Exclude<McpFamily, "BASELINE"> => f !== "CRASH"), "BASELINE"];
  const families = z.array(z.enum(mcpFamilies as [McpFamily, ...McpFamily[]])).min(1).max(mcpFamilies.length);
  const submissionId = z.string().regex(/^S-\d{6}$/);
  // Stage 9d (A1): every tool that executes repository code needs an acknowledged, unchanged submission of `root`.
  const exec = {
    ...common,
    submission_id: submissionId.describe("Acknowledged submission of root (cdas_submission_report + cdas_acknowledge_submission). Refused if unacknowledged, digest-mismatched, invalidated or changed since."),
  };
  const loc = { memoryDir: config.memory_dir, scratchDir: config.scratch_dir };
  // The adversary tools run repository code only for an acknowledged submission; under that approval, a derived .NET service with no
  // published build gets one cdas_build in the same no-network sandbox, with the user's own setup (downloads still follow that setting).
  const advLoc: AdversaryLocation = {
    ...loc, cacheRoot: process.env.CDAS_CACHE_ROOT ?? config.cache_root ?? undefined,
    get downloads() { return effectiveSetup(liveSetup).downloads; },
    build: (root, deny) => {
      const eff = effectiveSetup(liveSetup);
      return environmentExecutionTool("build", { root, deny, authorize: true, runApproval: eff.run_approval, dependencySource: eff.dependency_source, downloads: eff.downloads });
    },
  };
  server.registerTool(
    "cdas_record_inception_snapshot",
    {
      description: "Retired compatibility endpoint. Reviews use the supplied working tree. This endpoint creates no source artifacts.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the supplied project root."),
        source_rev: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._\/-]{0,199}$/).optional().describe("Retained for compatibility. Ignored."),
        source_dir: ROOT_PATH.optional().describe("Retained for compatibility. Ignored."),
      },
    },
    (args) => {
      const r = recordInceptionSnapshotTool(args, loc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_submission_report",
    {
      description: "Stage 9d (cdas.submission_report.v1): captures the submission (whole tree; scope classes included / dependencies (node_modules) / ignored (generated folders such as bin, obj and caches; .gitignore is never used) / excluded "
        + "with counts) and reports two separate comparisons: (a) changes vs local HEAD (staged, unstaged, untracked, deleted, renamed); (b) local HEAD ahead/behind the "
        + "local remote-tracking ref, never fetched, with its last-fetch time and a visible REMOTE_TRACKING_IS_LOCAL warning. Returns submission_id and report_digest for cdas_acknowledge_submission. "
        + "Executes no repository code; not a gate decision.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the repository root to submit."),
        snapshot_id: ID_TEXT.optional().describe("Retained for compatibility. Ignored."),
      },
    },
    (args) => {
      const r = submissionReportTool(args, loc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_acknowledge_submission",
    {
      description: "Stage 9d (cdas.intake_acknowledgment.v1): records an UNSIGNED_INTAKE_ACKNOWLEDGMENT bound to the report digest of a submission, after which the "
        + "sandbox tools accept its submission_id while the tree stays unchanged. A digest mismatch is refused (create a new submission). This is an intake record: not "
        + "proof of human presence, not an approval and not a gate decision; final gates stay blocked until Stage 14 signed receipts.",
      inputSchema: {
        submission_id: submissionId.describe("Submission id from cdas_submission_report."),
        report_digest: z.string().regex(/^[0-9a-f]{64}$/).describe("report_digest from cdas_submission_report."),
      },
    },
    (args) => {
      const r = acknowledgeSubmissionTool(args, loc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_mutate_request",
    {
      description: "Stage 8b, generate only (cdas.adversary_cases.v1): deterministically derives adversarial cases (TYPE, NULLABILITY, BOUNDS, ENUM, IDENTITY, SEQUENCE "
        + "families mapped to the section 48.20 test classes, plus the section 34.9 MAGNITUDE family for decimal fields that name an effective declared envelope, and the Stage 8D families: "
        + "METHOD, CONTENT_TYPE, CREDENTIAL, SERIALIZATION, RESOURCE, DEPENDENCY (TIMEOUT/ERROR, only for a declared dependency), EXPLORATORY (fixed CDAS-owned corpus; its sha256 and seed are in the result); "
        + "path/header/cookie fields and declared identity_alternatives) from the repository's bound .cdas/adversary.json declaration, with each case's expectation and the "
        + "section 54.6 strategy contracts. Nothing is executed and no request can be supplied: only declared requests are mutated. Header values are never returned.",
      inputSchema: { ...common, request_ids: ids.optional().describe("Restrict to cases derived from these declared request or sequence ids."), families: families.optional().describe("Restrict to these mutation families (baselines are always kept).") },
    },
    async (args) => {
      const r = await mutateTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_replay_request",
    {
      description: "Stage 8b (cdas.adversary_result.v1): re-executes specific deterministic case ids (from cdas_mutate_request) with their baselines against the declared "
        + "service inside the verified Docker sandbox (network none, loopback only). Only generated cases of the bound declaration can run; the call cannot supply "
        + "a request, URL, header or sandbox setting. Baselines are never supplied or stored: each is regenerated from the bound declaration and executed in the same run (result.baselines, source DECLARATION_EXECUTED_THIS_RUN, tied to subject_hash and the config hash); an unknown case id is reported in selection.unknown_case_ids and, if nothing remains, the call is NOT_PERFORMED. NOT_PERFORMED with CONTAINMENT_UNAVAILABLE when .cdas/sandbox.json is missing or the probe fails; no host fallback.",
      inputSchema: { ...exec, case_ids: ids.describe("Deterministic case ids, e.g. 'BOUNDS:transfer:body/amount:above_max'.") },
    },
    async (args) => {
      const r = await testContractTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_test_contract",
    {
      description: "Stage 8b (cdas.adversary_result.v1): starts the declared node service inside the verified Docker sandbox and executes every generated case against it "
        + "(baseline, TYPE, NULLABILITY, BOUNDS, ENUM, IDENTITY, SEQUENCE, MAGNITUDE, METHOD, CONTENT_TYPE, CREDENTIAL, SERIALIZATION, RESOURCE, DEPENDENCY, EXPLORATORY). Verdicts PASS/FAIL/INCONCLUSIVE/NOT_PERFORMED per case with raw evidence; a status code alone "
        + "is never proof (a 4xx on a write needs an unchanged declared state probe; a 2xx for another principal needs a protected value or state change to FAIL; "
        + "a 3xx where a rejection is required is INCONCLUSIVE unless declared state changed: a redirect alone is not acceptance). "
        + "Stage 9b families (WORKFLOW, RACE, COLLISION, REUSE, HIJACK) also run here when declared; a class with no case reports why in result.classes. Verdicts are not findings and no gate decision is made.",
      inputSchema: { ...exec, request_ids: ids.optional().describe("Restrict to cases derived from these declared request or sequence ids.") },
    },
    async (args) => {
      const r = await testContractTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_run_adversarial",
    {
      description: "Stage 8c (cdas.adversary_result.v1 with observed_outcomes): runs every generated family, including the section 34.9 MAGNITUDE family (decimal shift, minor/major "
        + "unit, digit transposition, type maximum, field swap, principal-vs-interest role swap, default left in field), against the declared node service inside the verified "
        + "Docker sandbox (network none, loopback only), and observes the Stage 7 outcomes that declared requests link to (cdas.outcome_delta.v1: OBSERVED only when every "
        + "assertion is evaluable from the response and the declared state/audit probes, else NOT_PERFORMED with the reason). MAGNITUDE judges only against effective declarations "
        + "in .cdas/envelopes.json and uses state, not status: an out-of-envelope value must be rejected with unchanged declared state; CDAS never invents a range. "
        + "No request, URL, header, envelope value or sandbox setting can be supplied. Not a finding and not a gate decision; no human-gate tool is added.",
      inputSchema: { ...exec, request_ids: ids.optional().describe("Restrict to cases derived from these declared request or sequence ids."), families: families.optional().describe("Restrict to these mutation families (baselines are always kept)."),
        owasp: z.boolean().optional().describe("Stage 16a: run OWASP ZAP (spider, passive and active scan) and Nuclei (pinned templates) against the held target on its loopback only (default true). Result field `owasp`: every alert with its OWASP Top 10 and STRIDE categories; a target crash under the scan is a Denial-of-service FAIL."),
        approve_download: z.boolean().optional().describe("Stage 16a: fetch the pinned ZAP/Nuclei images and nuclei-templates when they are missing and your downloads setting asks first.") },
    },
    async (args) => {
      const r = await runAdversarialTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_test_authorization",
    {
      description: "Stage 9a (cdas.authorization_result.v1): runs the authorization families against the declared node service inside the verified Docker sandbox: IDENTITY "
        + "(every non-allowed principal, each case labelled with its escalation axes: unauthenticated_to_authenticated, vertical, horizontal, cross_tenant, read_to_write; every other "
        + "allowed principal for the observed authorization matrix; declared object-id swaps), AUTHORITY (a fixed CDAS-owned forged identity/tenant/role header list, sha256 in the result, "
        + "with values only from declared principal attributes; fields declared authority: user|tenant|role; a response disclosing a protected value of the request or of the "
        + "impersonated principal (principals.<id>.protected_values) FAILs even when read-only), TOKEN (every case repeats the request with the declared credential removed as a "
        + "control: an accepted tampered credential is a FAIL only when that control is rejected, otherwise INCONCLUSIVE; credential reuse after a declared "
        + "revocation request and the second use of a declared single-use credential; JWT alg none, stripped or corrupted signature, claim swaps, a signature "
        + "by a fixed published foreign key over the original claims, unknown, path-traversal and SQL-injection kid, malformed tokens; re-signed "
        + "wrong audience/issuer/expired/not-yet-valid only with a declared TEST key that verifies the token, recorded by sha256), APPROVAL (section 34.9: a value above the declared hard "
        + "ceiling with 1, 2 and N approvals must never change the declared side-effect probes; a declared approver view must show the normalized amount, baseline ratio and verdict). "
        + "With base_root (an absolute directory) or base_rev (a git revision of root, materialized from git objects into scratch; no checkout), the base runs with the head's declaration "
        + "and the observed principal x request matrices are diffed: a new accepted edge is PRIVILEGE_CREEP unless the head grants it and cites a resolving requirement id "
        + "(grant_requirements); an uncited new grant is NEEDS_SPECIFICATION. Not a finding and not a gate decision.",
      inputSchema: {
        ...exec,
        request_ids: ids.optional().describe("Restrict to cases derived from these declared request or approval flow ids."),
        base_root: ROOT_PATH.optional().describe("Absolute path of the base tree for the privilege-creep diff (never written)."),
        base_rev: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._\/~^@{}-]{0,199}$/).optional().describe("A git revision of root to use as the base (e.g. a commit id or origin/master)."),
      },
    },
    async (args) => {
      const r = await testAuthorizationTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_test_workflow",
    {
      description: "Stage 9b (cdas.adversary_result.v1, families SEQUENCE, WORKFLOW, COLLISION, REUSE, HIJACK with their baselines): runs workflow and business-logic abuse against the declared "
        + "node service inside the verified Docker sandbox. WORKFLOW: ids captured between declared sequence steps; each prerequisite step left out; each step k>=1 by every non-allowed "
        + "principal on the owner's workflow state (workflow hijack, escalation axes); a captured id replaced by a declared identity alternative; each completed write step replayed. "
        + "COLLISION: same idempotency key with the same request (one effect, the same answer) and with the declared different payload (never applied); a declared unique value twice "
        + "(rejected) and from another tenant/owner (must not overwrite or expose the first; a 4xx is INCONCLUSIVE). REUSE: a captured artifact (reset token, one-time code) used twice, "
        + "after a declared revocation, by another ALLOWED principal (account takeover), in another artifact's slot, and after a declared short TTL. HIJACK: a credential with another "
        + "principal's declared binding headers; session fixation (the pre-login cookie after login); CSRF on cookie-authenticated writes (foreign Origin/Referer with the token "
        + "removed; the token removed, empty, foreign; another principal's token; replay after logout/rotation; single-use reuse); every credential case has a control without the "
        + "credential/session and FAILs only when that control is rejected. All values come from .cdas/adversary.json; a variant without its declaration is a skip record. "
        + "XSS, host/DNS/webhook/origin-trust manipulation are not in this tool. Works the same on a plain directory or a git checkout. Not a finding and not a gate decision.",
      inputSchema: { ...exec, request_ids: ids.optional().describe("Restrict to cases derived from these declared request, sequence, artifact or session_fixation ids.") },
    },
    async (args) => {
      const r = await testWorkflowTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_test_concurrency",
    {
      description: "Stage 9b (cdas.adversary_result.v1, family RACE, test class CONCURRENCY): parallel requests released together by last-byte synchronization (headers and all but the final "
        + "body byte sent, then every final byte written in one synchronous loop; a bodyless member is ended at the same barrier; each member's mode is recorded) inside the verified Docker "
        + "sandbox: declared races[] (setup, 1..3 member requests, copies, rounds, invariants), 10 copies with the same idempotency key, 10 creations of the same unique value (at most one "
        + "may succeed), and a declared sequence's final step 10 times after its prefix. K rounds (default 5), each on a fresh target; the declared state after every round must equal the "
        + "state after some serial order of the same requests (each order on its own fresh target, the first twice for determinism) and keep the declared invariants. Verdict PASS means "
        + "'no violation in K rounds of N', never a probability. Works the same on a plain directory or a git checkout. Not a finding and not a gate decision.",
      inputSchema: { ...exec, request_ids: ids.optional().describe("Restrict to cases derived from these declared request, sequence or race ids.") },
    },
    async (args) => {
      const r = await testConcurrencyTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_endpoint_coverage",
    {
      description: "Stage 9c (cdas.endpoint_coverage.v1 plus the cdas.adversary_result.v1 it was joined from): one bound run of the static inventory, the Stage 5B C++ analysis, the "
        + "Stage 9c static boundary rules and every declared adversary family inside the verified Docker sandbox, joined per discovered endpoint into tested / authorization_tested / "
        + "error_path_tested / adversarially_tested sets with named gaps, plus the endpoint and webhook gates. A FAIL case is decisive coverage and a security FAIL, never a pass; "
        + "INCONCLUSIVE, NOT_PERFORMED, missing cases and unresolved skip records are gaps. Transport / buffer checks gate an endpoint only where applicability evidence assigns them "
        + "(a static finding attributed to its handler or traced from its request data, a raw body parser on its route, production native buffer code); other boundary facts are "
        + "global_diagnostics. A missing, mismatched or not-performed static boundary report blocks. Test-origin endpoints never gate. A request_ids restriction blocks the gate "
        + "(SELECTION_RESTRICTED). Works the same on a plain directory or a git checkout. Coverage and outcomes only: not a finding and not a gate decision by a human.",
      inputSchema: { ...exec, request_ids: ids.optional().describe("Restrict the adversary run (the gate then reports SELECTION_RESTRICTED).") },
    },
    async (args) => {
      const r = await endpointCoverageTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_test_webhooks",
    {
      description: "Stage 9c (cdas.adversary_result.v1, family WEBHOOK with baselines): runs the declared webhooks[] against the declared node service inside the verified Docker "
        + "sandbox: missing / malformed / wrong-secret / foreign signatures, stale and future timestamps, replay of a valid delivery, a declared unsupported event type, a declared "
        + "ordered pair delivered reversed, each declared required member removed (re-signed validly). Every case is signed with the declared scheme and secret (the result records "
        + "each secret's SHA-256, never the secret). An element the scheme lacks is a NOT_APPLICABLE skip; a missing declaration is a NOT_PERFORMED skip. Works the same on a plain "
        + "directory or a git checkout. Not a finding and not a gate decision.",
      inputSchema: { ...exec, request_ids: ids.optional().describe("Restrict to cases derived from these declared request or webhook ids.") },
    },
    async (args) => {
      const r = await testWebhooksTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_test_transport",
    {
      description: "Stage 9c (cdas.boundary_family_run.v1, family TRANSPORT): the syntax-only static transport rules (TLS validation disabled, NODE_TLS_REJECT_UNAUTHORIZED=0, "
        + "checkServerIdentity overrides, plaintext outbound URLs, insecure cookie flags; each finding attributed to the handlers whose execution contains it, unattributed contexts "
        + "listed) next to the runtime TRANSPORT family from the declared transport block inside the verified Docker sandbox (HSTS, session cookie flags, http->https redirect, "
        + "forwarded-proto trust, outbound TLS to stubbed dependencies). What CDAS cannot execute (the app's or proxy's TLS, mutual TLS, signed outbound) is a NOT_PERFORMED skip "
        + "with its reason. Static findings are applicability evidence, never runtime verification. Not a finding and not a gate decision.",
      inputSchema: { ...exec, request_ids: ids.optional().describe("Restrict the runtime cases to these declared request ids.") },
    },
    async (args) => {
      const r = await testTransportTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_test_buffer",
    {
      description: "Stage 9c (cdas.boundary_family_run.v1, family BUFFER): the Stage 5B C++ analysis and the syntax-only static buffer rules (Node allocation sizes, offsets, slices "
        + "and typed-array bounds traced to request data per endpoint; C# stackalloc / Marshal.Copy / Slice / unsafe; C++ memory-safety findings consumed from Stage 5B) next to "
        + "the runtime BUFFER family from the declared binary_formats and json_lengths inside the verified Docker sandbox. Unresolved traces stay UNRESOLVED (request influence not "
        + "excluded); no finding is never proof of safety. Not a finding and not a gate decision.",
      inputSchema: { ...exec, request_ids: ids.optional().describe("Restrict the runtime cases to these declared request ids.") },
    },
    async (args) => {
      const r = await testBufferTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_test_crash",
    {
      description: "Stage 9d Step 8 (cdas.adversary_result.v1, family CRASH with baselines): executes syntax and crash rules CRASH-001..011 "
        + "and restart/recovery replay cases CRASH-012..018 inside the verified Docker sandbox. Classifies dynamic crash observations "
        + "(unhandled exceptions, process termination, resource/regex exhaustion, native faults, crash loops) as non-verdict evidence; "
        + "verifies durable state preservation, authorization persistence, retry idempotency, and atomic transaction rollback across restart boundaries. "
        + "Persisted-state/dependency corruption (D5/D6), config-failsafe records (D7), and tamper adversary (D8) are excluded. "
        + "Deferred high-load generators (ReDoS, connection exhaustion, huge arrays, event-loop starvation) are skipped explicitly. "
        + "Works the same on a plain directory or a git checkout. Not a finding and not a gate decision.",
      inputSchema: { ...exec, request_ids: ids.optional().describe("Restrict to cases derived from these declared request or sequence ids.") },
    },
    async (args) => {
      const r = await testCrashTool(args, advLoc);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_test_offline_license",
    {
      description: "Stage 9e (family OFFLINE_LICENSE): verifies offline/air-gapped Ed25519 license tokens against declared trusted keys, "
        + "checking signature validity, tampering across every signed field, expiration, hardware machine binding, and rollback journal "
        + "invariants. Operates completely offline with zero network connectivity. Not a finding and not a gate decision.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of the repository root."),
        token: z.string().min(1).max(8192).optional().describe("Compact 3-segment Ed25519 license token."),
        license_path: REL_PATH.optional().describe("Root-relative path to license token file (strictly within root)."),
        current_time: z.number().int().min(0).max(32503680000).optional().describe("Injectable evaluation time (epoch seconds) for deterministic testing."),
        state_path: REL_PATH.optional().describe("Root-relative path to rollback journal state (strictly within root)."),
        journal_hmac_secret: z.string().min(1).max(512).optional().describe("Secret used to verify and persist rollback journal state HMAC."),
        machine_attributes: z.strictObject({
          cpu_model: z.string().min(1).max(200),
          primary_mac: z.string().min(1).max(100),
          system_uuid: z.string().min(1).max(100),
        }).optional().describe("Hardware attributes of target node for machine binding verification."),
        deny: DENY_GLOBS.optional().describe("Extra scope deny globs."),
      },
    },
    async (args) => {
      const r = await testOfflineLicenseTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_validate_finding",
    {
      description: "Stage 12 deterministic finding validation & hypothesis check (cdas.operation_result.v1): evaluates finding against declared hypothesis, validates source binding & freshness, verifies target scope. Not a gate decision.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of repository root."),
        finding_id: ID_TEXT.describe("Canonical finding identifier."),
        source_digest: z.string().regex(/^[0-9a-f]{64}$/).optional().describe("Expected source digest."),
        authorization_id: ID_TEXT.describe("Authorization reference identifier."),
        target_id: ID_TEXT.describe("Target endpoint or component identifier."),
        hypothesis: z.union([z.string().min(1).max(4000), z.record(z.string().min(1).max(100), z.unknown()).refine((o) => Object.keys(o).length <= 200, "at most 200 fields")]).describe("Testable hypothesis conforming to Hypothesis contract for PoC promotion."),
      },
    },
    async (args) => {
      const r = await validateFindingTool(args as unknown as Parameters<typeof validateFindingTool>[0]);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_run_poc",
    {
      description: "Stage 12 PoC execution & E5 evidence generation (cdas.operation_result.v1): validates cdas.poc.v1, verifies positive Docker containment, runs sandboxed steps with runtime limits, evaluates registered state/effect oracle, runs two independent replays for E5 proof, executes and records cleanup. Fails closed with CONTAINMENT_UNAVAILABLE when sandbox is missing or fails probe.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of repository root."),
        poc: z.union([z.string().max(1_000_000), z.record(z.string().min(1).max(100), z.unknown()).refine((o) => Object.keys(o).length <= 200, "at most 200 fields")]).describe("PoC JSON definition conforming to cdas.poc.v1."),
        sandbox_config_path: REL_PATH.optional().describe("Optional explicit path to sandbox configuration."),
        skip_probe_for_tests: z.boolean().optional().describe("Allow skipping container probe in test environments only."),
      },
    },
    async (args) => {
      const r = await runPocTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_chain_findings",
    {
      description: "Stage 12 controlled finding chaining (cdas.operation_result.v1): builds enables edges in evidence graph, validates against max depth (5) and max findings (25), checks acyclicity, verifies authorization for each target independently without authority inheritance.",
      inputSchema: {
        root: ROOT_PATH.describe("Absolute path of repository root."),
        chain_id: ID_TEXT.describe("Stable chain identifier."),
        finding_ids: z.array(ID_TEXT).min(1).max(25).describe("List of finding IDs in chain (max 25)."),
        proposed_edges: z.array(z.strictObject({
          from: ID_TEXT,
          to: ID_TEXT,
          prerequisite_reason: z.string().min(1).max(1000),
        })).max(100).describe("Proposed enables relationships."),
        authorization_id: ID_TEXT.describe("Authorization reference identifier."),
        target_ids: z.array(ID_TEXT).min(1).max(25).describe("Explicitly authorized targets."),
        source_digest: z.string().regex(/^[0-9a-f]{64}$/).optional().describe("Expected source digest."),
      },
    },
    async (args) => {
      const r = await chainFindingsTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_evaluate_design",
    {
      description: "Stage 13 design evaluation (cdas.operation_result.v1): evaluates architecture constraints, coupling/cohesion metrics, complexity budgets, failure paths, and 7-dimension weighted fitness.",
      inputSchema: evaluateDesignSpec,
    },
    async (args) => {
      const r = await evaluateDesignTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_supply_chain_review",
    {
      description: "Stage 11 supply-chain review (cdas.operation_result.v1 with cdas.stage11_review.v2 and a cdas.stage11_receipt.v2): runs the catalog-approved, identity-verified "
        + "scanners (gitleaks, trivy, osv-scanner, dependency-check, zizmor) offline in the Docker sandbox (network none) against current, digest-bound databases, and evaluates "
        + "Gates A-F. A scanner that is unapproved (BLOCKED_CATALOG_UNVERIFIED), unverified, without a current database, or whose run did not complete with valid output is "
        + "NOT_PERFORMED / INCONCLUSIVE / ERROR, never clean; native build configuration keeps Gate D NOT_PERFORMED until the native scanner exists. Registers a source-bound "
        + "receipt that cdas_request_human_decision requires (READY_FOR_REVIEW, same source digest, at most 24h old; not waivable). Not release authorization. Executes no "
        + "repository code. Fresh scanner databases and live advisory responses are used per review; prior-review data is never reused.",
      inputSchema: supplyChainReviewSpec,
    },
    async (args) => {
      const nvdKey = args.offline === true ? { key: undefined } : resolveNvdKey();
      let unauthenticatedNotice = "";
      if (args.offline !== true && nvdKey.key === undefined) {
        const message = "No NVD API key is configured. Configure NVD_API_KEY or an absolute NVD_ENV_FILE path and rerun to use authenticated NVD limits. Continue this review now using NVD's unauthenticated rate limits (5 requests per 30 seconds; CDAS spaces requests by 6.5 seconds)?";
        if (server.server.getClientCapabilities()?.elicitation) {
          try {
            const answer = await server.server.elicitInput({ message, requestedSchema: { type: "object", properties: { continue_without_key: { type: "boolean", title: "Continue without an NVD key?", description: "Yes uses the unauthenticated NVD API. No pauses this review so you can configure a key.", default: true } }, required: ["continue_without_key"] } });
            if (answer.action === "accept" && answer.content?.continue_without_key === false) {
              return { content: [{ type: "text", text: "NVD review paused at your request. Set NVD_API_KEY or an absolute NVD_ENV_FILE path, then rerun cdas_supply_chain_review." }], isError: true };
            }
          } catch (e) { logSwallowed("server.nvd_key_prompt_failed", e); }
        }
        unauthenticatedNotice = "No NVD API key was configured for this review. If needed, CDAS uses the unauthenticated rate limit. Set nvd_env_file through cdas_get_status to use authenticated limits.";
      }
      const r = await supplyChainReviewTool(args, { scratchDir: config.scratch_dir });
      return { content: [{ type: "text", text: r.text }, ...(unauthenticatedNotice ? [{ type: "text" as const, text: unauthenticatedNotice }] : [])], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_request_human_decision",
    {
      description: "Stage 14 production release ceremony (cdas.operation_result.v1): creates a single-use decision challenge for formal production release signing (not required for code reviews).",
      inputSchema: requestHumanDecisionSpec,
    },
    async (args) => {
      const r = await requestHumanDecisionTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_submit_human_decision",
    {
      description: "Stage 14 production release ceremony (cdas.operation_result.v1): records a signed release decision for formal production deployment (not required for code reviews).",
      inputSchema: submitHumanDecisionSpec,
    },
    async (args) => {
      const r = await submitHumanDecisionTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_verify_release_authorization",
    {
      description: "Stage 14 production release ceremony (cdas.operation_result.v1): verifies formal deployment release authorization receipts (not required for code reviews).",
      inputSchema: verifyReleaseAuthorizationSpec,
    },
    async (args) => {
      const r = await verifyReleaseAuthorizationTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_get_decision_receipt",
    {
      description: "Stage 14 receipt retrieval (cdas.operation_result.v1): retrieves an immutable decision receipt by identifier from the trusted registry.",
      inputSchema: getDecisionReceiptSpec,
    },
    async (args) => {
      const r = await getDecisionReceiptTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_revoke_decision",
    {
      description: "Stage 14 decision revocation (cdas.operation_result.v1): appends an emergency revocation to the immutable journal and indexes the receipt in the revocation index.",
      inputSchema: revokeDecisionSpec,
    },
    async (args) => {
      const r = await revokeDecisionTool(args);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  server.registerTool(
    "cdas_view_reports",
    {
      description: "CDAS report inspection and GUI viewer launcher (cdas.report_viewer_result.v1): deterministically parses CDAS code review reports (cdas-report-*.txt) across all languages (C#, TypeScript/Node, Python, C/C++) and Stage 15 container build/test results, and optionally launches the Tkinter CDAS Report Viewer GUI (tools/cdas-report-viewer/cdas_report_viewer.py).",
      inputSchema: viewReportsSpec,
    },
    async (args) => {
      const r = await viewReportsTool(args, config);
      return { content: [{ type: "text", text: r.text }], ...(r.ok ? {} : { isError: true }) };
    },
  );
  return server;
}

