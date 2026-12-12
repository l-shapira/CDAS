/** CDAS orchestration of the same production export used by offline consumers. */
import { randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
// unused: import { lstatSync, statSync } from "node:fs";
import { canonicalJson, systemClock } from "@cdas/core";
import { bindingHash } from "@cdas/store";
import { captureInventoryBinding, createReader } from "@cdas/repo-intel";
import { digest, digestBytes, type ArtifactReader, type Observation, type Profile } from "@cdas/dede";
import { getApprovedEnvironmentExecution, hashEnvironmentRecipe, validateEnvironmentRecipe, runInSandbox, type EnvRecipeV1, type SandboxRunSpec, type SandboxResult } from "@cdas/runner";
import { bindToolRequirement, planningToolVersion, ToolRequirementError } from "./dede-tool-requirements.js";
import { bindExecutionPlanning } from "./dede-execution-planning.js";
import { bindHostCommands, compileReviewCommands, resolveReviewEnvironment, reviewPlanningInputs, orderedHostCommandIndexes } from "./environment-resolution.js";
import { contextFor, currentDedeReview, dedePolicyIdentity, dedePrivacy, dedeScope, dispatchDedeCommand, documentFor, hostPlanningInputs, loadDede, publishDede, withDedeReview, type WindowsDedeAdapter } from "./dede.js";
import { sanitizer } from "@cdas/dede";
import { cdasPolicy } from "./inventory.js";
import { resolveCacheRoot } from "./cache-root.js";
import { runLogLogger } from "./run-log.js";
import { currentStage0 } from "./stage0.js";
import { readDedeBytes /* unused: , reviewDirectory, safeDirectory */ } from "./dede-storage.js";
import type { CmakeObservation } from "./cmake-observation.js";
import type { Stage15Command, EnvironmentAction } from "./environment-execution.js";

function clampArtifactStrings(value: unknown, maxLen = 60_000): unknown {
  if (typeof value === "string") {
    return value.length > maxLen ? `${value.slice(0, maxLen)}...[TRUNCATED]` : value;
  }
  if (Array.isArray(value)) return value.map((v) => clampArtifactStrings(v, maxLen));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) out[k] = clampArtifactStrings(v, maxLen);
    }
    return out;
  }
  return value;
}

function sanitizeArtifactJson(value: unknown): Buffer {
  return Buffer.from(JSON.stringify(sanitizer(dedePrivacy()).clean(clampArtifactStrings(value))));
}

/** Keep user choices, repository-supplied dependency evidence, and CDAS
 * resolution/acquisition outputs in separate provenance sections. */
function executionProvenanceSections(value: Readonly<Record<string, unknown>>) {
  const { repositoryDependencyFiles, generatedLocks, resolvedPackages, nativeDependencyAcquisitions, nativeDependencyNotes, nativeProviderRecords, ...requested } = value;
  return {
    requested,
    source: { repositoryDependencyFiles: repositoryDependencyFiles ?? [] },
    resolved: { generatedLocks: generatedLocks ?? [], resolvedPackages: resolvedPackages ?? [], nativeDependencyAcquisitions: nativeDependencyAcquisitions ?? [], nativeDependencyNotes: nativeDependencyNotes ?? [], nativeProviderRecords: nativeProviderRecords ?? [] },
  };
}

/** Publish the selected, source-bound toolchain recipe through DEDE before any
 * image build. CDAS then builds only the recipe read back from this validated
 * export; the after-build execution export records this run's observed image identity. */
export async function publishDedeProvisioningPlan(input: {
  profile: Profile; root: string; deny: readonly string[]; storage: string; commands: readonly Stage15Command[]; action: EnvironmentAction;
  overlays: Readonly<Record<string, string>>; selections: Readonly<Record<string, string>>; exclusions: readonly string[];
  recipe: EnvRecipeV1; recipeHash: string;
}) {
  const review = currentDedeReview();
  if (!review || review.profile.sourceDigest !== input.profile.sourceDigest) throw new Error("DEDE provisioning export requires the current source-bound review");
  const valid = validateEnvironmentRecipe(input.recipe);
  if (!valid.valid || hashEnvironmentRecipe(input.recipe) !== input.recipeHash) throw new Error(`DEDE provisioning candidate is invalid: ${valid.errors.join("; ")}`);
  const stage0 = currentStage0();
  const discovery = stage0?.dede_environment_export;
  if (!stage0 || !discovery || discovery.source_digest !== input.profile.sourceDigest || discovery.binding !== input.profile.inventory.binding) throw new Error("DEDE environment discovery export is missing or stale");
  const discoveryBytes = Buffer.from(canonicalJson({ schema: discovery.schema, source_digest: discovery.source_digest, binding: discovery.binding, value: discovery.value }));
  if (digestBytes(discoveryBytes) !== discovery.digest) throw new Error("DEDE environment discovery export digest mismatch");
  runLogLogger.event("dede.consumer.used", { consumer: "execution-provisioning-plan", review_id: stage0.review_id, artifact: stage0.dede_export?.path, digest: stage0.dede_export?.digest, environment_artifact: discovery.path, environment_digest: discovery.digest, source_binding_digest: stage0.source_binding_digest, worker_identity: input.recipeHash, validation: "VERIFIED", evidence: "recipe and command ownership inputs" }, "DEBUG");
  const base = reviewPlanningInputs(hostPlanningInputs(input.selections), input.profile, { overlays: input.overlays, selections: input.selections, exclusions: input.exclusions });
  if (!base.context) throw new Error("DEDE provisioning planning context is unavailable");
  const planningContext = { ...base.context, platform: { status: "available" as const, value: { os: "linux", architecture: "x64" } } };
  const commandInputs = bindHostCommands(input.profile, { ...base, context: { ...planningContext, identity: digest(planningContext) } }, input.commands, input.action);
  const planningInputs = bindExecutionPlanning(input.profile, commandInputs, input.commands, input.recipe);
  const path = "recipes/cdas-provisioning.json";
  const image = { status: "FRESH_BUILD_REQUIRED" as const, digest: null, probes: [] as unknown[], failure_code: null };
  const bytes = Buffer.from(JSON.stringify({ schema: "cdas.dede_provisioning.v1", recipe: input.recipe, recipe_hash: input.recipeHash, prebuild_image: image, execution: { status: "PLANNED", platform: input.recipe.platform } }));
  const overlayAttachments = new Map<string, Uint8Array>();
  const references: import("@cdas/dede").ArtifactReference[] = [
    { path: discovery.path, digest: discovery.digest, bytes: discoveryBytes.length, mediaType: "application/json", role: "dede-environment-discovery", required: true, sanitized: true, completeness: "complete" as const },
    { path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "cdas-provisioning-recipe", required: true, sanitized: true, completeness: "complete" as const },
  ];
  for (const overlay of planningInputs.context?.overlays ?? []) {
    const overlayBytes = Buffer.from(input.overlays[overlay.path]!);
    if (!overlay.artifact || digestBytes(overlayBytes) !== overlay.digest) throw new Error("Overlay content differs from planning identity");
    overlayAttachments.set(overlay.artifact, overlayBytes);
    references.push({ path: overlay.artifact, digest: overlay.digest, bytes: overlayBytes.length, mediaType: "text/plain", role: `${overlay.origin}-input`, required: true, sanitized: true, completeness: "complete" });
  }
  const attachments: ArtifactReader = { scopeIdentity: input.profile.inventory.scopeIdentity, async read(artifactPath) {
    if (artifactPath === discovery.path) return { status: "available", value: discoveryBytes };
    if (artifactPath === path) return { status: "available", value: bytes };
    const overlayValue = overlayAttachments.get(artifactPath);
    if (overlayValue) return { status: "available", value: overlayValue };
    return { status: "absent", reason: "No provisioning-plan attachment" };
  } };
  const document = { ...documentFor(input.profile, planningInputs), artifacts: references };
  const saved = await publishDede(document, review.reviewId, input.root, input.storage, attachments);
  const { bundle } = await loadDede(saved.path, contextFor(document), saved.access);
  const reference = bundle.document.artifacts.find(artifact => artifact.path === path);
  if (!reference || reference.digest !== digestBytes(bytes)) throw new Error("DEDE provisioning export omitted or changed its recipe artifact");
  const exportedBytes = readDedeBytes(dirname(saved.path), join(dirname(saved.path), path), contextFor(document).maxArtifactBytes);
  if (digestBytes(exportedBytes) !== reference.digest) throw new Error("DEDE provisioning recipe artifact failed digest verification");
  const exported = JSON.parse(exportedBytes.toString("utf8")) as { schema?: string; recipe?: EnvRecipeV1; recipe_hash?: string; prebuild_image?: typeof image };
  if (exported.schema !== "cdas.dede_provisioning.v1" || !exported.recipe || exported.recipe_hash !== input.recipeHash || hashEnvironmentRecipe(exported.recipe) !== exported.recipe_hash || !exported.prebuild_image || exported.prebuild_image.digest !== null || exported.prebuild_image.status !== "FRESH_BUILD_REQUIRED") throw new Error("DEDE exported provisioning recipe or fresh-build decision failed verification");
  return { recipe: exported.recipe, recipe_hash: exported.recipe_hash, export: saved };
}

/** Keep a portable proposal when host acquisition, capability or authorization
 * prevents execution. This records the stopped host attempt, never an invented
 * execution observation or a successful setup predicate. */
export async function publishStoppedDede(input: {
  root: string; deny: readonly string[]; action: EnvironmentAction; selections: Readonly<Record<string, string>>;
  overlays: Readonly<Record<string, string>>; status: string; reasons: readonly string[]; provenance?: Readonly<Record<string, unknown>>; cmakePreset?: string | undefined;
}) {
  const review = currentDedeReview();
  if (!review) return null;
  const binding = captureInventoryBinding(input.root, { scope: dedeScope(input.deny), policy: cdasPolicy() });
  if (bindingHash(binding) !== review.profile.inventory.binding) throw new Error("Source changed before stopped-attempt publication");
  const shared = resolveReviewEnvironment(createReader(input.root, binding), input.overlays, input.selections, bindingHash(binding));
  const base = reviewPlanningInputs(hostPlanningInputs(input.selections), review.profile, { ...input, exclusions: shared.exclusions });
  let inputs = base;
  try { inputs = bindHostCommands(review.profile, base, compileReviewCommands(shared.resolution, input.action, shared.allPaths, shared.read, undefined, input.cmakePreset).commands, input.action); }
  catch (error) {
    // A stopped attempt must still be exportable when inferred Stage 15 units
    // cannot be associated with a DEDE project. No command is executed here;
    // preserve the reason and publish the source-bound stop record.
    runLogLogger.event("dede.stopped_command_binding_unavailable", { reason: error instanceof Error ? error.message : String(error), action: input.action }, "WARN");
  }
  const attachments: Record<string, Uint8Array> = {};
  const artifact = (path: string, bytes: Uint8Array, role: string, mediaType = "application/json") => {
    attachments[path] = bytes;
    return { path, digest: digestBytes(bytes), bytes: bytes.length, mediaType, role, required: true, sanitized: true, completeness: "complete" as const };
  };
  const bytes = Buffer.from(JSON.stringify(sanitizer(dedePrivacy()).clean({ authority: "CDAS", status: input.status, reasons: input.reasons, execution: "not-started-or-not-completed; no setup success asserted" })));
  const references = [artifact("attempts/host-stop.json", bytes, "host-attempt-status"), ...(inputs.context?.overlays ?? []).map(overlay => artifact(overlay.artifact!, Buffer.from(input.overlays[overlay.path]!), `${overlay.origin}-input`, "text/plain"))];
  if (input.provenance) {
    const path = "execution/provenance.json";
    const bytes = Buffer.from(JSON.stringify(sanitizer(dedePrivacy()).clean({ schema: "cdas.dede_execution_provenance.v1", sourceDigest: review.profile.sourceDigest,
      scopeIdentity: review.profile.inventory.scopeIdentity, policyIdentity: inputs.policy.identity, ...executionProvenanceSections(input.provenance),
      observed: { status: input.status, reason: sanitizer(dedePrivacy()).text(input.reasons.join("; ")) } })));
    attachments[path] = bytes;
    references.push({ path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "execution-dependency-environment-provenance", required: true, sanitized: true, completeness: "complete" });
  }
  const document = { ...documentFor(review.profile, inputs), artifacts: references };
  return publishDede(document, review.reviewId, input.root, review.storage ?? resolveCacheRoot(), { scopeIdentity: review.profile.inventory.scopeIdentity, async read(path) { return attachments[path] ? { status: "available", value: attachments[path] } : { status: "absent", reason: "No stopped-attempt attachment" }; } });
}

export async function createDedeExecution(input: {
  profile: Profile; root: string; deny: readonly string[]; storage: string; commands: readonly Stage15Command[]; action: EnvironmentAction;
  overlays: Readonly<Record<string, string>>; selections: Readonly<Record<string, string>>; exclusions: readonly string[]; generated?: readonly string[];
  sandbox: Omit<SandboxRunSpec, "argv" | "purpose">;
  provisioning?: EnvRecipeV1 | import("@cdas/runner").WindowsEnvironmentRecipe;
  /** Actual request/approval and acquisition facts supplied by the execution orchestrator. */
  provenance?: Readonly<Record<string, unknown>>;
  adapter?: WindowsDedeAdapter;
  sandboxRunner?: typeof runInSandbox;
}) {
  const inherited = currentDedeReview();
  if (inherited && inherited.profile.sourceDigest !== input.profile.sourceDigest) throw new Error("DEDE source changed during review; recapture required");
  const review = inherited ?? { reviewId: `execution-${randomUUID()}`, profile: input.profile, policyIdentity: dedePolicyIdentity(), storage: input.storage };
  const authorized = <T>(fn: () => T) => withDedeReview(review, fn);
  const environment = input.sandbox.environmentPermit ? getApprovedEnvironmentExecution(input.sandbox.environmentPermit) : null;
  if (!environment || environment.os !== (input.adapter?.os ?? "linux")) throw new Error("DEDE execution requires a verified permit for its adapter platform");
  let base = reviewPlanningInputs(hostPlanningInputs(input.selections), input.profile, input);
  if (input.adapter && input.provisioning && "sdkVersion" in (input.provisioning.ecosystems[0] ?? {})) {
    // Windows provisioning has a distinct catalog. Preserve repository and user
    // constraints; unavailable or substituted families must remain unresolved.
    const recipe = input.provisioning as import("@cdas/runner").WindowsEnvironmentRecipe;
    const tools = { ...base.catalog.tools };
    for (const tool of ["dotnet", "node", "python"] as const) {
      tools[tool] = [...new Set(recipe.ecosystems.filter(e => e.name === tool).map(e => tool === "dotnet" ? e.sdkVersion : tool === "node" ? e.nodeVersion : e.pythonVersion).filter((v): v is string => !!v))].map(version => ({ version, testedDefault: true }));
    }
    base = { ...base, catalog: { revision: digest({ platform: "windows", tools }), tools } };
  }
  const boundInputs = bindHostCommands(input.profile, { ...base, context: { ...base.context!,
    platform: { status: "available", value: { os: environment.os === "windows" ? "win32" : environment.os, architecture: environment.architecture === "amd64" ? "x64" : environment.architecture } },
    limits: { status: "available", value: { timeoutMs: input.sandbox.timeoutMs, memoryBytes: input.sandbox.config.memory_mb * 1024 * 1024, cpu: input.sandbox.config.cpus, maxOutputBytes: input.sandbox.maxOutputBytes, network: input.sandbox.config.network, maxCommands: input.commands.length } },
  } }, input.commands, input.action);
  const inputs = input.provisioning?.platform.os === "linux" && input.sandboxRunner
    ? bindExecutionPlanning(input.profile, boundInputs, input.commands, input.provisioning as EnvRecipeV1) : boundInputs;
  const observations: Observation[] = [];
  const attachments: Record<string, Uint8Array> = {};
  const overlayArtifacts: import("@cdas/dede").ArtifactReference[] = [];
  if (input.provisioning) {
    const path = "recipes/cdas-provisioning.json", bytes = sanitizeArtifactJson({ schema: "cdas.dede_provisioning.v1", recipe: input.provisioning, execution: environment });
    attachments[path] = bytes;
    overlayArtifacts.push({ path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "cdas-provisioning-recipe", required: true, sanitized: true, completeness: "complete" });
  }
  for (const overlay of inputs.context?.overlays ?? []) {
    const bytes = Buffer.from(input.overlays[overlay.path]!);
    if (!overlay.artifact || digestBytes(bytes) !== overlay.digest) throw new Error("Overlay content differs from planning identity");
    attachments[overlay.artifact] = bytes;
    overlayArtifacts.push({ path: overlay.artifact, digest: overlay.digest, bytes: bytes.length, mediaType: "text/plain", role: `${overlay.origin}-input`, required: true, sanitized: true, completeness: "complete" });
  }
  const artifacts: ArtifactReader = { scopeIdentity: input.profile.inventory.scopeIdentity, async read(path) { return attachments[path] ? { status: "available", value: attachments[path] } : { status: "absent", reason: "No review attachment" }; } };
  const scopes = sanitizeArtifactJson({ schema: "cdas.command_scopes.v1", sourceDigest: input.profile.sourceDigest, commands: input.commands.map((command, index) => ({ index, ...command })) });
  attachments["commands/scopes.json"] = scopes;
  overlayArtifacts.push({ path: "commands/scopes.json", digest: digestBytes(scopes), bytes: scopes.length, mediaType: "application/json", role: "command-project-tool-group-scopes", required: true, sanitized: true, completeness: "complete" });
  const attemptPath = "execution/attempt.json";
  const attempt = Buffer.from(JSON.stringify({ schema: "cdas.worker_attempt.v1", id: randomUUID() }));
  attachments[attemptPath] = attempt;
  overlayArtifacts.push({ path: attemptPath, digest: digestBytes(attempt), bytes: attempt.length, mediaType: "application/json",
    role: "worker-attempt-identity", required: true, sanitized: true, completeness: "complete" });
  const initial = { ...documentFor(input.profile, inputs), artifacts: overlayArtifacts };
  if (initial.plan.execution?.unresolved.length) runLogLogger.event("dede.execution-plan-blocked", { source: input.profile.sourceDigest, correction: "resolve-bound-planning-inputs", reasons: initial.plan.execution.unresolved, actions: initial.plan.execution.actions.filter(a => a.status === "blocked").map(a => ({ id: a.id, project: a.project, group: a.group, reasons: a.reasons })) }, "WARN");
  const saved = await authorized(() => publishDede(initial, review.reviewId, input.root, input.storage, artifacts));
  const { bundle } = await authorized(() => loadDede(saved.path, contextFor(initial), saved.access));
  const completed: string[] = [];
  type RuntimeProbe = Pick<SandboxResult, "outcome" | "exit_code" | "stdout" | "stderr" | "reasons"> & { evidence?: SandboxResult["evidence"] };
  const runtimeProbes = new Map<string, RuntimeProbe>();
  // Runtime prerequisites come from a real probe in the selected execution image.
  const runtimeOwners = new Set(bundle.document.plan.recipes.flatMap(r => r.commands.flatMap(c => c.prerequisites)));
  for (const recipe of bundle.document.plan.recipes.filter(r => r.commands.length || runtimeOwners.has(`${r.project}:runtime`))) {
    const executable = recipe.runtime.tool === "python" ? "python3" : recipe.runtime.tool === "gcc" ? "gcc" : recipe.runtime.tool;
    const argv = [executable, executable === "gcc" ? "-dumpfullversion" : "--version"];
    const start = systemClock.nowIso();
    const probeSpec = { ...input.sandbox, argv, purpose: `DEDE runtime prerequisite ${recipe.project}`, maxOutputBytes: 4096, timeoutMs: Math.min(60_000, input.sandbox.timeoutMs) };
    let probe: RuntimeProbe;
    const probeKey = `${executable}@${recipe.runtime.selected}`;
    const reused = input.sandboxRunner ? runtimeProbes.get(probeKey) : undefined;
    try { probe = reused ?? (input.adapter ? await input.adapter.run(probeSpec, ".") : await (input.sandboxRunner ?? runInSandbox)(probeSpec, undefined, runLogLogger)); }
    catch (error) {
      probe = { outcome: "SANDBOX_UNAVAILABLE", exit_code: null, stdout: "", stderr: "", reasons: [error instanceof Error ? error.message : String(error)] };
    }
    const actual = /\bv?(\d+\.\d+(?:\.\d+)?)/.exec(probe.stdout)?.[1] ?? null;
    const succeeded = probe.outcome === "EXITED" && probe.exit_code === 0 && actual === recipe.runtime.selected;
    if (succeeded && input.sandboxRunner && probe.evidence?.session) runtimeProbes.set(probeKey, probe);
    const endedAt = systemClock.nowIso();
    const id = randomUUID(), path = `attempts/${id}/runtime.json`;
    const details = sanitizer(dedePrivacy()).clean({ reused: !!reused, worker: probe.evidence?.session ?? null, project: recipe.project, expected: recipe.runtime.selected, actual, argv, outcome: probe.outcome, exitCode: probe.exit_code, reasons: probe.reasons, stdout: probe.stdout, stderr: probe.stderr });
    runLogLogger.event("dede.runtime-prerequisite", { project: recipe.project, expected: recipe.runtime.selected, actual, outcome: probe.outcome, exit_code: probe.exit_code, succeeded }, succeeded ? "INFO" : "WARN");
    const bytes = Buffer.from(JSON.stringify(details)); attachments[path] = bytes;
    observations.push({ id, sequence: observations.length, sourceDigest: input.profile.sourceDigest, scopeIdentity: input.profile.inventory.scopeIdentity, policyIdentity: inputs.policy.identity, environmentId: bundle.document.plan.environmentId,
      recipeId: recipe.recipeId!, project: recipe.project, action: `${recipe.project}:runtime`, kind: "property", outcome: succeeded ? "succeeded" : input.sandbox.signal?.aborted ? "cancelled" : probe.outcome === "TIMEOUT" ? "timed-out" : probe.outcome === "SANDBOX_UNAVAILABLE" ? "unavailable" : "failed", command: { status: "unprobed", reason: "CDAS runtime probe, not a project action" }, cwd: ".", executor: input.adapter ? "CDAS.runInWindowsSandbox.runtime-probe" : "CDAS.runInSandbox.runtime-probe", startedAt: start, endedAt, durationMs: Math.max(0, Date.parse(endedAt) - Date.parse(start)), exitCode: probe.exit_code, signal: null,
      artifacts: [{ path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "runtime-probe", required: true, sanitized: true, completeness: succeeded ? "complete" : "partial" }], output: { completeness: probe.outcome === "OUTPUT_LIMIT" ? "truncated" : "complete", capturedBytes: Buffer.byteLength(probe.stdout) + Buffer.byteLength(probe.stderr), capBytes: 4096 },
      properties: { "runtime.tool": { status: "available", value: recipe.runtime.tool }, "runtime.version": probe.outcome === "EXITED" && probe.exit_code === 0 && actual ? { status: "available", value: actual } : { status: "unprobed", reason: "Runtime version could not be measured" } }, environment: {}, controls: { status: "unprobed", reason: "Full execution controls are recorded on project actions" }, acquisition: { status: "absent", reason: "Runtime probe performs no acquisition" }, hostResults: { status: "absent", reason: "Runtime probe has no application verdict" } });
    if (succeeded) completed.push(`${recipe.project}:runtime`);
    if (probe.outcome === "SANDBOX_UNAVAILABLE" || input.sandbox.signal?.aborted) break;
  }
  const exportedCommands = bundle.document.plan.recipes.flatMap(r => r.commands);
  const verifiedTools = new Map<string, SandboxResult>();
  const requiredTool = async (index: number, sandbox: Omit<SandboxRunSpec, "argv" | "purpose">) => {
    const source = input.commands[index];
    if (!source?.scope) throw new Error("Required tool scope missing from command producer");
    for (const tool of source.scope.tools) {
      const primary = bundle.document.plan.recipes.find(r => r.commands.some(c => c.id.startsWith(`cdas:${input.action}:${index}:`)))?.runtime;
      const primaryExecutable = primary?.tool === "python" ? "python3" : primary?.tool;
      if (tool === primaryExecutable) continue; // Its project runtime prerequisite is checked by dispatch.
      let requirement: ReturnType<typeof bindToolRequirement>;
      try { requirement = bindToolRequirement(input.profile, source.scope, tool, input.provisioning, primary); }
      catch (error) { runLogLogger.event("dede.tool-requirement-rejected", { code: error instanceof ToolRequirementError ? error.code : "INVALID_REQUIREMENT", correction: error instanceof ToolRequirementError ? error.correction : "inspect-failure", tool, projects: source.scope.units, group: source.scope.group, source: input.profile.sourceDigest, reason: error instanceof Error ? error.message : "Invalid scoped requirement" }, "ERROR"); throw error; }
      const scoped = bundle.document.plan.execution?.tools.filter(t => requirement.projects.includes(t.project) && t.selection.tool === (tool === "python3" ? "python" : tool === "ctest" ? "cmake" : tool));
      if (scoped?.length && scoped.every(t => t.selection.selected === planningToolVersion(requirement) && completed.includes(`${t.id}:observed`))) continue;
      const key = digest({ key: requirement.key, expected: requirement.expected, provisioning: requirement.provisioningIdentity });
      const reused = input.sandboxRunner ? verifiedTools.get(key) : undefined;
      const probeSpec = { ...sandbox, argv: requirement.probeArgv, purpose: `DEDE required tool ${requirement.id}`, timeoutMs: Math.min(60_000, sandbox.timeoutMs), maxOutputBytes: Math.min(4096, sandbox.maxOutputBytes) };
      const probe = reused ?? (input.adapter ? await input.adapter.run(probeSpec, source.scope.cwd) : await (input.sandboxRunner ?? runInSandbox)(probeSpec, undefined, runLogLogger));
      const actual = /\bv?(\d+\.\d+(?:\.\d+)?)/.exec(probe.stdout)?.[1];
      const succeeded = probe.outcome === "EXITED" && probe.exit_code === 0 && actual === requirement.expected;
      const path = `tools/${randomUUID()}.json`, bytes = Buffer.from(JSON.stringify(sanitizer(dedePrivacy()).clean({ requirement, reused: !!reused, actual: actual ?? null, succeeded, evidence: probe.evidence, outcome: probe.outcome })));
      attachments[path] = bytes;
      overlayArtifacts.push({ path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "required-tool-probe", required: true, sanitized: true, completeness: succeeded ? "complete" : "partial" });
      runLogLogger.event("dede.tool-prerequisite", { requirement: requirement.id, projects: requirement.projects, group: requirement.group, ecosystem: requirement.key.ecosystem, tool, expected: requirement.expected, actual, succeeded, reused: !!reused, worker: probe.evidence.session?.container_id }, succeeded ? "INFO" : "WARN");
      if (!succeeded) throw new Error(`Required tool ${tool} did not match its exact provisioning identity`);
      if (input.sandboxRunner && probe.evidence.session) verifiedTools.set(key, probe);
    }
  };
  // The combination profile is a declaration. Establish every scoped selection
  // from this worker before prepareDispatch can admit an application command.
  for (const tool of bundle.document.plan.execution?.tools ?? []) {
    const action = bundle.document.plan.execution!.actions.find(a => a.status === "planned" && a.tools.includes(tool.id));
    if (!action || tool.selection.status !== "selected") continue;
    const index = Number(action.command.split(":")[2]);
    const scope = input.commands[index]?.scope;
    if (!scope) throw new Error("Scoped measurement lacks a command producer");
    const executable = tool.selection.tool === "python" ? "python3" : tool.selection.tool;
    const requirement = bindToolRequirement(input.profile, { ...scope, tools: [...new Set([...scope.tools, executable])] }, executable, input.provisioning);
    if (!requirement.projects.includes(tool.project) || planningToolVersion(requirement) !== tool.selection.selected) throw new Error("Scoped selection differs from approved provisioning");
    const probeKey = `${executable}@${tool.selection.selected}`;
    const reused = input.sandboxRunner ? runtimeProbes.get(probeKey) : undefined;
    const startedAt = systemClock.nowIso();
    const probe: RuntimeProbe = reused ?? await (input.sandboxRunner ?? runInSandbox)({ ...input.sandbox, argv: requirement.probeArgv, purpose: `DEDE scoped selection ${tool.id}`, timeoutMs: Math.min(60_000, input.sandbox.timeoutMs), maxOutputBytes: 4096 }, undefined, runLogLogger);
    const endedAt = systemClock.nowIso();
    const actual = /\bv?(\d+\.\d+(?:\.\d+)?)/.exec(probe.stdout)?.[1] ?? null;
    const succeeded = probe.outcome === "EXITED" && probe.exit_code === 0 && actual === requirement.expected;
    if (succeeded && input.sandboxRunner && probe.evidence?.session) runtimeProbes.set(probeKey, probe);
    const path = `tools/${randomUUID()}.json`, bytes = sanitizeArtifactJson({ selection: tool, requirement, succeeded, actual, reused: !!reused, evidence: probe.evidence, outcome: probe.outcome, stdout: probe.stdout, stderr: probe.stderr });
    attachments[path] = bytes;
    const artifact = { path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "scoped-tool-observation", required: true, sanitized: true, completeness: succeeded ? "complete" as const : "partial" as const };
    overlayArtifacts.push(artifact);
    observations.push({ id: randomUUID(), sequence: observations.length, sourceDigest: input.profile.sourceDigest, scopeIdentity: input.profile.inventory.scopeIdentity,
      policyIdentity: inputs.policy.identity, environmentId: bundle.document.plan.environmentId, recipeId: bundle.document.plan.recipes.find(r => r.project === tool.project)!.recipeId!,
      project: tool.project, action: `${tool.id}:observed`, kind: "property", outcome: succeeded ? "succeeded" : input.sandbox.signal?.aborted ? "cancelled" : probe.outcome === "TIMEOUT" ? "timed-out" : probe.outcome === "SANDBOX_UNAVAILABLE" ? "unavailable" : "failed",
      command: { status: "unprobed", reason: "Host scoped tool verification, not an application action" }, cwd: ".", executor: "CDAS.scoped-tool-verification", startedAt, endedAt, durationMs: Math.max(0, Date.parse(endedAt) - Date.parse(startedAt)), exitCode: probe.exit_code, signal: null,
      artifacts: [artifact], output: { completeness: probe.outcome === "OUTPUT_LIMIT" ? "truncated" : "complete", capBytes: 4096, capturedBytes: Buffer.byteLength(probe.stdout) + Buffer.byteLength(probe.stderr) },
      properties: { "tool.name": { status: "available", value: tool.selection.tool }, "tool.version": actual ? { status: "available", value: actual } : { status: "unprobed", reason: "No measured version" }, "execution.group": { status: "available", value: action.group } },
      environment: {}, controls: { status: "unprobed", reason: "Probe sidecar retains worker evidence; application controls are measured separately" }, acquisition: { status: "absent", reason: "Tool verification performs no acquisition" }, hostResults: { status: "absent", reason: "Tool verification is not an application verdict" } });
    runLogLogger.event("dede.scoped-tool-observation", { tool: tool.id, project: tool.project, group: action.group, expected: tool.selection.selected, actual, succeeded, reused: !!reused, worker: probe.evidence?.session?.container_id }, succeeded ? "INFO" : "WARN");
    if (succeeded) completed.push(`${tool.id}:observed`);
    if (probe.outcome === "SANDBOX_UNAVAILABLE" || input.sandbox.signal?.aborted) break;
  }
  return {
    commandOrder: bundle.document.plan.execution ? bundle.document.plan.execution.order.map(id => Number(id.split(":")[2])) : orderedHostCommandIndexes(exportedCommands),
    initialExport: saved,
    get runtimeVersions() { return observations.flatMap(o => o.kind === "property" && o.outcome === "succeeded" && o.properties["runtime.version"]?.status === "available" ? [String(o.properties["runtime.version"].value)] : []); },
    get runtimeRecords() { return observations.flatMap(o => {
      const tool = o.properties["runtime.tool"] ?? o.properties["tool.name"], version = o.properties["runtime.version"] ?? o.properties["tool.version"];
      return o.kind === "property" && tool?.status === "available" && version?.status === "available" ? [{ tool: String(tool.value), version: String(version.value) }] : [];
    }); },
    async execute(index: number, sandbox: Omit<SandboxRunSpec, "argv" | "purpose">, serviceSnapshot?: () => readonly { engine: string; ready: boolean; image: string; requestedImage: string | null; startedAt: string | null; endedAt: string | null; reasons: readonly string[] }[]) {
      const command = exportedCommands.find(c => c.id.startsWith(`cdas:${input.action}:${index}:`));
      if (!command) throw new Error(`Command missing from validated production export: ${bundle.document.plan.recipes.map(r => `${r.project}: ${r.unresolved.join("; ")}`).join(" | ")}`);
      // A newly attempted prerequisite supersedes its earlier success. Descendant
      // actions must be established again even if they succeeded on an old attempt.
      const invalidated = new Set([command.id]);
      for (let changed = true; changed;) {
        changed = false;
        for (const dependent of exportedCommands) if (!invalidated.has(dependent.id) && dependent.prerequisites.some(id => invalidated.has(id))) { invalidated.add(dependent.id); changed = true; }
      }
      for (let i = completed.length - 1; i >= 0; i--) if (invalidated.has(completed[i]!)) completed.splice(i, 1);
      const guardedRunner: typeof runInSandbox = async (spec, cli, logger) => {
        // dispatchDedeCommand validates authorization/source/limits/prerequisites
        // before it invokes this adapter, including before any additional probe.
        await requiredTool(index, sandbox);
        return (input.sandboxRunner ?? runInSandbox)(spec, cli, logger);
      };
      const adapter = input.adapter ? { ...input.adapter, run: async (spec: SandboxRunSpec, cwd: string) => { await requiredTool(index, sandbox); return input.adapter!.run(spec, cwd); } } : undefined;
      const result = await authorized(() => dispatchDedeCommand(bundle, command.id, { root: input.root, deny: input.deny, authorized: true, completedPrerequisites: completed, sandbox, sandboxRunner: guardedRunner, ...(adapter ? { adapter } : {}) }));
      const services = sanitizer(dedePrivacy()).clean(serviceSnapshot?.() ?? []);
      let observation = result.observation;
      if (services.length) {
        const path = `attempts/${observation.id}/services.json`, bytes = Buffer.from(JSON.stringify({ authority: "CDAS", context: "companions in this command's network namespace before teardown", services }));
        attachments[path] = bytes;
        observation = { ...observation, artifacts: [...observation.artifacts, { path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "service-readiness", required: true, sanitized: true, completeness: "complete" }],
          properties: { ...observation.properties, ...Object.fromEntries(services.flatMap(service => [
            [`service.${service.engine}.ready`, { status: "available" as const, value: service.ready }],
            [`service.${service.engine}.image`, { status: "available" as const, value: service.image }],
          ])) } };
      }
      observations.push({ ...observation, sequence: observations.length });
      if (services.length) {
        const starts = services.flatMap(service => service.startedAt ? [service.startedAt] : []).sort(), ends = services.flatMap(service => service.endedAt ? [service.endedAt] : []).sort();
        const precise = starts.length === services.length && ends.length === services.length;
        const startedAt = precise ? starts[0]! : observation.startedAt, endedAt = precise ? ends.at(-1)! : observation.endedAt;
        observations.push({ ...observation, id: randomUUID(), sequence: observations.length, action: `service-readiness:${observation.id}`, kind: "property", outcome: services.every(service => service.ready) ? "succeeded" : "failed",
          command: { status: "unprobed", reason: "CDAS companion readiness probe; not the application command" }, executor: "CDAS.companion-readiness",
          startedAt, endedAt, durationMs: Math.max(0, Date.parse(endedAt) - Date.parse(startedAt)),
          exitCode: null, signal: null, environment: {}, controls: { status: "unprobed", reason: "Application container controls do not establish companion container controls; readiness sidecar supplies only the observed service properties" },
          properties: Object.fromEntries(Object.entries(observation.properties).filter(([name]) => name.startsWith("service."))),
          artifacts: observation.artifacts.filter(artifact => artifact.role === "service-readiness"),
          output: { completeness: "complete", capturedBytes: 0, capBytes: 0 }, hostResults: { status: "absent", reason: "Service readiness is separate from application test outcomes" } });
      }
      Object.assign(attachments, result.attachments);
      if (result.run.outcome === "EXITED" && result.run.exit_code === 0) completed.push(command.id);
      return result.run;
    },
    async finish(session?: SandboxResult, cmake: readonly CmakeObservation[] = []) {
      for (const configuration of cmake) {
        const command = exportedCommands.find(item => item.id.startsWith(`cdas:${input.action}:${configuration.command_index}:`));
        const observed = observations.filter(item => item.action === command?.id && item.kind === "execution").at(-1);
        if (!observed) continue;
        const index = observations.indexOf(observed);
        const path = `attempts/${observed.id}/cmake.json`;
        const bytes = sanitizeArtifactJson({
          schema: "cdas.cmake_observation.v1", commandId: observed.action, attemptId: observed.id, configuration,
        });
        const artifact = { path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json",
          role: "cmake-configure-evidence", required: true, sanitized: true, completeness: "complete" as const };
        attachments[path] = bytes;
        overlayArtifacts.push(artifact);
        observations[index] = { ...observed, artifacts: [...observed.artifacts, artifact] };
      }
      if (session) {
        const path = "worker/lifecycle.json", bytes = sanitizeArtifactJson({ outcome: session.outcome, reasons: session.reasons, evidence: session.evidence });
        attachments[path] = bytes;
        overlayArtifacts.push({ path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "worker-lifecycle", required: true, sanitized: true, completeness: session.evidence.cleanup_verified ? "complete" : "partial" });
      }
      if (input.provenance) {
        const path = "execution/provenance.json";
        const bytes = sanitizeArtifactJson({
          schema: "cdas.dede_execution_provenance.v1",
          sourceDigest: input.profile.sourceDigest,
          scopeIdentity: input.profile.inventory.scopeIdentity,
          policyIdentity: inputs.policy.identity,
          ...executionProvenanceSections(input.provenance),
          observed: {
            runtimeVersions: observations.flatMap(o => {
              const tool = o.properties["runtime.tool"] ?? o.properties["tool.name"];
              const version = o.properties["runtime.version"] ?? o.properties["tool.version"];
              return o.outcome === "succeeded" && tool?.status === "available" && version?.status === "available"
                ? [{ project: o.project, tool: String(tool.value), version: String(version.value), action: o.action }]
                : [];
            }),
            imageDigests: [...new Set(observations.flatMap(o => {
              const image = o.properties["image.resolvedDigest"];
              return image?.status === "available" ? [String(image.value)] : [];
            }))].sort(),
            generatedLockArtifacts: overlayArtifacts.filter(a => /lock/i.test(a.role) || /lock/i.test(a.path)).map(a => ({ path: a.path, digest: a.digest, role: a.role })),
          },
        });
        attachments[path] = bytes;
        overlayArtifacts.push({ path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "execution-dependency-environment-provenance", required: true, sanitized: true, completeness: "complete" });
      }
      // No automatic remedy permission is inferred from ordinary build approval.
      const final = { ...documentFor(input.profile, inputs, observations), artifacts: overlayArtifacts };
      return authorized(() => publishDede(final, review.reviewId, input.root, input.storage, artifacts));
    },
  };
}
