/** All-part evidence index. Loading is inspection only and grants no execution authority. */
import { randomUUID } from "node:crypto";
import { writeFileSync } from "node:fs";
import { guardedRename } from "@cdas/core";
import { dirname, join, relative, resolve } from "node:path";
import { digest, digestBytes, type EnvironmentDocument, type LoadContext, loadBundle, sanitizer } from "@cdas/dede";
import { currentDedeReview, contextFor, documentFor, dedePrivacy } from "./dede.js";
import { contained, readDedeBytes, reviewDirectory, safeDirectory, storedArtifacts, type ReviewAccess } from "./dede-storage.js";
import { resolveCacheRoot } from "./cache-root.js";
import type { CmakeObservation } from "./cmake-observation.js";
import { logEvent } from "./run-log.js";

export interface ImageProgress {
  decision: "BEFORE_CATALOG" | "CATALOG_EVALUATED" | "BASE_SELECTED" | "IMAGE_VERIFIED" | "COMMANDS_RECORDED";
  unit_ids: string[];
  base_reference: string | null;
  base_digest: string | null;
  recipe_hash: string | null;
  execution_digest: string | null;
  provisioning: string | null;
  reasons: string[];
  requirements?: Array<{ unit: string; component: string; version: string | null; status: string; sources: string[] }>;
  platform?: { os: string; architecture: string };
  parent_scope_identity?: string;
  catalog_evaluations?: Array<{ unit_ids: string[]; status: string; reference: string | null; reasons: string[] }>;
  capability_probes?: Array<{ component: string; expected: string; actual: string | null; status: string }>;
}
export interface RunPart {
  group: string;
  status: string;
  reason: string;
  image_progress?: ImageProgress;
  initial?: string;
  final?: string;
}
interface BundleRef { path: string; digest: string }
interface IndexedPart { group: string; status: string; reason: string; image_progress?: ImageProgress; initial: BundleRef | null; final: BundleRef | null }
export interface RunManifestReference { path: string; digest: string; complete: boolean; executionComplete: boolean; runtimeCoverage?: Array<{ project: string; entryPoints: number; observedAttempts: number; completedTests: number; completedChecks: number; status: string }>; environmentProvenance?: Array<{ group: string; path: string; digest: string; value: unknown; platform: { requested: unknown; observed: Array<{ project: string; os: string; architecture: string }> }; toolSelections: Array<{ project: string; tool: string; role: string; requested: string | null; selected: string | null; origin: string | null; observed: string | null; verification: string }>; dependencies: Array<{ project: string; name: string; requested: string | null; resolved: string | null; integrity: string | null; source: string | null; evidencePath: string; evidenceDigest: string; dependencyFile: string | null; dependencyFileDigest: string | null; recordOrigin: string; verification: string }> }> }

function portablePath(path: string): boolean {
  return !!path && !path.includes("\\") && !path.startsWith("/") && !path.includes(":") && path.split("/").every(p => !!p && p !== "." && p !== "..");
}
async function readBundle(base: string, reference: BundleRef, context: LoadContext): Promise<EnvironmentDocument> {
  if (!portablePath(reference.path) || !reference.path.endsWith("/environment.json")) throw new Error("Unsafe run bundle reference");
  const path = contained(base, join(base, reference.path));
  const bytes = readDedeBytes(base, path, context.maxBundleBytes);
  if (digestBytes(bytes) !== reference.digest) throw new Error("Run bundle digest differs");
  const { bundle } = await loadBundle(bytes.toString("utf8"), context, { artifacts: storedArtifacts(dirname(path), context), privacy: dedePrivacy() });
  return bundle.document;
}
async function deriveManifest(access: ReviewAccess, context: LoadContext, expectedProjects: readonly string[], parts: readonly IndexedPart[]) {
  if (!parts.length || parts.length > 1000 || expectedProjects.length > 10000 || new Set(parts.map(p => p.group)).size !== parts.length || new Set(expectedProjects).size !== expectedProjects.length) throw new Error("Invalid run denominator");
  const base = reviewDirectory(access);
  const actions: Array<{ group: string; project: string; owners: string[]; purpose: string; id: string; state: string; attempts: string[]; processOutcome?: string; hostResults: EnvironmentDocument["reconciliation"]["observations"][number]["hostResults"] }> = [];
  const environmentProvenance: NonNullable<RunManifestReference["environmentProvenance"]> = [];
  const configureEvidence: Array<{ group: string; project: string; commandId: string; attemptId: string; path: string; digest: string; configuration: CmakeObservation }> = [];
  const requiredGaps = new Map<string, { id: string; subject: string; disposition: string; reason: string }>();
  for (const part of parts) {
    if (!part.group || typeof part.status !== "string" || typeof part.reason !== "string" || (part.initial === null) !== (part.final === null)) throw new Error("Invalid run part");
    if (!part.initial || !part.final) continue;
    // Independently validate every initial AND final bundle and every required sidecar.
    const initial = await readBundle(base, part.initial, context);
    const final = await readBundle(base, part.final, context);
    for (const observation of final.reconciliation.observations) {
      for (const artifact of observation.artifacts.filter(item => item.role === "cmake-configure-evidence")) {
        const path = contained(base, join(base, dirname(part.final.path), artifact.path));
        const bytes = readDedeBytes(base, path, context.maxArtifactBytes);
        const value = JSON.parse(bytes.toString("utf8")) as { schema?: string; commandId?: string; attemptId?: string; configuration?: CmakeObservation };
        const image = observation.properties["image.resolvedDigest"];
        if (digestBytes(bytes) !== artifact.digest || value.schema !== "cdas.cmake_observation.v1" || value.commandId !== observation.action
          || value.attemptId !== observation.id || !value.configuration || value.configuration.source_binding !== final.profile.inventory.binding
          || (value.configuration.status === "OBSERVED" && (observation.outcome !== "succeeded" || image?.status !== "available" || image.value !== value.configuration.execution_image))) {
          throw new Error("CMake configure evidence differs from the bound command attempt");
        }
        configureEvidence.push({ group: part.group, project: observation.project, commandId: observation.action,
          attemptId: observation.id, path: relative(base, path).replace(/\\/g, "/"), digest: artifact.digest, configuration: value.configuration });
      }
    }
    const initialAttempt = initial.artifacts.filter(artifact => artifact.role === "worker-attempt-identity");
    const finalAttempt = final.artifacts.filter(artifact => artifact.role === "worker-attempt-identity");
    if (initialAttempt.length > 1 || finalAttempt.length > 1 || initialAttempt[0]?.digest !== finalAttempt[0]?.digest) {
      throw new Error("Run part combines exports from different worker attempts");
    }
    const provenanceArtifacts = final.artifacts.filter(a => a.role === "execution-dependency-environment-provenance");
    if (provenanceArtifacts.length > 1) throw new Error("Duplicate DEDE execution provenance artifact");
    for (const artifact of provenanceArtifacts) {
      const path = contained(base, join(base, dirname(part.final.path), artifact.path));
      const bytes = readDedeBytes(base, path, context.maxArtifactBytes);
      if (digestBytes(bytes) !== artifact.digest) throw new Error("DEDE execution provenance digest differs");
      const value = JSON.parse(bytes.toString("utf8")) as { schema?: string; sourceDigest?: string; scopeIdentity?: string; policyIdentity?: string; resolved?: { resolvedPackages?: Array<{ project?: string | null; ecosystem?: string; name?: string; resolvedVersion?: string; source?: string; integrity?: string; dependencyFile?: string | null; dependencyFileDigest?: string | null; recordOrigin?: string }> }; requested?: { resolvedPackages?: Array<{ project?: string | null; ecosystem?: string; name?: string; resolvedVersion?: string; source?: string; integrity?: string; dependencyFile?: string | null; dependencyFileDigest?: string | null; recordOrigin?: string }> } };
      if (value.schema !== "cdas.dede_execution_provenance.v1" || value.sourceDigest !== context.sourceDigest || value.scopeIdentity !== context.scopeIdentity || value.policyIdentity !== context.policyIdentity) throw new Error("DEDE execution provenance binding differs");
      const toolSelections = (initial.plan.execution?.tools ?? []).map(tool => {
        const selection = tool.selection;
        const observed = final.reconciliation.observations.flatMap(observation => {
          if (observation.project !== tool.project || observation.outcome !== "succeeded") return [];
          const name = observation.properties["tool.name"] ?? observation.properties["runtime.tool"];
          const version = observation.properties["tool.version"] ?? observation.properties["runtime.version"];
          return name?.status === "available" && String(name.value) === selection.tool && version?.status === "available" ? [String(version.value)] : [];
        }).at(-1) ?? null;
        return { project: tool.project, tool: selection.tool, role: tool.role, requested: selection.userChoice, selected: selection.selected, origin: selection.origin,
          observed, verification: !observed ? "not-observed" : observed === selection.selected ? "exact" : "substituted" };
      });
      const resolvedPackages = value.resolved?.resolvedPackages ?? value.requested?.resolvedPackages ?? [];
      const dependencies: NonNullable<RunManifestReference["environmentProvenance"]>[number]["dependencies"] = initial.profile.projects.flatMap(project => {
        const exact = project.dependencies.filter(dependency => dependency.version).map(dependency => ({
          project: project.id, name: dependency.name, requested: dependency.constraint, resolved: dependency.version, integrity: dependency.integrity ?? null,
          source: dependency.resolvedSource ?? dependency.location ?? null, evidencePath: dependency.evidence.path, evidenceDigest: dependency.evidence.digest,
          dependencyFile: dependency.evidence.path === project.manifest.path ? null : dependency.evidence.path,
          dependencyFileDigest: dependency.evidence.path === project.manifest.path ? null : dependency.evidence.digest,
          recordOrigin: dependency.evidence.path === project.manifest.path ? "DEDE source declaration" : "DEDE repository dependency file",
          verification: dependency.integrity ? "repository version and expected integrity recorded; installation observation not claimed" : "repository version recorded; integrity unavailable",
        }));
        const declared = project.dependencies.filter(dependency => !dependency.version).map(dependency => {
          const fromDede = exact.filter(record => record.project === project.id && record.name === dependency.name);
          const fromRecipe = resolvedPackages.filter(record => record.name === dependency.name && (!record.project || record.project === project.id));
          const versions = [...new Set([...fromDede.map(record => record.resolved!), ...fromRecipe.flatMap(record => record.resolvedVersion ? [record.resolvedVersion] : [])])];
          const matching = [...fromDede, ...fromRecipe.filter(record => !versions.length || record.resolvedVersion === versions[0])];
          const selected = versions.length === 1 ? matching[0] : undefined;
          return { project: project.id, name: dependency.name, requested: dependency.constraint, resolved: versions.length ? versions.join(", ") : null,
            integrity: selected?.integrity ?? null, source: selected?.source ?? null, evidencePath: dependency.evidence.path, evidenceDigest: dependency.evidence.digest,
            dependencyFile: selected && "dependencyFile" in selected ? selected.dependencyFile : project.lock.status === "available" ? project.lock.value.path : null,
            dependencyFileDigest: selected && "dependencyFileDigest" in selected ? selected.dependencyFileDigest : project.lock.status === "available" ? project.lock.value.digest : null,
            recordOrigin: fromDede.length ? "DEDE repository dependency file" : fromRecipe.length ? "CDAS normalized repository dependency file" : "repository declaration only",
            verification: versions.length > 1 ? `multiple repository versions recorded (${versions.join(", ")}); package-specific edge required` : selected?.integrity ? "expected repository integrity recorded; installation observation not claimed" : versions.length === 1 ? "repository version recorded; integrity unavailable" : "resolved version absent from exported dependency evidence" };
        });
        return [...exact, ...declared];
      });
      const represented = new Set(dependencies.map(record => `${record.project}\0${record.name}\0${record.resolved ?? ""}`));
      for (const record of resolvedPackages) {
        if (!record.name || !record.resolvedVersion || represented.has(`${record.project ?? ""}\0${record.name}\0${record.resolvedVersion}`)) continue;
        dependencies.push({ project: record.project ?? record.dependencyFile ?? "unassociated repository dependency file", name: record.name, requested: null, resolved: record.resolvedVersion,
          integrity: record.integrity ?? null, source: record.source ?? null, evidencePath: record.dependencyFile ?? "", evidenceDigest: record.dependencyFileDigest ?? "",
          dependencyFile: record.dependencyFile ?? null, dependencyFileDigest: record.dependencyFileDigest ?? null, recordOrigin: record.recordOrigin ?? "CDAS normalized repository dependency file",
          verification: record.integrity ? "expected repository integrity recorded; installation observation not claimed" : "repository version recorded; integrity unavailable" });
      }
      const platform = { requested: initial.plan.inputs.context?.platform ?? { status: "unprobed", reason: "No target platform was declared" },
        observed: final.reconciliation.observations.flatMap(observation => observation.controls.status === "available" ? [{ project: observation.project, os: observation.controls.value.platform, architecture: observation.controls.value.architecture }] : []) };
      environmentProvenance.push({ group: part.group, path: relative(base, path).replace(/\\/g, "/"), digest: artifact.digest, value, platform, toolSelections, dependencies });
    }
    for (const requirement of final.profile.requirements.filter(r => r.required && r.applicability === "applicable" && !["resolved", "waived"].includes(r.disposition))) requiredGaps.set(requirement.id, { id: requirement.id, subject: requirement.subject, disposition: requirement.disposition, reason: requirement.reason });
    for (const reason of final.plan.execution?.unresolved ?? []) {
      const id = `combined:${part.group}:${digest(reason)}`;
      requiredGaps.set(id, { id, subject: part.group, disposition: "blocked", reason });
    }
    if (initial.plan.environmentId !== final.plan.environmentId || digest(initial.plan) !== digest(final.plan)) throw new Error("Run part changed its plan between initial and final exports");
    if (digest([...initial.profile.projects.map(p => p.id)].sort()) !== digest([...expectedProjects].sort())) throw new Error("Run project denominator differs from the bound profile");
    const partActions = new Map<string, typeof actions[number]>();
    const latestByAction = new Map<string, EnvironmentDocument["reconciliation"]["observations"][number]>();
    const scopesArtifact = initial.artifacts.find(a => a.path === "commands/scopes.json" && a.required);
    const scopes: { index: number; executable: string; args: string[]; scope: { units: string[]; manifests: string[]; cwd: string; purpose: string } }[] = [];
    if (scopesArtifact) {
      const path = contained(base, join(base, dirname(part.initial.path), scopesArtifact.path));
      const bytes = readDedeBytes(base, path, context.maxArtifactBytes);
      if (digestBytes(bytes) !== scopesArtifact.digest) throw new Error("Run command scope digest differs");
      const parsed = JSON.parse(bytes.toString("utf8"));
      if (parsed.schema !== "cdas.command_scopes.v1" || parsed.sourceDigest !== context.sourceDigest || !Array.isArray(parsed.commands)) throw new Error("Invalid run command scopes");
      scopes.push(...parsed.commands);
    }
    for (const observation of [...final.reconciliation.observations].sort((a, b) => a.sequence - b.sequence)) latestByAction.set(observation.action, observation);
    for (const recipe of initial.plan.recipes) for (const command of recipe.commands) {
      const observations = final.reconciliation.observations.filter(o => o.command.status === "available" && o.action === command.id && (o.kind === "execution" || o.kind === "installation")).sort((a, b) => a.sequence - b.sequence);
      const latest = observations.at(-1);
      const combined = initial.plan.execution?.actions.find(a => a.command === command.id);
      const prerequisites = [...new Set([...command.prerequisites, ...(combined?.prerequisites ?? []), ...(combined?.tools.map(id => `${id}:observed`) ?? [])])];
      const state = latest?.outcome === "succeeded" && (combined?.status === "blocked" || prerequisites.some(id => {
        const prerequisite = latestByAction.get(id);
        return !prerequisite || prerequisite.outcome !== "succeeded" || prerequisite.sequence > latest.sequence;
      })) ? "stale" : latest?.outcome ?? "not-tested";
      const index = /^cdas:(?:build|test):(\d+):/.exec(command.id)?.[1];
      const scoped = index === undefined ? undefined : scopes.find(s => s.index === Number(index));
      if (scopesArtifact && (!scoped?.scope || command.kind !== "exec" || scoped.executable !== command.executable || digest(scoped.args) !== digest(command.argv) || scoped.scope.cwd !== command.cwd || scoped.scope.purpose !== command.purpose)) throw new Error("Run command differs from its producer scope");
      const owners = scoped ? scoped.scope.units.map(unit => {
        const manifest = unit.slice(unit.indexOf(":") + 1);
        const exact = initial.profile.projects.filter(p => p.id === unit);
        const found = exact.length ? exact : initial.profile.projects.filter(p => p.manifest.path === manifest);
        if (found.length !== 1 || !scoped.scope.manifests.includes(manifest)) throw new Error("Run command owner is missing or ambiguous");
        return found[0]!.id;
      }).sort() : [recipe.project];
      if (!owners.length || new Set(owners).size !== owners.length || !owners.includes(recipe.project)) throw new Error("Invalid shared command ownership");
      const process = latest?.properties["process.outcome"];
      logEvent("environment.command.finished", {
        group: part.group, project: recipe.project, command_id: command.id, purpose: command.purpose,
        plan_id: final.plan.environmentId, dispatch_state: latest ? "OBSERVED" : "NOT_STARTED", outcome: state,
        duration_ms: latest?.durationMs, exit_code: latest?.exitCode, evidence_id: latest?.id,
      }, state === "succeeded" ? "INFO" : "WARN");
      const row = { group: part.group, project: recipe.project, owners, purpose: command.purpose, id: command.id, state, attempts: observations.map(o => o.id),
        ...(process?.status === "available" && typeof process.value === "string" ? { processOutcome: process.value } : {}),
        hostResults: latest?.hostResults ?? { status: "absent" as const, reason: "Action not executed" } };
      actions.push(row); partActions.set(command.id, row);
    }
    // A retried/failed producer invalidates transitive consumer success as well.
    for (let changed = true; changed;) {
      changed = false;
      for (const command of initial.plan.recipes.flatMap(r => r.commands)) {
        const row = partActions.get(command.id)!;
        const combined = initial.plan.execution?.actions.find(a => a.command === command.id);
        if (row.state === "succeeded" && [...command.prerequisites, ...(combined?.prerequisites ?? [])].some(id => partActions.has(id) && partActions.get(id)!.state !== "succeeded")) { row.state = "stale"; changed = true; }
      }
    }
  }
  const projects = [...expectedProjects].sort().map(project => {
    const owned = actions.filter(a => a.owners.includes(project));
    const capabilities = ["prepare", "install", "build", "test"].map(purpose => {
      const selected = owned.filter(a => a.purpose === purpose);
      const parsed = selected.filter(a => a.hostResults.status === "available");
      return { purpose, state: !selected.length ? "not-tested" : selected.every(a => a.state === "succeeded") ? "succeeded" : selected.some(a => a.state === "failed") ? "failed" : "incomplete",
        actions: selected.map(a => `${a.group}:${a.id}`), sharedActions: selected.filter(a => a.owners.length > 1).map(a => `${a.group}:${a.id}`),
        applicationResults: parsed.map(a => ({ action: `${a.group}:${a.id}`, attribution: a.owners.length > 1 ? "shared-command" : "project", result: a.hostResults })) };
    });
    return { project, actions: owned.map(a => `${a.group}:${a.id}`), capabilities, state: !owned.length ? "not-tested" : owned.every(a => a.state === "succeeded") ? "succeeded" : owned.some(a => a.state === "failed") ? "failed" : "incomplete" };
  });
  const missingParts = parts.filter(p => !p.initial || !p.final || !["EXECUTED", "EXECUTION_FAILED"].includes(p.status)).length;
  const unexecuted = actions.filter(a => !["succeeded", "failed"].includes(a.state)).length;
  const missingProjects = projects.filter(p => p.state === "not-tested").length;
  const executionComplete = missingParts === 0 && missingProjects === 0 && actions.length > 0 && unexecuted === 0;
  const complete = executionComplete && requiredGaps.size === 0;
  return { schema: "cdas.dede_run_manifest.v1", reviewId: access.reviewId, sourceDigest: context.sourceDigest, scopeIdentity: context.scopeIdentity, policyIdentity: context.policyIdentity,
    expectedProjects: [...expectedProjects].sort(), parts, actions, projects, requiredGaps: [...requiredGaps.values()].sort((a, b) => a.id.localeCompare(b.id)),
    environmentProvenance, configureEvidence,
    coverage: { complete, executionComplete, requiredProjects: projects.length, requiredActions: actions.length, executedActions: actions.filter(a => ["succeeded", "failed"].includes(a.state)).length, succeededActions: actions.filter(a => a.state === "succeeded").length, failedActions: actions.filter(a => a.state === "failed").length, unexecutedActions: unexecuted, missingProjects, missingParts, unresolvedRequirements: requiredGaps.size },
    applicationVerdict: "Read attributed hostResults; execution completeness alone is not an application test verdict" };
}

export async function publishRunManifest(parts: readonly RunPart[]): Promise<RunManifestReference> {
  const review = currentDedeReview();
  if (!review) throw new Error("Run manifest requires an authorized review");
  const access = { reviewId: review.reviewId, storage: review.storage ?? resolveCacheRoot() };
  const base = reviewDirectory(access, true), context = contextFor(documentFor(review.profile));
  const indexed = parts.map(part => {
    const ref = (path: string): BundleRef => {
      contained(base, path);
      const bytes = readDedeBytes(base, path, context.maxBundleBytes);
      return { path: relative(base, path).replace(/\\/g, "/"), digest: digestBytes(bytes) };
    };
    if (!!part.initial !== !!part.final) throw new Error("Incomplete run bundle pair");
    return { group: part.group, status: part.status, reason: sanitizer(dedePrivacy()).text(part.reason), ...(part.image_progress ? { image_progress: { ...part.image_progress, reasons: part.image_progress.reasons.map(reason => sanitizer(dedePrivacy()).text(reason)) } } : {}), initial: part.initial ? ref(part.initial) : null, final: part.final ? ref(part.final) : null };
  });
  const manifest = await deriveManifest(access, context, review.profile.projects.map(p => p.id), indexed);
  const bytes = Buffer.from(JSON.stringify(manifest));
  const dir = safeDirectory(join(base, `run-${randomUUID()}`), true), path = join(dir, "run-manifest.json"), temporary = join(dir, ".manifest.tmp");
  writeFileSync(temporary, bytes, { flag: "wx", mode: 0o600 });
  guardedRename("dede.run_manifest_publish", temporary, path);
  logEvent("dede.run_manifest", { parts: parts.length, projects: manifest.projects.length, actions: manifest.actions.length, complete: manifest.coverage.complete });
  const runtimeCoverage = manifest.projects.map(project => {
    const actions = manifest.actions.filter(action => action.owners.includes(project.project) && action.purpose === "test");
    const observedAttempts = actions.reduce((count, action) => count + action.attempts.length, 0);
    let completedTests = 0;
    let completedChecks = 0;
    for (const action of actions) {
      if (action.state === "stale" || action.hostResults.status !== "available" || !action.hostResults.value.complete) continue;
      const measured = action.hostResults.value;
      const count = (measured.passed ?? 0) + (measured.failed ?? 0);
      const parser = measured.parser.status === "available" ? measured.parser.value.id : null;
      if (parser === "cdas-python-harness") {
        const tests = measured.individual.filter(test => test.outcome === "passed" || test.outcome === "failed").length;
        completedTests += tests;
        completedChecks += count - tests;
      } else if (parser === "cdas-node-harness") completedChecks += count;
      else completedTests += count;
    }
    return { project: project.project, entryPoints: actions.length, observedAttempts, completedTests, completedChecks,
      status: completedTests ? "OBSERVED_TEST_RESULTS" : completedChecks ? "OBSERVED_VERIFICATION_CHECKS" : actions.some(action => action.processOutcome === "SPAWN_ERROR") ? "TEST_FAILED_TO_START" : observedAttempts ? "ATTEMPT_WITHOUT_TEST_RESULT" : actions.length ? "TEST_ACTION_NOT_OBSERVED" : "NO_EXPORTED_TEST_ACTION" };
  });
  return { path, digest: digestBytes(bytes), complete: manifest.coverage.complete, executionComplete: manifest.coverage.executionComplete, runtimeCoverage, environmentProvenance: manifest.environmentProvenance };
}

/** The caller supplies authorized review storage/context and the previously recorded
 * manifest digest. Every referenced bundle is cold-loaded, including later groups. */
export async function loadRunManifest(reference: RunManifestReference, access: ReviewAccess, context: LoadContext) {
  const base = reviewDirectory(access);
  const bytes = readDedeBytes(base, resolve(reference.path), context.maxBundleBytes);
  if (digestBytes(bytes) !== reference.digest) throw new Error("Run manifest digest differs");
  const value = JSON.parse(bytes.toString("utf8")) as Awaited<ReturnType<typeof deriveManifest>>;
  if (value.schema !== "cdas.dede_run_manifest.v1" || value.reviewId !== access.reviewId || value.sourceDigest !== context.sourceDigest || value.scopeIdentity !== context.scopeIdentity || value.policyIdentity !== context.policyIdentity || !Array.isArray(value.parts) || !Array.isArray(value.expectedProjects)) throw new Error("Run manifest binding differs");
  const derived = await deriveManifest(access, context, value.expectedProjects, value.parts);
  if (digest(derived) !== digest(value) || reference.complete !== derived.coverage.complete) throw new Error("Run coverage differs from validated bundle evidence");
  logEvent("dede.consumer.used", { consumer: "validated-run-manifest", review_id: access.reviewId, artifact: relative(base, resolve(reference.path)).replace(/\\/g, "/"), digest: reference.digest, source_digest: context.sourceDigest, scope_identity: context.scopeIdentity, policy_identity: context.policyIdentity, validation: "VERIFIED", projects: derived.projects.length, actions: derived.actions.length });
  return derived;
}
