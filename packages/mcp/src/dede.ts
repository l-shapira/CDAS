/** CDAS-owned adapters. DEDE never imports this module or owns these side effects. */
import { AsyncLocalStorage } from "node:async_hooks";
import { lstatSync, realpathSync } from "node:fs";
import { dirname, join, resolve, relative, isAbsolute, posix } from "node:path";
import { randomUUID } from "node:crypto";
import { builtinModules } from "node:module";
import ts from "typescript";
import { canonicalJson, systemClock, systemClockNowMs } from "@cdas/core";
import { arch, platform, release, totalmem, availableParallelism } from "node:os";
import { capture, plan, reconcile, createDocument, discoveryCoverage, exportBundle, loadBundle, prepareDispatch, digest, digestBytes, sanitizer,
  type ArtifactReader, type CollectorAdapter, type Inventory, type LoadContext, type Observation, type PlanningInputs, type PortableBundle, type Profile } from "@cdas/dede";
import { captureInventoryBinding, createReader, runInventory, DEFAULT_INVENTORY_SCOPE, REPO_INTEL_TOOL, type SourceReader } from "@cdas/repo-intel";
import { bindingHash, type SourceBinding } from "@cdas/store";
import { discoverEnvironment, resolveEnvironment, planEnvironmentRecipe, resolvePythonRuntime, ENV_DEFAULTS, NODE_IMAGES, PYTHON_IMAGES, DEFAULT_SANDBOX, SANDBOX_CEILINGS, baselineToolchainInventory, getApprovedEnvironmentExecution, runInSandbox, type EnvDiscovery, type EnvResolution, type RecipePlan, type DedeNpmPackageEvidence, type SandboxRunSpec, type SandboxResult } from "@cdas/runner";
import { cdasPolicy } from "./inventory.js";
import { captureStage0, currentStage0, type Stage0Document } from "./stage0.js";
import { logEvent, runLogLogger, runLogEnabled, createReviewLog, withReviewLog, reviewLogSnapshot, type ReviewLogState } from "./run-log.js";
import type { RunManifestReference } from "./dede-run-manifest.js";
import type { RuntimeStorageContext } from "./runtime-paths.js";
import { contained, copyDedeArtifacts, publishIndex, readDedeBytes, reviewDirectory, safeDirectory, storedArtifacts, type ReviewAccess } from "./dede-storage.js";
import { resolveCacheRoot } from "./cache-root.js";
import { dedeHostResults } from "./dede-results.js";
import { nativeRelationships } from "./dede-relationships.js";
import { collectCmakeDependencies, collectDotnetDependencies, collectMakeDependencies, collectPythonDependencies } from "./dede-native-dependencies.js";
import { applyToolchainSelections } from "./toolchain.js";

export const DEDE_HOST_VERSION = "cdas.dede-adapter.v21";
const captureDiagnostics = new WeakMap<Profile, ReviewLogState>();
const capturedEnvironment = new WeakMap<Profile, EnvDiscovery>();
export function dedeEnvironmentExport(profile: Profile): EnvDiscovery {
  const value = capturedEnvironment.get(profile);
  if (!value) throw new Error("Validated DEDE export has no environment discovery payload");
  return value;
}

/** Prove a manifestless Node unit has no undeclared package inputs before
 * allowing its generated harness to run. This is syntax-only: it never loads
 * or executes repository code. Dynamic module names and unresolved local
 * imports stay unresolved rather than being guessed. */
function inferredNodeClosure(unit: EnvDiscovery["units"][number], paths: readonly string[], texts: ReadonlyMap<string, string>): { ok: boolean; reason: string } {
  const sourcePaths = paths.filter(path => /\.(?:js|mjs|cjs|ts|mts|cts|jsx|tsx)$/i.test(path) && !/\.d\.[cm]?ts$/i.test(path));
  const builtin = new Set(builtinModules.flatMap(name => [name, `node:${name}`]));
  const resolveLocal = (from: string, specifier: string): boolean => {
    const base = posix.normalize(posix.join(posix.dirname(from.replaceAll("\\", "/")), specifier));
    const candidates = [base, ...[".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".json", ".node"].map(ext => `${base}${ext}`), ...["index.js", "index.mjs", "index.cjs", "index.ts", "index.mts", "index.cts", "index.jsx", "index.tsx", "index.json"].map(name => `${base}/${name}`)];
    return candidates.some(path => paths.includes(path));
  };
  const external = new Set<string>();
  const dynamic: string[] = [];
  for (const path of sourcePaths) {
    const text = texts.get(path);
    if (text === undefined) return { ok: false, reason: `Bound Node source ${path} is unavailable for dependency analysis` };
    const ext = path.slice(path.lastIndexOf(".") + 1).toLowerCase();
    const kind = ext === "tsx" ? ts.ScriptKind.TSX : ext === "jsx" ? ts.ScriptKind.JSX : ["ts", "mts", "cts"].includes(ext) ? ts.ScriptKind.TS : ts.ScriptKind.JS;
    const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, kind);
    if (((source as ts.SourceFile & { parseDiagnostics?: unknown[] }).parseDiagnostics ?? []).length) return { ok: false, reason: `Node source ${path} has parse errors; external package imports cannot be established` };
    const visit = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
        const spec = node.moduleSpecifier;
        if (spec && ts.isStringLiteral(spec)) inspect(spec.text, path);
        else if (spec) dynamic.push(`${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`);
      } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
        const spec = node.moduleReference.expression;
        if (spec && ts.isStringLiteralLike(spec)) inspect(spec.text, path);
        else dynamic.push(`${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`);
      } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const arg = node.arguments[0];
        if (arg && ts.isStringLiteralLike(arg)) inspect(arg.text, path);
        else dynamic.push(`${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`);
      } else if (ts.isCallExpression(node) && (ts.isIdentifier(node.expression) && node.expression.text === "require" || ts.isPropertyAccessExpression(node.expression) && ts.isIdentifier(node.expression.expression) && node.expression.expression.text === "module" && node.expression.name.text === "require")) {
        const arg = node.arguments[0];
        if (arg && ts.isStringLiteralLike(arg)) inspect(arg.text, path);
        else dynamic.push(`${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`);
      }
      ts.forEachChild(node, visit);
    };
    const inspect = (specifier: string, from: string): void => {
      if (specifier.startsWith("node:") || builtin.has(specifier) || builtin.has(`node:${specifier}`)) return;
      if (specifier.startsWith("./") || specifier.startsWith("../") || specifier.startsWith("/")) {
        if (!resolveLocal(from, specifier)) external.add(`unresolved local import '${specifier}' in ${from}`);
        return;
      }
      external.add(`external package '${specifier}' imported by ${from}`);
    };
    visit(source);
  }
  if (dynamic.length) return { ok: false, reason: `Dynamic module references prevent dependency closure proof (${dynamic.slice(0, 5).join(", ")})` };
  if (external.size) return { ok: false, reason: [...external].slice(0, 8).join("; ") };
  return { ok: true, reason: "Bound Node source has a statically closed dependency graph with no external packages" };
}

export function resolveDedeEnvironment(profile: Profile, reader: SourceReader, overlays: Readonly<Record<string, string>>, selections: Readonly<Record<string, string>>, binding: string) {
  const stage0 = currentStage0(), exported = stage0?.dede_environment_export;
  if (!exported || exported.source_digest !== profile.sourceDigest || exported.binding !== binding) throw new Error("DEDE environment discovery export is missing or stale");
  const bytes = Buffer.from(canonicalJson({ schema: exported.schema, source_digest: exported.source_digest, binding: exported.binding, value: exported.value }));
  if (digestBytes(bytes) !== exported.digest) throw new Error("DEDE environment discovery export digest mismatch");
  const allPaths = [...new Set([...reader.files, ...Object.keys(overlays)])].sort();
  const read = (path: string): string | null => reader.has(path) ? reader.read(path) : overlays[path] ?? null;
  const overlayLockFor: Readonly<Record<string, { files: readonly string[]; kind: "node.lockfile" | "dotnet.lockfile" | "python.lockfile" }>> = {
    node: { files: ["package-lock.json"], kind: "node.lockfile" },
    dotnet: { files: ["packages.lock.json"], kind: "dotnet.lockfile" },
    python: { files: ["pylock.toml", "requirements.lock.txt"], kind: "python.lockfile" },
  };
  const discovery = Object.keys(overlays).length === 0 ? exported.value : {
    ...exported.value,
    units: exported.value.units.map((u) => {
      const spec = overlayLockFor[u.ecosystem];
      if (!spec) return u;
      for (const file of spec.files) {
        const lockPath = u.dir ? `${u.dir}/${file}` : file;
        const content = overlays[lockPath];
        if (content === undefined || u.declarations.some((d) => d.kind === spec.kind && d.path === lockPath)) continue;
        return {
          ...u,
          declarations: [
            ...u.declarations,
            { kind: spec.kind, path: lockPath, line: null, value: file, conditional: false, unresolved: null, sha256: digestBytes(Buffer.from(content)).replace(/^sha256:/, "") },
          ],
        };
      }
      return u;
    }),
  };
  const initial = resolveEnvironment(discovery, read);
  const managed = applyToolchainSelections(initial, selections);
  return { discovery, resolution: managed.resolution, records: managed.records, allPaths, read };
}

export function resolveOverlayLockRequirements(profile: Profile, overlays: Readonly<Record<string, string>>): Profile {
  if (Object.keys(overlays).length === 0) return profile;
  const resolvedLockByProject = new Map<string, string>();
  for (const project of profile.projects) {
    if (project.details?.ecosystem !== "python") continue;
    const prefix = project.root === "." ? "" : `${project.root}/`;
    for (const lockName of ["pylock.toml", "requirements.lock.txt"]) {
      const lockPath = `${prefix}${lockName}`;
      if (overlays[lockPath] !== undefined) {
        resolvedLockByProject.set(project.id, lockPath);
        break;
      }
    }
  }
  if (resolvedLockByProject.size === 0) return profile;
  let changed = false;
  const requirements = profile.requirements.map(req => {
    const lockPath = resolvedLockByProject.get(req.subject);
    if (req.id === `cdas:${req.subject}:dependencies` && lockPath && req.disposition !== "resolved") {
      changed = true;
      return {
        ...req,
        disposition: "resolved" as const,
        reason: `Resolved from verified lock overlay (${lockPath})`,
      };
    }
    return req;
  });
  return changed ? { ...profile, requirements, coverage: discoveryCoverage(requirements, { cancelled: profile.coverage.status === "CANCELLED", cannotStart: profile.coverage.status === "BLOCKED" }) } : profile;
}

export function planDedeEnvironmentSubset(profile: Profile, resolution: EnvResolution, read: (path: string) => string | null): RecipePlan {
  return planEnvironmentRecipe(resolution, read, npmEvidenceFromDede(profile));
}

export function npmEvidenceFromDede(profile: Profile): ReadonlyMap<string, DedeNpmPackageEvidence> {
  const files = new Map<string, DedeNpmPackageEvidence>();
  for (const project of profile.projects) {
    if (project.details?.ecosystem !== "npm") continue;
    // DEDE's project identity anchors this package set. A repository lockfile
    // may be the evidence source, but is not required to consume resolved
    // package identities and their artifact hashes exported by DEDE.
    const path = project.manifest.path;
    const sha256 = project.manifest.digest.replace(/^sha256:/, "");
    const record = files.get(path) ?? { projectIdentity: path, sha256, packages: [] };
    for (const dependency of project.dependencies) {
      if (!dependency.location || !dependency.version || !dependency.integrity || !dependency.resolvedSource) continue;
      const encoded = dependency.integrity.trim().split(/\s+/).find(value => value.startsWith("sha512-"))?.slice("sha512-".length);
      if (!encoded || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) continue;
      const digest = Buffer.from(encoded, "base64");
      if (digest.length !== 64 || digest.toString("base64") !== encoded) continue;
      const existing = record.packages.find(pkg => pkg.name === dependency.name && pkg.version === dependency.version && pkg.url === dependency.resolvedSource);
      if (existing) {
        if (existing.sha512 === digest.toString("hex")) existing.paths = [...new Set([...(existing.paths ?? []), dependency.location])].sort();
      } else record.packages.push({ name: dependency.name, version: dependency.version, url: dependency.resolvedSource, sha512: digest.toString("hex"), paths: [dependency.location] });
    }
    if (record.packages.length) files.set(path, record);
  }
  return files;
}

/** DEDE is the sole producer of downstream environment resolution and the
 * provisioning recipe. CDAS supplies only the bound export, explicit choices,
 * and overlays; it consumes the checksummed plan returned here. */
export async function planDedeEnvironmentExport(input: {
  profile: Profile; root: string; reader: SourceReader; overlays: Readonly<Record<string, string>>; selections: Readonly<Record<string, string>>; binding: string;
}): Promise<{ discovery: EnvDiscovery; resolution: EnvResolution; records: ReturnType<typeof applyToolchainSelections>["records"]; recipePlan: RecipePlan; export: Awaited<ReturnType<typeof publishDede>>; allPaths: string[]; read: (path: string) => string | null }> {
  const review = currentDedeReview();
  const stage0 = currentStage0();
  const exportedDiscovery = stage0?.dede_environment_export;
  if (!review || !stage0 || review.profile.sourceDigest !== input.profile.sourceDigest || !exportedDiscovery || exportedDiscovery.source_digest !== input.profile.sourceDigest || exportedDiscovery.binding !== input.binding) throw new Error("DEDE environment plan requires the current source-bound discovery export");
  const discoveryBytes = Buffer.from(canonicalJson({ schema: exportedDiscovery.schema, source_digest: exportedDiscovery.source_digest, binding: exportedDiscovery.binding, value: exportedDiscovery.value }));
  if (digestBytes(discoveryBytes) !== exportedDiscovery.digest) throw new Error("DEDE environment discovery export digest mismatch");
  logEvent("dede.consumer.used", { consumer: "environment-plan-export", review_id: stage0.review_id, artifact: stage0.dede_export?.path, digest: stage0.dede_export?.digest, environment_artifact: exportedDiscovery.path, environment_digest: exportedDiscovery.digest, source_binding_digest: stage0.source_binding_digest, validation: "VERIFIED", evidence: "environment resolution and provisioning recipe inputs" }, "DEBUG");
  const allPaths = [...new Set([...input.reader.files, ...Object.keys(input.overlays)])].sort();
  const read = (path: string): string | null => input.reader.has(path) ? input.reader.read(path) : input.overlays[path] ?? null;
  const initial = resolveEnvironment(exportedDiscovery.value, read);
  const managed = applyToolchainSelections(initial, input.selections);
  const npmEvidence = npmEvidenceFromDede(input.profile);
  const recipePlan = planEnvironmentRecipe(managed.resolution, read, npmEvidence);
  const payload = { schema: "cdas.dede_environment_plan.v1", source_digest: input.profile.sourceDigest, binding: input.binding, discovery_digest: exportedDiscovery.digest,
    overlays: Object.entries(input.overlays).sort(([a], [b]) => a.localeCompare(b)).map(([path, content]) => ({ path, digest: digestBytes(Buffer.from(content)) })),
    requested_toolchains: Object.fromEntries(Object.entries(input.selections).sort(([a], [b]) => a.localeCompare(b))), discovery: exportedDiscovery.value, resolution: managed.resolution, toolchain_records: managed.records, recipe_plan: recipePlan };
  const bytes = Buffer.from(JSON.stringify(payload));
  const path = `environment/plans/${digestBytes(bytes).slice(7, 31)}.json`;
  const base = hostPlanningInputs(input.selections);
  const descriptor = { path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "dede-resolved-environment-and-provisioning-plan", required: true, sanitized: true, completeness: "complete" as const };
  const initialDocument = documentFor(input.profile, base);
  const document = { ...initialDocument, artifacts: [...initialDocument.artifacts, descriptor] };
  const artifacts: ArtifactReader = { scopeIdentity: input.profile.inventory.scopeIdentity, async read(artifactPath) {
    return artifactPath === path ? { status: "available", value: bytes } : { status: "absent", reason: "No DEDE environment-plan artifact" };
  } };
  const saved = await publishDede(document, review.reviewId, input.root, review.storage ?? resolveCacheRoot(), artifacts);
  const loaded = await loadDede(saved.path, contextFor(document), saved.access);
  const reference = loaded.bundle.document.artifacts.find(artifact => artifact.path === path);
  if (!reference || reference.digest !== digestBytes(bytes)) throw new Error("DEDE environment plan export omitted or changed its plan artifact");
  const exportedBytes = readDedeBytes(dirname(saved.path), join(dirname(saved.path), path), contextFor(document).maxArtifactBytes);
  if (digestBytes(exportedBytes) !== reference.digest) throw new Error("DEDE environment plan artifact failed digest verification");
  const exported = JSON.parse(exportedBytes.toString("utf8")) as typeof payload;
  if (exported.schema !== "cdas.dede_environment_plan.v1" || exported.source_digest !== input.profile.sourceDigest || exported.binding !== input.binding || exported.discovery_digest !== exportedDiscovery.digest) throw new Error("DEDE environment plan is stale or malformed");
  return { discovery: exported.discovery, resolution: exported.resolution, records: exported.toolchain_records, recipePlan: exported.recipe_plan, export: saved, allPaths, read };
}
const logger = { event(event: import("@cdas/dede").Diagnostic) {
  runLogLogger.event(`dede.${event.operation}`, { ...event }, event.level.toUpperCase() as "INFO" | "DEBUG" | "WARN" | "ERROR");
} };
export const dedePrivacy = () => ({ secrets: Object.entries(process.env).filter(([k, v]) => /TOKEN|SECRET|PASSWORD|API_KEY|CONNECTION_STRING/.test(k) && v && v.length >= 8).map(([, v]) => v!), permittedEnvironment: ["LANG", "LC_ALL", "TZ"], maxStringLength: 2 * 1024 * 1024 });
export function dedeScope(deny: readonly string[] = []) { return { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...deny], tools: [REPO_INTEL_TOOL] }; }
// The adapter version participates in the Stage 0 cache identity. A change in
// how exported facts are interpreted must not silently reuse a profile made by
// the previous adapter, even when the reviewed repository itself is unchanged.
export const dedePolicyIdentity = () => digest({ policy: cdasPolicy(), adapter: DEDE_HOST_VERSION });

function capturePhases(event: string) {
  const started = systemClockNowMs();
  let previous = started;
  return (phase: string, fields: Record<string, string | number> = {}) => {
    const now = systemClockNowMs();
    logEvent(event, { phase, elapsed_ms: now - started, previous_phase_ms: now - previous, ...fields }, "DEBUG");
    previous = now;
  };
}

/** Existing ecosystem discovery is injected through the bounded reader, not imported by DEDE. */
export function cdasCollector(onEnvironment?: (value: EnvDiscovery) => void): CollectorAdapter {
  return { name: "cdas-static", version: DEDE_HOST_VERSION, formats: ["Node", "Python", "CMake", "Make", "MSBuild"], async collect(input) {
    const phase = capturePhases("dede.capture.collector");
    phase("select_source_inputs", { inventory_entries: input.inventory.entries.length, mode: "static_source_only" });
    const texts = new Map<string, string>();
    const scrub = sanitizer(dedePrivacy());
    // Extension-bearing source files are indicators only. No imports/backends/configuration code executes.
    const relevant = input.inventory.entries.filter(e => /\.(?:proto|cs|fs|vb|c|cc|cpp|cxx|m|mm|h|hh|hpp|hxx|rc|py|pyi|js|mjs|cjs|ts|mts|cts|jsx|tsx)$/i.test(e.path) || /(^|\/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|\.npmrc|\.nvmrc|\.node-version|pyproject\.toml|pylock(?:\.[^.]+)?\.toml|requirements[^/]*\.txt|pytest\.ini|conftest\.py|tox\.ini|setup\.(?:py|cfg)|\.python-version|Pipfile(?:\.lock)?|poetry\.lock|uv\.lock|CMakeLists\.txt|CMake(?:User)?Presets\.json|GNUmakefile|[Mm]akefile|global\.json|packages\.lock\.json|[^/]+\.(?:cmake|csproj|fsproj|vbproj|vcxproj|sln|props|targets)|vcpkg\.json|conanfile\.(?:txt|py))$/.test(e.path));
    phase("read_bound_sources", { selected_entries: relevant.length });
    for (const entry of relevant) {
      if (input.signal?.aborted) break;
      const bytes = await input.read(entry.path, input.signal);
      if (bytes.status === "available") texts.set(entry.path, scrub.text(new TextDecoder().decode(bytes.value)));
    }
    phase("discover_environments", { sources_read: texts.size });
    const npmRoots = input.inventory.entries.filter(e => /(^|\/)package\.json$/.test(e.path)).map(e => e.path.slice(0, -'package.json'.length));
    const coveredNode = (path: string) => npmRoots.some(root => path.startsWith(root));
    const relevantPaths = new Set(relevant.map(e => e.path));
    const discovery = discoverEnvironment({ paths: input.inventory.entries.map(e => e.path).filter(p => relevantPaths.has(p) || /\.(?:py|cs|fs|vb|c|cc|cpp|cxx|m|mm|h|hpp)$/.test(p) || (/\.[cm]?jsx?$/.test(p) && !coveredNode(p))), read: p => texts.get(p) ?? null });
    phase("collect_projects", { discovery_units: discovery.units.length });
    onEnvironment?.(discovery);
    const projects: import("@cdas/dede").Project[] = [], requirements: import("@cdas/dede").Requirement[] = [];
    const pythonLocks = new Map<string, import("@cdas/dede").SourceReference>();
    const declarations: NonNullable<Profile['declarations']>[number][] = [];
    const req = (id: string, subject: string, disposition: import("@cdas/dede").Requirement["disposition"], reason: string, evidence: import("@cdas/dede").SourceReference[] = []): import("@cdas/dede").Requirement => ({ id, subject, domain: "discovery", applicability: "applicable", required: true, disposition, predicate: reason,
      evidenceNeeded: ["Bound static declaration or host observation"], evidence, severity: "required", policy: DEDE_HOST_VERSION, owner: "DEDE", prerequisites: [], reason });
    for (const unit of discovery.units) {
      // DEDE's native npm collector owns Node projects, workspace roots and
      // lock provenance. This adapter publishes runner environment discovery
      // as an export, but must not create a second competing npm project.
      // DEDE's native npm collector owns manifest-backed Node projects,
      // workspace roots and lock provenance. Keep source-inferred Node units
      // here: source-only repositories still need an explicit owner for loose
      // scripts, but that inference must not create a competing npm project.
      if (unit.ecosystem === "node" && unit.manifest !== "(inferred)") continue;
      const inferred = unit.manifest === "(inferred)";
      const inferredNode = unit.ecosystem === "node" && inferred ? inferredNodeClosure(unit, input.inventory.entries.map(item => item.path), texts) : null;
      const entry = input.inventory.entries.find(e => e.path === unit.manifest) ?? (inferred ? input.inventory.entries.find(e => unit.ecosystem === "python" ? /\.pyi?$/i.test(e.path) : unit.ecosystem === "node" ? /\.(?:js|mjs|cjs|ts|mts|cts|jsx|tsx)$/i.test(e.path) : false) : undefined);
      if (!entry?.digest) { requirements.push(req(`cdas:${unit.id}:manifest`, unit.id, "unavailable", "Inferred project has no bound manifest")); continue; }
      const ref = { path: entry.path, digest: entry.digest, key: "" };
      const ecosystem = unit.ecosystem === "cmake" || unit.ecosystem === "make" ? "cpp" : unit.ecosystem === "node" ? "npm" : unit.ecosystem;
      const language = ecosystem === "python" ? "Python" : ecosystem === "cpp" ? "C++" : ecosystem === "npm" ? "Node" : "C#";
      const projectLanguages = unit.ecosystem === "make"
        ? [...new Set(unit.declarations.filter(d => d.kind === "make.language").map(d => d.value))]
        : [language];
      if (unit.ecosystem === "make" && projectLanguages.length === 0) projectLanguages.push("C/C++ (undetermined)");
      const runtimeKinds = ecosystem === "python" ? ["python.runtime_pin", "python.runtime_constraint"] : ecosystem === "dotnet" ? ["dotnet.global_json_sdk"] : [];
      const runtimeDeclarations = ecosystem === "python" ? resolvePythonRuntime(path => {
        const text = texts.get(unit.dir ? `${unit.dir}/${path}` : path);
        return text === undefined ? null : Buffer.from(text);
      }).declarations.map(d => ({ kind: d.kind === "requires-python" || d.kind === "poetry-python" ? "python.runtime_constraint" : "python.runtime_pin", path: unit.dir ? `${unit.dir}/${d.path}` : d.path, line: null, value: d.value, conditional: false, unresolved: null })) : unit.declarations;
      const runtime = runtimeDeclarations.filter(d => runtimeKinds.includes(d.kind)).map(d => ({ constraint: d.kind === "dotnet.global_json_sdk" && /^\d+\.\d+\.\d+;rollForward=disable$/.test(d.value) ? d.value.split(";")[0]! : d.value, context: d.conditional ? "advisory" as const : "requirement" as const,
        evidence: { path: d.path, digest: (input.inventory.entries.find(e => e.path === d.path)?.digest ?? entry.digest)!, key: d.line === null ? "" : `/line/${d.line}` } }));
      let dependencies: import("@cdas/dede").Dependency[] = unit.declarations.filter(d => /dependencies|package_reference|find_package|fetch_content|package_manager|pkg_config/.test(d.kind)).map(d => ({ name: d.value, relationship: "direct" as const, constraint: null, version: null, integrity: null, location: null,
        evidence: { path: d.path, digest: (input.inventory.entries.find(e => e.path === d.path)?.digest ?? entry.digest)!, key: d.line === null ? "" : `/line/${d.line}` } }));
      for (const d of unit.declarations) declarations.push({ subject: unit.id, kind: d.kind, value: d.value, context: d.conditional || d.unresolved ? 'advisory' : 'requirement', evidenceClass: 'declared', collector: { name: 'cdas-static', version: DEDE_HOST_VERSION }, source: { path: d.path, digest: (input.inventory.entries.find(e => e.path === d.path)?.digest ?? entry.digest)!, key: d.line === null ? '' : `/line/${d.line}` }, limitations: [...(d.conditional ? ['Conditional declaration; not a decisive constraint'] : []), ...(d.unresolved ? [d.unresolved] : [])] });
      if (unit.ecosystem === "cmake") {
        for (const declaration of unit.declarations.filter(d => ["cmake.required_package", "cmake.required_tool", "cmake.route_constraint"].includes(d.kind))) {
          if (declaration.kind === "cmake.required_package" && declaration.value === "Threads" && /find_package\s*\(\s*Threads\s+MODULE\s+REQUIRED\s*\)/i.test(texts.get(declaration.path) ?? "")) continue;
          const source = declarations.find(d => d.subject === unit.id && d.kind === declaration.kind && d.value === declaration.value && d.source.path === declaration.path)?.source ?? ref;
          const route = declaration.kind === "cmake.route_constraint";
          requirements.push({ ...req(`native-provider:${unit.id}:${declaration.path}:${declaration.line}:${declaration.kind}:${declaration.value}`, unit.id, "unresolved",
            route ? "CMake selects a machine-specific dependency prefix in this branch. Verify the configured route in its worker."
              : `Verify the provider and worker availability for ${declaration.value}`, [source]),
            ...(route || declaration.conditional ? { required: false, severity: "advisory" as const } : {}),
          });
        }
      }
      for (const compiler of unit.declarations.filter(d => d.kind === 'cmake.cxx_compiler' || d.kind === 'make.cxx_compiler' || d.kind === 'make.c_compiler')) {
        // The host image provides GCC and Clang. Executable names/paths are not version ranges.
        if (compiler.conditional || compiler.unresolved || !['gcc', 'g++', 'clang', 'clang++'].includes(compiler.value)) requirements.push(req(`configuration:${unit.id}:compiler:${compiler.path}:${compiler.line}`, unit.id, 'unsupported', 'Declared compiler requires resolution against host compiler provisioning', [ref]));
      }
      const compilerRoles = unit.declarations.filter(d => d.kind === 'cmake.cxx_compiler' || d.kind === 'make.cxx_compiler' || d.kind === 'make.c_compiler');
      const compilerConflict = unit.ecosystem === "make"
        ? ["make.cxx_compiler", "make.c_compiler"].some(kind => new Set(compilerRoles.filter(d => d.kind === kind && !d.conditional && !d.unresolved).map(d => d.value)).size > 1)
        : new Set(compilerRoles.filter(d => d.kind === "cmake.cxx_compiler" && !d.conditional && !d.unresolved).map(d => d.value)).size > 1;
      if (compilerConflict) requirements.push(req(`configuration:${unit.id}:compiler-conflict`, unit.id, 'unresolved', 'Conflicting compiler declarations require resolution', [ref]));
      const declaredTargetOs = [...new Set(unit.declarations.filter(d => !d.conditional && !d.unresolved).flatMap(d => d.kind === 'dotnet.target_framework' && /-windows/i.test(d.value) || d.kind === 'dotnet.windows_ui' && /true/i.test(d.value) ? ['win32'] : d.kind === 'cmake.system_name' ? ({ Windows: ['win32'], Linux: ['linux'], Darwin: ['darwin'] }[d.value] ?? []) : d.kind === 'cmake.win32_executable' ? ['win32'] : d.kind === 'make.target_os' ? ({ windows: ['win32'], linux: ['linux'], darwin: ['darwin'] }[d.value.toLowerCase()] ?? []) : []))];
      // An absent OS restriction means the native project has not declared a
      // platform lock. Select Linux as the deterministic first build target;
      // this records the selected target, not proof of portability to every OS.
      const targetOs = declaredTargetOs.length ? declaredTargetOs
        : unit.ecosystem === 'make' || unit.ecosystem === 'cmake' ? ['linux'] : [];
      for (const target of unit.declarations.filter(d => d.kind === 'cmake.system_name' && !['Windows', 'Linux', 'Darwin'].includes(d.value))) requirements.push(req(`configuration:${unit.id}:target:${target.path}:${target.line}`, unit.id, 'unsupported', 'Declared target system requires resolution', [ref]));
      const pythonDependencies = ecosystem === "python" ? collectPythonDependencies(unit.manifest, [...new Set(unit.declarations.filter(d => d.kind === "python.lockfile").map(d => d.path))], input.inventory, texts) : null;
      if (unit.ecosystem === "cmake") phase("collect_cmake_dependencies", { manifest: unit.manifest, project: unit.id });
      const nativeDependencies = ecosystem === "dotnet" ? collectDotnetDependencies(unit.manifest, input.inventory, texts) : unit.ecosystem === "make" ? collectMakeDependencies(unit.manifest, input.inventory, texts, targetOs.length === 1 && targetOs[0] === "win32" ? "windows" : "linux") : ecosystem === "cpp" ? collectCmakeDependencies(unit.manifest, input.inventory, texts, targetOs.includes("win32") ? "windows" : "linux") : pythonDependencies;
      if (unit.ecosystem === "cmake") phase("cmake_dependencies_complete", { manifest: unit.manifest, project: unit.id, outcome: nativeDependencies?.ok ? "resolved" : "unresolved" });
      const noDependencySetup = ecosystem === "cpp" && nativeDependencies?.ok && nativeDependencies.dependencies.length === 0;
      const inferredNodeNoDependencySetup = Boolean(inferredNode?.ok);
      if (nativeDependencies?.ok) {
        dependencies = nativeDependencies.dependencies;
        if (pythonDependencies?.ok && pythonDependencies.lock) pythonLocks.set(unit.id, pythonDependencies.lock);
      }
      const dependencyEvidence = inferredNode?.ok ? [ref] : nativeDependencies?.ok ? nativeDependencies.evidence : [ref];
      const localProvider = unit.ecosystem === "make" ? "CDAS.make-local.v1" : "CDAS.cmake-local.v1";
      requirements.push(req(`cdas:${unit.id}:dependencies`, unit.id, inferredNode ? inferredNode.ok ? 'resolved' : 'unsupported' : nativeDependencies?.ok ? 'resolved' : 'unsupported', inferredNode?.reason ?? (noDependencySetup ? `Bound literal local-only ${unit.ecosystem === "make" ? "Make" : "CMake"} closure requires no package installation; compiler, build and tests remain host-observed prerequisites` : nativeDependencies?.ok ? 'Bound static declarations map to CDAS-supported native providers; worker package installation remains a DEDE execution prerequisite' : nativeDependencies?.reason ?? 'Portable native dependency graph and lock extraction are not implemented by this adapter; host setup observations remain separate'), dependencyEvidence));
      for (const d of unit.declarations.filter(d => d.unresolved || d.conditional)) {
        const conditional = Boolean(d.conditional && !d.unresolved);
        requirements.push({ ...req(`cdas:${unit.id}:${d.kind}:${d.path}:${d.line}`, unit.id, "unresolved", d.unresolved ?? "Conditional declaration requires host context", [{ path: d.path, digest: (input.inventory.entries.find(e => e.path === d.path)?.digest ?? entry.digest)!, key: d.line === null ? "" : `/line/${d.line}` }]),
          ...(conditional ? { required: false, severity: "advisory" as const } : {}),
        });
        if (conditional) runLogLogger.event("dede.conditional_requirement.advisory", { project: unit.id, declaration: d.kind, path: d.path, line: d.line, binding_digest: input.inventory.binding }, "DEBUG");
      }
      requirements.push(req(`cdas:${unit.id}:manifest`, unit.id, inferredNode?.ok ? "resolved" : inferred ? "unresolved" : "resolved", inferredNode?.ok ? "A package manifest is unnecessary for this bound dependency-free Node source; the host-generated harness is source-bound" : inferred ? "Source indicator supports a host-generated harness; no project manifest was supplied" : "Host-supported static ecosystem collector", [ref]));
      projects.push({ id: unit.id, root: unit.dir || ".", manifest: ref, languages: projectLanguages.map(value => {
        const fact = unit.declarations.find(d => d.kind === "make.language" && d.value === value);
        const source = fact ? { path: fact.path, digest: input.inventory.entries.find(e => e.path === fact.path)?.digest ?? entry.digest!, key: fact.line === null ? "" : `/line/${fact.line}` } : ref;
        const inferredLanguage = unit.ecosystem === "make" && (!fact || fact.line === null);
        return { subject: unit.id, value, evidenceClass: inferredLanguage ? "inferred" as const : inferred ? "inferred" as const : "declared" as const, collector: { name: "cdas-static", version: DEDE_HOST_VERSION }, source, limitations: inferredLanguage ? ["Language is inferred from source-file extensions; Make variables and included fragments may select additional languages"] : inferred ? ["Source extension is an indicator; host harness execution remains required"] : [] };
      }), runtime, dependencies, commands: [],
        lock: noDependencySetup ? { status: "absent", reason: `Bound local-only ${unit.ecosystem === "make" ? "Make" : "CMake"} closure has no package lock` } : inferredNodeNoDependencySetup ? { status: "absent", reason: "Bound manifestless Node source has no external packages and requires no package lock" } : { status: "unsupported", reason: "Host dependency resolver supplies ecosystem lock observations separately" }, workspaces: { status: "absent", reason: "No npm workspaces" }, details: {
          ...(noDependencySetup && nativeDependencies?.ok ? { dependencySetup: { kind: "none" as const, ecosystem: "cpp" as const, provider: localProvider, evidence: nativeDependencies.evidence } } : {}),
          ...(inferredNodeNoDependencySetup ? { dependencySetup: { kind: "none" as const, ecosystem: "npm" as const, provider: "CDAS.node-static-import-closure.v1", evidence: [ref] } } : {}),
          ecosystem, frameworks: declarations.filter(d => d.subject === unit.id && d.kind === 'dotnet.target_framework').map(d => ({ subject: d.subject, value: d.value, evidenceClass: d.evidenceClass, collector: d.collector, source: d.source, limitations: d.limitations })), entryPoints: [], files: input.inventory.entries.filter(e => !unit.dir || e.path.startsWith(`${unit.dir}/`)).map(e => ({ path: e.path, classification: /(^|\/)(?:vendor|third_party|node_modules)\//.test(e.path) ? 'vendor' as const : /(^|\/)(?:build|dist|obj|bin|generated)\//.test(e.path) ? 'generated' as const : /(^|\/)(?:tests?|__tests__)\/|[._]test\./.test(e.path) ? 'test' as const : 'source' as const })), changedFiles: [], workspaceRoot: null, relationships: [], target: { os: targetOs, cpu: [] },
          packageManager: { status: "available", value: { name: ecosystem === "python" ? "pip" : ecosystem === "dotnet" ? "nuget" : ecosystem === "npm" ? "npm" : unit.ecosystem === "make" ? "make" : "cmake", constraint: null } }, lockOrigin: "absent", services: [] } });
    }
    for (const problem of discovery.problems) requirements.push(req(`cdas:problem:${problem.path}`, problem.path, "unavailable", scrub.text(problem.message)));
    for (const uncovered of discovery.uncovered_sources) requirements.push({ ...req(`source-set:uncovered:${uncovered.language}`, ".", "unresolved", `Unassociated ${uncovered.language} source candidates (${uncovered.count}): ${uncovered.sample.join(', ')}. Clarify project/tool purpose and required toolchains; source extension alone does not select execution scope`), ...(projects.length ? { required: false, severity: "advisory" as const } : {}) });
    phase("collect_protocol_declarations", { projects: projects.length });
    for (const entry of relevant.filter(item => /\.proto$/i.test(item.path) && item.digest && texts.has(item.path))) {
      const text = texts.get(entry.path)!.replace(/\/\*[\s\S]*?\*\/|\/\/[^\r\n]*/g, "");
      const declarationsFound = [...text.matchAll(/\bservice\s+([A-Za-z_]\w*)\s*\{/g)].map(match => match[1]!);
      const owners = projects.filter(project => project.root === "." || entry.path.startsWith(`${project.root}/`))
        .sort((a, b) => b.root.length - a.root.length);
      const owner = owners[0];
      if (!owner || owners[1]?.root.length === owner.root.length) continue;
      declarations.push({ subject: owner.id, kind: "proto.interface", value: declarationsFound.length ? "SERVICE_DECLARATION_PRESENT" : "SERVICE_DECLARATION_NOT_DETECTED",
        context: "advisory", evidenceClass: "declared", collector: { name: "cdas-static", version: DEDE_HOST_VERSION },
        source: { path: entry.path, digest: entry.digest!, key: "" },
        limitations: ["Static declaration scan provides interface evidence. Worker readiness and protocol support require separate evidence."],
      });
    }
    phase("resolve_native_relationships", { projects: projects.length });
    const graph = nativeRelationships(projects, input.inventory, texts);
    phase("associate_project_locks", { relationships: graph.relationships.length });
    requirements.push(...graph.requirements);
    const associatedProjects = graph.projects.map(project => {
      const pythonLock = pythonLocks.get(project.id);
      if (pythonLock) return { ...project, lock: { status: "available" as const, value: pythonLock }, ...(project.details ? { details: { ...project.details, lockOrigin: "repository" as const } } : {}) };
      if (project.details?.ecosystem !== "dotnet") return project;
      const lockPath = project.root === "." ? "packages.lock.json" : `${project.root}/packages.lock.json`;
      const lock = input.inventory.entries.find(e => e.path === lockPath && e.status === "available" && e.digest);
      if (!lock?.digest || !texts.has(lockPath)) return project;
      if (projects.filter(p => p.root === project.root && p.details?.ecosystem === "dotnet").length > 1) {
        requirements.push(req(`association:lock:${project.id}`, project.id, "blocked", "Co-located .NET projects require explicit NuGetLockFilePath association", [project.manifest]));
        return { ...project, lock: { status: "conflicting" as const, reason: "Ambiguous NuGet lock scope" } };
      }
      return { ...project, lock: { status: "available" as const, value: { path: lockPath, digest: lock.digest, key: "" } }, details: { ...project.details, lockOrigin: "repository" as const } };
    });
    phase("collector_complete", { projects: associatedProjects.length, requirements: requirements.length });
    return { projects: associatedProjects, requirements, relationships: graph.relationships, containers: graph.containers, declarations, limitations: ["CDAS ecosystem collector publishes static declarations; dynamic build dependencies remain unresolved"], handledPaths: relevant.filter(e => texts.has(e.path)).map(e => e.path) };
  } };
}

export async function captureDedeProfile(root: string, baseline: { readonly binding: SourceBinding; readonly reader: SourceReader }, signal?: AbortSignal): Promise<Profile> {
  const binding = baseline.binding, reader = baseline.reader;
  const phase = capturePhases("dede.capture.profile");
  phase("build_engine_inventory", { source_files: binding.files.length });
  const inventory: Inventory = { rootIdentity: digest(resolve(root)), scopeIdentity: digest(binding.scope), binding: bindingHash(binding),
    entries: binding.files.map(f => {
      try { const stat = lstatSync(join(root, f.path)); return { path: f.path, type: stat.isSymbolicLink() ? "symlink" as const : "file" as const, status: "available" as const, digest: `sha256:${f.sha256}` as const, bytes: stat.size }; }
      catch { return { path: f.path, type: "file" as const, status: "unreadable" as const, digest: `sha256:${f.sha256}` as const, bytes: null }; }
    }), limits: { maxFiles: binding.limits.maxFiles, maxFileBytes: binding.limits.maxFileBytes, maxTotalBytes: Math.min(Number.MAX_SAFE_INTEGER, binding.limits.maxFileBytes * binding.limits.maxFiles) },
    git: binding.head && binding.dirty !== null ? { status: "available", value: { revision: binding.head.commit, dirty: binding.dirty, submodules: [] } } : { status: "unprobed", reason: "Git head/dirty state unavailable" },
    submoduleMetadata: { status: "unprobed", reason: "CDAS binding supplies commit and tree identity but no submodule revision inventory; empty legacy submodules is not an absence observation" } };
  let environmentDiscovery: EnvDiscovery | undefined;
  phase("capture_engine_profile", { inventory_entries: inventory.entries.length });
  const captured = await capture({ inventory, reader: { binding: inventory.binding, async read(path, readSignal) {
    if (readSignal?.aborted) return { status: "unreadable", reason: "Cancelled" };
    try { const bytes = reader.readBytes(path); return bytes === null ? { status: "unsupported", reason: "Symlink is not followed" } : { status: "available", value: bytes }; }
    catch { return { status: "unreadable", reason: "Bound source reader refused read" }; }
  } }, collectors: [cdasCollector(value => { environmentDiscovery = value; })], changedPaths: binding.changed_files, logger, privacy: dedePrivacy(), ...(signal ? { signal } : {}),
    host: { provider: "CDAS", version: DEDE_HOST_VERSION, observedAt: systemClock.nowIso(), action: "host-static-properties", artifact: { status: "unprobed", reason: "No active runtime probe" },
      properties: { ...Object.fromEntries(Object.entries({ os: platform(), kernel: release(), architecture: arch(), cpu: availableParallelism(), memory: totalmem(), "node.version": process.versions.node, shell: process.env.ComSpec ?? process.env.SHELL ?? "unavailable", locale: Intl.DateTimeFormat().resolvedOptions().locale, timezone: Intl.DateTimeFormat().resolvedOptions().timeZone })
        .map(([key, value]) => [key, { status: "available" as const, value: { value, unit: key === "memory" ? "bytes" : key === "cpu" ? "count" : null } }])),
        ...Object.fromEntries(["disk.availableBytes", "filesystem.type", "cpu.effectiveLimit", "memory.effectiveLimit", "docker.available", "python.version", "dotnet.version", "gcc.version"].map(key => [key, { status: "unprobed" as const, reason: "Static host snapshot performs no active capability probe; execution observations supply applicable measurements" }])) },
        environment: Object.fromEntries(Object.entries(process.env).filter(([key]) => ["LANG", "LC_ALL", "TZ"].includes(key) || /TOKEN|SECRET|PASSWORD|API_KEY|CONNECTION_STRING/i.test(key)).map(([key, value]) => [key, /TOKEN|SECRET|PASSWORD|API_KEY|CONNECTION_STRING/i.test(key) ? { status: "denied", reason: "Secret environment value omitted" } : { status: "available", value: value ?? "" }])) } });
  phase("resolve_host_requirements", { projects: captured.projects.length, requirements: captured.requirements.length });
  const profile = resolveExportedHostRequirements(captured);
  if (!environmentDiscovery) throw new Error("DEDE collector completed without exporting environment discovery");
  capturedEnvironment.set(profile, environmentDiscovery);
  phase("profile_complete");
  return profile;
}

/** Resolve only exported conditional Windows-header requirements when the same
 * DEDE profile records a Windows host and no conflicting target OS. Other
 * unknown conditions stay in the export as limitations; they never become a
 * questionnaire or suppress independent planning. */
export function resolveExportedHostRequirements(profile: Profile): Profile {
  const os = profile.host?.properties.os;
  const isWindowsHost = os?.status === "available" && ["win32", "windows", "windows_nt"].includes(String(os.value.value).toLowerCase());
  const windows = new Set(["win32", "windows", "windows_nt"]);
  let changed = false;
  const requirements = profile.requirements.map(requirement => {
    if (requirement.id.startsWith("lock:") && requirement.disposition === "unavailable") {
      const manifestPath = requirement.id.slice("lock:".length);
      const project = profile.projects.find(candidate => candidate.manifest.path === manifestPath && candidate.id === requirement.subject);
      if (project && (project.details?.ecosystem === "npm" || project.details?.ecosystem === "node") && project.dependencies.length === 0 && project.lock.status === "absent" && project.workspaces.status === "absent") {
        changed = true;
        return {
          ...requirement,
          applicability: "not-applicable" as const,
          disposition: "resolved" as const,
          evidence: [project.manifest],
          reason: "Standalone npm package.json declares no dependencies and has no lockfile; no locked installation required",
        };
      }
    }
    if (!isWindowsHost || requirement.disposition !== "unresolved" || !/Conditional declaration requires host context/i.test(requirement.reason)) return requirement;
    const source = requirement.evidence[0];
    const declaration = profile.declarations?.find(fact => fact.kind === "cpp.windows_include" && fact.subject === requirement.subject && fact.source.path === source?.path);
    if (!declaration) return requirement;
    const declaredTargetOs = (profile.declarations ?? [])
      .filter(fact => fact.subject === requirement.subject && fact.context === "requirement")
      .flatMap(fact =>
        fact.kind === "dotnet.target_framework" && /-windows/i.test(fact.value) ? ["win32"]
          : fact.kind === "dotnet.windows_ui" && /true/i.test(fact.value) ? ["win32"]
          : fact.kind === "cmake.system_name" ? ({ windows: ["win32"], linux: ["linux"], darwin: ["darwin"] }[fact.value.toLowerCase()] ?? [])
          : fact.kind === "cmake.win32_executable" ? ["win32"]
          : fact.kind === "make.target_os" ? ({ windows: ["win32"], linux: ["linux"], darwin: ["darwin"] }[fact.value.toLowerCase()] ?? [])
          : []
      );
    if (declaredTargetOs.length && !declaredTargetOs.every(value => windows.has(value))) return requirement;
    changed = true;
    return { ...requirement, disposition: "resolved" as const, predicate: "Conditional Windows header availability for the recorded host", reason: "Resolved from the DEDE host observation (os=win32); no conflicting target OS is declared" };
  });
  return changed ? { ...profile, requirements, coverage: discoveryCoverage(requirements, { cancelled: profile.coverage.status === "CANCELLED", cannotStart: profile.coverage.status === "BLOCKED" }) } : profile;
}

/** Legacy rollback is host-owned; normal MCP calls use this asynchronous composition. */
export async function captureReviewStage0(root: string, deny: string[] = [], runtimeStorage: RuntimeStorageContext | null = null, storageOverride?: string): Promise<Stage0Document> {
  const start = systemClockNowMs();
  const phase = capturePhases("dede.capture.stage0");
  phase("bind_source", { root, mode: "static_source_only" });
  const scope = dedeScope(deny), policy = cdasPolicy();
  const binding = captureInventoryBinding(root, { scope, policy });
  const storageBase = resolve(storageOverride ?? runtimeStorage?.paths.cache ?? resolveCacheRoot());
  // Persistent discovery, package, scanner, and toolchain data must not be
  // consulted by a later review. Give this review a fresh storage root; files
  // below it are disposable inputs/evidence for this run only.
  const storage = join(storageBase, "reviews", randomUUID());
  const sourceBindingDigest = bindingHash(binding);
  const policyIdentity = dedePolicyIdentity();
  // A review identity is deliberately fresh for every capture. Discovery data
  // is never looked up by source digest or reused from a previous review.
  const reviewId = randomUUID();
  const diagnostics = createReviewLog(reviewId);
  const logCapture = (profile: Profile, exportDigest?: string) => {
    const counts: Record<string, number> = {};
    for (const project of profile.projects) {
      const ecosystem = project.details?.ecosystem ?? "unknown";
      counts[ecosystem] = (counts[ecosystem] ?? 0) + 1;
    }
    logEvent("dede.capture.finished", {
      review_id: reviewId, distribution: profile.rulesVersion, adapter: DEDE_HOST_VERSION, source_binding: sourceBindingDigest,
      scope_identity: profile.inventory.scopeIdentity, file_count: profile.inventory.entries.length,
      manifest_count: new Set(profile.projects.map(project => project.manifest.path)).size,
      projects_by_ecosystem: counts, export_digest: exportDigest, elapsed_ms: systemClockNowMs() - start,
    });
  };
  return withReviewLog(diagnostics, async () => {
    phase("capture_inventory", { source_files: binding.files.length });
    const { inventory, binding: freshBinding } = runInventory(root, { scope, policy });
    if (bindingHash(freshBinding) !== sourceBindingDigest) throw new Error("Source changed while the Stage 0 DEDE export was being captured");
    phase("capture_profile", { inventory_files: freshBinding.files.length });
    const profile = await captureDedeProfile(root, { binding: freshBinding, reader: createReader(root, freshBinding) });
    phase("serialize_environment_discovery");
    const environmentDiscovery = dedeEnvironmentExport(profile);
    captureDiagnostics.set(profile, diagnostics);
    const environmentBytes = Buffer.from(canonicalJson({ schema: "cdas.dede_environment_discovery.v1", source_digest: profile.sourceDigest, binding: profile.inventory.binding, value: environmentDiscovery }));
    const environmentPath = "environment/discovery.json";
    const environmentArtifact = { path: environmentPath, digest: digestBytes(environmentBytes), bytes: environmentBytes.length, mediaType: "application/json", role: "dede-environment-discovery", required: true, sanitized: true, completeness: "complete" as const };
    phase("create_export_document", { environment_bytes: environmentBytes.length });
    const initialDocument = documentFor(profile);
    const document = { ...initialDocument, artifacts: [...initialDocument.artifacts.filter(a => a.path !== environmentPath), environmentArtifact] };
    const environmentArtifacts: ArtifactReader = { scopeIdentity: profile.inventory.scopeIdentity, async read(path) {
      return path === environmentPath ? { status: "available", value: environmentBytes } : { status: "absent", reason: "No additional DEDE environment artifact" };
    } };
    phase("publish_export", { artifacts: document.artifacts.length });
    const saved = await withDedeReview({ reviewId, profile, policyIdentity, storage, diagnostics }, () => publishDede(document, reviewId, root, storage, environmentArtifacts));
    const dedeExport = { engine: "@cdas/dede" as const, path: saved.path, digest: saved.digest, source_digest: profile.sourceDigest, scope_identity: profile.inventory.scopeIdentity, policy_identity: policyIdentity };
    logCapture(profile, saved.digest);
    phase("capture_stage0_document");
    const stage0 = captureStage0(root, deny, 0, reviewId, runtimeStorage, { inventory, binding: freshBinding, profile, environmentDiscovery, environmentArtifact: { path: environmentPath, digest: environmentArtifact.digest }, policyIdentity, dedeExport, storage });
    phase("stage0_complete");
    return stage0;
  });
}

export function hostPlanningInputs(userChoices: Readonly<Record<string, string>> = {}): PlanningInputs {
  const baseline = baselineToolchainInventory();
  const tools: Record<string, { version: string; testedDefault: boolean }[]> = {};
  for (const [key, name] of Object.entries({ node: "Node.js", python: "Python", gcc: "GCC", clang: "Clang/LLVM", dotnet: ".NET SDK", npm: "npm" })) tools[key] = [...new Set(baseline.filter(t => t.name === name).map(t => t.version))].sort().map(version => ({ version, testedDefault: true }));
  // npm is bundled in the approved Node images, rather than a separately managed
  // toolchain row. Its capability and versions come from that actual catalog.
  tools.npm = [...new Set(NODE_IMAGES.map(image => image.package_manager).filter(manager => manager.startsWith("npm@")).map(manager => manager.slice(4)))].sort().map(version => ({ version, testedDefault: true }));
  tools.cmake = [{ version: ENV_DEFAULTS.cmake.version, testedDefault: true }];
  tools.make = [{ version: ENV_DEFAULTS.make.version, testedDefault: true }];
  tools.pip = [...new Set(PYTHON_IMAGES.map(image => image.pip))].sort().map(version => ({ version, testedDefault: true }));
  const choices: Record<string, string> = {};
  for (const [key, value] of Object.entries(userChoices)) {
    const entry = baseline.find(t => t.id === key);
    const name = entry ? Object.entries({ node: "Node.js", python: "Python", gcc: "GCC", clang: "Clang/LLVM", dotnet: ".NET SDK", npm: "npm" }).find(([, name]) => name === entry.name)?.[0] : key;
    if (name) { if (choices[name] && choices[name] !== value) throw new Error("Conflicting platform toolchain selections require scoped planning"); choices[name] = value; }
  }
  return { catalog: { revision: digest({ defaults: ENV_DEFAULTS, catalog: baseline, nodeImages: NODE_IMAGES }), tools },
    policy: { identity: dedePolicyIdentity(), tools: Object.fromEntries(Object.keys(tools).map(tool => [tool, { allowed: null, denied: [] }])) }, userChoices: choices,
    // CDAS has no version allowlist: approved catalog entries are provisionable
    // capabilities, not an exclusive restriction on explicit user selections.
    capabilities: { identity: digest({ adapter: DEDE_HOST_VERSION, catalog: baseline }), tools: Object.keys(tools).filter(tool => tools[tool]!.length > 0) },
    context: { identity: DEDE_HOST_VERSION, overlays: [], exclusions: [], managedToolchains: [], platform: { status: "unprobed", reason: "Execution platform selected by CDAS provisioning, not host OS" },
      limits: { status: "available", value: { timeoutMs: 360 * 60_000, memoryBytes: SANDBOX_CEILINGS.memory_mb * 1024 * 1024, cpu: SANDBOX_CEILINGS.cpus, maxOutputBytes: 1024 * 1024, network: DEFAULT_SANDBOX.network, maxCommands: 100 } },
      approvalRequirements: ["Current CDAS run approval", "Verified CDAS environment permit", "Current source binding"], replay: { required: false, predicates: [] } } };
}
export function documentFor(profile: Profile, inputs: PlanningInputs = hostPlanningInputs(), observations: readonly Observation[] = [], reconciliation: Partial<Omit<import("@cdas/dede").ReconcileInputs, "observations" | "privacy" | "logger">> = {}) {
  const proposal = plan(profile, inputs, { logger, privacy: dedePrivacy(), ...(reconciliation.signal ? { signal: reconciliation.signal } : {}) });
  return createDocument(profile, proposal, reconcile(profile, proposal, { remedyPolicy: { status: "unprobed", reason: "No corrective execution budget supplied" }, attempts: [], dispositions: [], ...reconciliation, observations, logger, privacy: dedePrivacy() }));
}
export function contextFor(document: import("@cdas/dede").EnvironmentDocument): LoadContext {
  return { sourceDigest: document.profile.sourceDigest, rootIdentity: document.profile.inventory.rootIdentity, scopeIdentity: document.profile.inventory.scopeIdentity, binding: document.profile.inventory.binding,
    policyIdentity: document.plan.inputs.policy.identity, policyDigest: digest(document.plan.inputs.policy), requireSignature: false, signaturePolicy: "cdas-optional-signing", maxBundleBytes: 64 * 1024 * 1024, maxArtifactBytes: 64 * 1024 * 1024 };
}
const absentArtifacts = (scopeIdentity: string): ArtifactReader => ({ scopeIdentity, async read() { return { status: "absent", reason: "No sidecar attached" }; } });

/** Uses host external storage. Only an atomically renamed, validated bundle is published. */
export async function publishDede(document: import("@cdas/dede").EnvironmentDocument, reviewId: string, root: string, storage: string, artifacts = absentArtifacts(document.profile.inventory.scopeIdentity)) {
  authorizeReview(document, reviewId);
  if (resolve(storage) !== resolve(currentDedeReview()!.storage ?? resolveCacheRoot())) throw new Error("DEDE storage differs from authorized review storage");
  const diagnostics = reviewLogSnapshot(reviewId);
  const bytes = Buffer.from(JSON.stringify(diagnostics));
  const diagnosticPath = "diagnostics/review.json";
  document = { ...document, artifacts: [...document.artifacts.filter(a => a.path !== diagnosticPath), { path: diagnosticPath, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json", role: "review-diagnostics", required: true, sanitized: true, completeness: diagnostics.completeness === "partial" ? "partial" : "complete" }] };
  const upstream = artifacts;
  artifacts = { scopeIdentity: upstream.scopeIdentity, async read(path, signal) { return path === diagnosticPath ? { status: "available", value: bytes } : upstream.read(path, signal); } };
  if (digest(resolve(root)) !== document.profile.inventory.rootIdentity) throw new Error("DEDE reviewed root differs");
  safeDirectory(storage, true);
  const rel = relative(realpathSync(root), realpathSync(storage));
  if (!rel || (!rel.startsWith("..") && !isAbsolute(rel))) throw new Error("Environment storage must be outside reviewed source");
  const exported = await exportBundle(document, contextFor(document), { artifacts, logger, privacy: dedePrivacy() });
  const access = { reviewId, storage };
  // Give every publication a fresh path. DEDE exports are review evidence, not
  // a cache, and must never be selected by comparing prior bundle contents.
  const bundleDigest = digestBytes(exported.json);
  const dir = safeDirectory(join(reviewDirectory(access, true), randomUUID()), true);
  // unused: const indexPath = join(dir, "environment.json");
  await copyDedeArtifacts(document, dir, artifacts, contextFor(document));
  // Check the copied bytes, so a successful publication can be loaded independently.
  await loadBundle(exported.json, contextFor(document), { artifacts: storedArtifacts(dir, contextFor(document)), privacy: dedePrivacy(), logger });
  const path = publishIndex(dir, exported.json, exported.markdown);
  return { path, access, digest: bundleDigest, diagnostics: { enabled: runLogEnabled(), completeness: diagnostics.completeness, dropped: diagnostics.dropped, writeFailures: diagnostics.write_failures }, limitations: exported.limitations };
}
export async function loadDede(path: string, context: LoadContext, access: ReviewAccess) {
  const review = currentDedeReview();
  if (!review || review.reviewId !== access.reviewId || resolve(access.storage) !== resolve(review.storage ?? resolveCacheRoot()) || review.profile.sourceDigest !== context.sourceDigest || review.profile.inventory.scopeIdentity !== context.scopeIdentity || review.policyIdentity !== context.policyIdentity) throw new Error("DEDE load requires current authorized review");
  if (context.policyDigest !== digest(hostPlanningInputs().policy)) throw new Error("DEDE load differs from effective host policy");
  const base = reviewDirectory(access);
  contained(base, path);
  if (!path.endsWith("environment.json")) throw new Error("DEDE load requires published index");
  return loadBundle(readDedeBytes(base, path, context.maxBundleBytes).toString("utf8"), context, { artifacts: storedArtifacts(dirname(path), context), logger, privacy: dedePrivacy() });
}

function authorizeReview(document: import("@cdas/dede").EnvironmentDocument, reviewId: string): void {
  const review = currentDedeReview();
  if (!review || review.reviewId !== reviewId || review.profile.sourceDigest !== document.profile.sourceDigest || review.profile.inventory.scopeIdentity !== document.profile.inventory.scopeIdentity || review.policyIdentity !== document.plan.inputs.policy.identity) throw new Error("DEDE publication requires current authorized review");
  if (digest(document.plan.inputs.policy) !== digest(hostPlanningInputs().policy)) throw new Error("DEDE document differs from effective host policy");
}

export interface DedeReviewContext { readonly reviewId: string; readonly profile: Profile; readonly policyIdentity: string; readonly storage?: string; diagnostics?: ReviewLogState; runManifest?: RunManifestReference }
const reviews = new AsyncLocalStorage<DedeReviewContext>();
export const currentDedeReview = () => reviews.getStore();
export function withDedeReview<T>(context: DedeReviewContext, fn: () => T): T {
  const captured = captureDiagnostics.get(context.profile);
  const inherited = currentDedeReview();
  if (inherited?.reviewId === context.reviewId && inherited.profile === context.profile && inherited.runManifest) context.runManifest ??= inherited.runManifest;
  context.diagnostics ??= captured?.reviewId === context.reviewId ? captured : createReviewLog(context.reviewId);
  return reviews.run(context, () => withReviewLog(context.diagnostics!, fn));
}

/** The actual production sandbox consumes validated exported argv/cwd. */
export interface WindowsDedeAdapter {
  readonly os: "windows";
  run(spec: SandboxRunSpec, cwd: string): Promise<SandboxResult>;
}
export async function dispatchDedeCommand(bundle: PortableBundle, commandId: string, input: {
  readonly root: string; readonly deny: readonly string[]; readonly authorized: boolean; readonly completedPrerequisites: readonly string[];
  readonly sandbox: Omit<SandboxRunSpec, "argv" | "purpose">;
  readonly adapter?: WindowsDedeAdapter;
  readonly sandboxRunner?: typeof runInSandbox;
}): Promise<{ readonly run: SandboxResult; readonly observation: Observation; readonly attachments: Readonly<Record<string, Uint8Array>> }> {
  const document = bundle.document, context = contextFor(document);
  const review = currentDedeReview();
  if (!review || review.profile.sourceDigest !== context.sourceDigest || review.profile.inventory.scopeIdentity !== context.scopeIdentity || review.policyIdentity !== context.policyIdentity) throw new Error("DEDE dispatch requires current authorized review");
  if (digest(document.plan.inputs.policy) !== digest(hostPlanningInputs().policy)) throw new Error("DEDE execution policy changed");
  const target = document.plan.inputs.context?.platform;
  const executionOS = input.adapter?.os ?? "linux";
  const normalizedOS = (value: string) => value === "win32" ? "windows" : value;
  if (target?.status === "available" && normalizedOS(target.value.os) !== executionOS) throw new Error("DEDE adapter cannot dispatch a different execution platform");
  const environment = input.sandbox.environmentPermit ? getApprovedEnvironmentExecution(input.sandbox.environmentPermit) : null;
  if (input.adapter && (!environment || environment.os !== executionOS)) throw new Error("DEDE Windows execution requires a verified Windows environment permit");
  if (environment && target?.status === "available") {
    const normalizedArchitecture = (value: string) => value === "amd64" ? "x64" : value;
    if (normalizedOS(target.value.os) !== environment.os || normalizedArchitecture(target.value.architecture) !== normalizedArchitecture(environment.architecture)) throw new Error("DEDE execution platform differs from verified environment permit");
  }
  const current = captureInventoryBinding(input.root, { scope: dedeScope(input.deny), policy: cdasPolicy() });
  if (digest(current.scope) !== context.scopeIdentity || dedePolicyIdentity() !== context.policyIdentity) throw new Error("DEDE scope or policy changed before execution");
  const command = prepareDispatch(bundle, commandId, { context, authorized: input.authorized, currentBinding: bindingHash(current), completedPrerequisites: input.completedPrerequisites });
  const requested = document.plan.recipes.find(r => r.commands.some(c => c.id === commandId))?.requestedLimits;
  if (requested?.status !== "available" || input.sandbox.timeoutMs > requested.value.timeoutMs || input.sandbox.config.memory_mb * 1024 * 1024 > requested.value.memoryBytes || input.sandbox.config.cpus > requested.value.cpu || input.sandbox.maxOutputBytes > requested.value.maxOutputBytes || input.sandbox.config.network !== requested.value.network) throw new Error("DEDE execution exceeds planned limits");
  const argv = command.kind === "exec" ? [command.executable, ...command.argv] : ["sh", "-c", command.expression];
  if (input.adapter && command.kind !== "exec") throw new Error("DEDE Windows adapter requires an exported exec command");
  const cwd = command.cwd === "." ? "/work" : `/work/${command.cwd}`;
  // CDAS constructs container topology. Positional argv protects shell metacharacters in cwd/arguments.
  const actual = command.cwd === "." ? argv : ["sh", "-c", 'cd "$1" && shift && exec "$@"', "cdas-dede", cwd, ...argv];
  const startedAt = systemClock.nowIso();
  const run = input.adapter
    ? await input.adapter.run({ ...input.sandbox, argv, purpose: `DEDE ${command.purpose}` }, command.cwd)
    : await (input.sandboxRunner ?? runInSandbox)({ ...input.sandbox, argv: actual, purpose: `DEDE ${command.purpose}` }, undefined, runLogLogger);
  const endedAt = systemClock.nowIso();
  const recipe = document.plan.recipes.find(r => r.commands.some(c => c.id === commandId))!;
  const scrub = sanitizer(dedePrivacy());
  const id = randomUUID();
  // Preserve complete command output up to the sandbox's enforced combined
  // byte cap. A smaller serialization bound hid the actionable tail of native
  // build failures in the authorized output artifact.
  const bounded = sanitizer({ ...dedePrivacy(), maxStringLength: input.sandbox.maxOutputBytes });
  const output = Buffer.from(JSON.stringify({ stdout: bounded.text(run.stdout), stderr: bounded.text(run.stderr) }));
  const outputPath = `attempts/${id}/output.json`;
  const verifiedControls = !!environment && run.outcome !== "SANDBOX_UNAVAILABLE" && run.evidence.probe.length > 0 && run.evidence.probe.every(p => p.ok);
  return { run: { ...run, stdout: scrub.text(run.stdout), stderr: scrub.text(run.stderr), reasons: run.reasons.map(r => scrub.text(r)) }, attachments: { [outputPath]: output }, observation: scrub.clean({ id, sequence: Date.parse(endedAt), sourceDigest: context.sourceDigest, scopeIdentity: context.scopeIdentity, policyIdentity: context.policyIdentity,
    environmentId: document.plan.environmentId, recipeId: recipe.recipeId!, project: recipe.project, action: command.id, kind: command.purpose === "install" ? "installation" : "execution", outcome: input.sandbox.signal?.aborted ? "cancelled" : run.outcome === "TIMEOUT" ? "timed-out" : run.outcome === "SANDBOX_UNAVAILABLE" ? "unavailable" : run.outcome === "EXITED" && run.exit_code === 0 ? "succeeded" : "failed",
    command: { status: "available", value: command }, cwd: command.cwd, executor: input.adapter ? "CDAS.runInWindowsSandbox" : "CDAS.runInSandbox", startedAt, endedAt, durationMs: Date.parse(endedAt) - Date.parse(startedAt), exitCode: run.exit_code, signal: null,
    artifacts: [{ path: outputPath, digest: digestBytes(output), bytes: output.length, mediaType: "application/json", role: "command-output", required: true, sanitized: true, completeness: run.outcome === "OUTPUT_LIMIT" || bounded.report().truncated.length ? "truncated" : "complete" }], output: { completeness: run.outcome === "OUTPUT_LIMIT" || bounded.report().truncated.length ? "truncated" : "complete", capBytes: input.sandbox.maxOutputBytes, capturedBytes: Buffer.byteLength(run.stdout) + Buffer.byteLength(run.stderr) },
    properties: { ...(run.evidence.session ? { "worker.containerId": { status: "available" as const, value: run.evidence.session.container_id }, "worker.startedAt": { status: "available" as const, value: run.evidence.session.started_at } } : {}), cwd: verifiedControls ? { status: "available", value: command.cwd } : { status: "unprobed", reason: "Working directory execution was not verified" }, "image.resolvedDigest": run.evidence.environment_binding ? { status: "available", value: run.evidence.environment_binding.image_digest } : { status: "unprobed", reason: "No resolved environment image" },
      "controls.network": verifiedControls ? { status: "available", value: run.evidence.network } : { status: "unprobed", reason: "No verified execution controls" }, "controls.memoryBytes": verifiedControls ? { status: "available", value: run.evidence.limits.memory_mb * 1024 * 1024 } : { status: "unprobed", reason: "No verified execution controls" },
      "process.outcome": { status: "available", value: run.outcome },
      "process.signal": { status: "unprobed", reason: "Docker reports an exit status; an exit status above 128 is only a signal hint, not observed signal delivery" } },
    environment: scrub.environment(Object.fromEntries(Object.entries(input.sandbox.env ?? {}).map(([key, value]) => [key, { status: "available" as const, value }]))),
      controls: verifiedControls ? { status: "available", value: { limits: { timeoutMs: run.evidence.limits.timeout_ms ?? input.sandbox.timeoutMs, memoryBytes: run.evidence.limits.memory_mb * 1024 * 1024, cpu: run.evidence.limits.cpus, maxOutputBytes: run.evidence.limits.max_output_bytes, maxCommands: 1, network: run.evidence.network }, platform: environment.os, architecture: environment.architecture, user: run.evidence.user, isolation: input.adapter ? "hyperv" : run.evidence.backend, mounts: [...new Set([input.adapter ? "C:/work" : "/work", ...run.evidence.mounts.map(m => m.target), ...run.evidence.writable])], network: run.evidence.network } } : { status: "unprobed", reason: "Effective controls were not successfully verified by the runner" },
    acquisition: { status: "absent", reason: "Command execution is separate from acquisition" }, hostResults: dedeHostResults(command, run) }) };
}
