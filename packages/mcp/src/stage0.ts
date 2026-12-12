import { randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { AsyncLocalStorage } from "node:async_hooks";
import { dirname, join, resolve } from "node:path";
import { canonicalJson, systemClockNowMs, systemClock } from "@cdas/core";
import { createReader, runInventory, DEFAULT_INVENTORY_SCOPE, REPO_INTEL_TOOL } from "@cdas/repo-intel";
import { bindingHash, type SourceBinding } from "@cdas/store";
import { resolveCacheRoot } from "./cache-root.js";
import { assertRuntimeStorageOutsideReview } from "./runtime-paths.js";
import { cdasPolicy } from "./inventory.js";
import { runLogLogger } from "./run-log.js";
import type { RuntimeStorageContext } from "./runtime-paths.js";
import { digestBytes, type Profile } from "@cdas/dede";
import type { EnvDiscovery } from "@cdas/runner";
import { sanitizer } from "@cdas/dede";
import { readDedeBytes } from "./dede-storage.js";

const CONFIG_NAME = /(^|\/)(makefile|gnu makefile|gnumakefile|cmakelists\.txt|cmakepresets\.json|meson\.build|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|gradle\.properties|pom\.xml|mvnw|cargo\.toml|cargo\.lock|go\.mod|go\.sum|go\.work|go\.work\.sum|package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|pyproject\.toml|requirements[^/]*\.txt|setup\.py|setup\.cfg|pipfile(?:\.lock)?|poetry\.lock|pdm\.lock|uv\.lock|.*\.csproj|.*\.fsproj|.*\.vbproj|.*\.vcxproj|.*\.slnx?|directory\.build\.(?:props|targets)|global\.json|.*\.(?:props|targets)|packages\.lock\.json|nuget\.config|vcpkg\.json|conanfile\.(?:txt|py)|dockerfile(?:\..*)?|.*\.c?make|\.editorconfig|\.clang-format|\.clang-tidy|\.clangd|\.gitattributes|\.gitmodules|tsconfig(?:\..*)?\.json|jsconfig\.json|eslint\.config\..*|\.eslintrc(?:\..*)?|\.prettierrc(?:\..*)?|prettier\.config\..*|\.npmrc|\.yarnrc(?:\.yml)?|\.nvmrc|\.node-version|\.python-version|\.ruby-version|\.tool-versions|\.go-version|rust-toolchain(?:\.toml)?|rustfmt\.toml|\.golangci(?:\.yml|\.yaml)|\.swiftlint\.yml|\.flake8|\.pylintrc|\.coveragerc|mypy\.ini|tox\.ini|pytest\.ini|\.ruff\.toml|pyrightconfig\.json|\.stylelintrc(?:\..*)?|\.babelrc(?:\..*)?|\.swcrc|biome\.json(?:c)?|\.sqlfluff|pubspec\.yaml|composer\.json|gemfile(?:\.lock)?|mix\.exs|rebar\.config|build\.sbt|\.bazelrc|workspace(?:\.bazel)?|build\.bzl|meson\.options|\.config\/.*|\.github\/workflows\/.*\.(?:yml|yaml)|azure-pipelines\.yml|jenkinsfile|\.gitlab-ci\.yml|\.circleci\/config\.yml|\.readthedocs\.yml)$/i;

export interface Stage0File { path: string; sha256: string; format: string; capture_status: "CAPTURED" | "READ_ONLY" | "READ_FAILED"; content?: string; error?: string }
export interface Stage0Fact { kind: "dependency" | "build" | "language_standard" | "coding_standard"; name: string; value: string; path: string; line: number; evidence: string }
export interface Stage0Document { schema: "cdas.stage0_intake.v3"; review_id: string; created_at: string; root: string; findings_path?: string; source_binding_digest: string; file_count: number; files: Stage0File[]; inventory: Record<string, unknown>; application_profile: Record<string, unknown>; runtime_storage: RuntimeStorageContext | null; declared_facts: Stage0Fact[]; capture_errors: Array<{ path: string; phase: string; error: string }>; analysis_errors: Array<{ path: string; phase: string; error: string }>; artifact_path: string; dede?: Profile; dede_environment_export?: { schema: "cdas.dede_environment_discovery.v1"; path: string; digest: string; source_digest: string; binding: string; value: EnvDiscovery }; dede_export?: { engine: "@cdas/dede"; path: string; digest: string; source_digest: string; scope_identity: string; policy_identity: string }; discovery_engine?: { name: string; version: string; scope: string; policy: string } }
export interface SharedStage0Baseline { readonly inventory: ReturnType<typeof runInventory>["inventory"]; readonly binding: ReturnType<typeof runInventory>["binding"]; readonly profile: Profile; readonly environmentDiscovery?: EnvDiscovery; readonly environmentArtifact?: { readonly path: string; readonly digest: string }; readonly policyIdentity: string; readonly dedeExport?: Stage0Document["dede_export"]; readonly storage?: string }
const stage0Context = new AsyncLocalStorage<Stage0Document>();

export function currentStage0(): Stage0Document | undefined { return stage0Context.getStore(); }
/** Compatibility reader backed by the caller's live working tree and Stage 0 file identities. */
export function readStage0Configuration(path: string): string | null {
  const doc = currentStage0();
  const file = doc?.files.find(entry => entry.path === path && entry.capture_status === "CAPTURED");
  if (!doc || !file) return null;
  const bytes = readDedeBytes(doc.root, resolve(doc.root, path), 64 * 1024 * 1024);
  if (digestBytes(bytes) !== `sha256:${file.sha256}`) throw new Error("STALE_STAGE0_CONFIGURATION: source changed after DEDE discovery");
  return scrubConfig(bytes.toString("utf8").replace(/^\uFEFF/, ""));
}
export function withStage0<T>(doc: Stage0Document, fn: () => T): T { return stage0Context.run(doc, fn); }
export function requireStage0Dede(root: string): Stage0Document {
  return validateStage0Dede(currentStage0(), root);
}

/** Record the exact validated DEDE artifacts consumed by a downstream stage. */
export function logStage0DedeConsumption(doc: Stage0Document, consumer: string, evidence: string): void {
  runLogLogger.event("dede.consumer.used", {
    consumer,
    review_id: doc.review_id,
    artifact: doc.dede_export?.path,
    digest: doc.dede_export?.digest,
    environment_artifact: doc.dede_environment_export?.path,
    environment_digest: doc.dede_environment_export?.digest,
    source_binding_digest: doc.source_binding_digest,
    scope_identity: doc.dede_export?.scope_identity,
    policy_identity: doc.dede_export?.policy_identity,
    validation: "VERIFIED",
    evidence,
  }, "DEBUG");
}

export function validateStage0Dede(doc: Stage0Document | undefined, root: string): Stage0Document {
  if (!doc?.dede || !doc.dede_export || doc.discovery_engine?.name !== "@cdas/dede") throw new Error("DISCOVERY_EVIDENCE_ABSENT: Stage 0 did not provide a validated DEDE discovery export");
  if (doc.schema !== "cdas.stage0_intake.v3") throw new Error("UNSUPPORTED_STAGE0_SCHEMA: use the current DEDE discovery adapter");
  if (resolve(root) !== doc.root) throw new Error("DISCOVERY_ROOT_MISMATCH: DEDE discovery is bound to another repository");
  if (doc.source_binding_digest !== doc.dede.inventory.binding || doc.dede_export.source_digest !== doc.dede.sourceDigest || doc.dede_export.scope_identity !== doc.dede.inventory.scopeIdentity || doc.dede_export.policy_identity !== doc.discovery_engine.policy) throw new Error("STALE_DISCOVERY_BINDING: Stage 0 DEDE discovery export identity is inconsistent");
  const environment = doc.dede_environment_export;
  if (!environment || !environment.path) throw new Error("DISCOVERY_EVIDENCE_ABSENT: DEDE environment sidecar is missing");
  if (environment.schema !== "cdas.dede_environment_discovery.v1" || environment.value?.schema !== "cdas.env_discovery.v1") {
    throw new Error("UNSUPPORTED_DISCOVERY_SCHEMA: DEDE environment sidecar schema is unsupported");
  }
  if (!/^sha256:[a-f0-9]{64}$/.test(environment.digest) || environment.source_digest !== doc.dede.sourceDigest || environment.binding !== doc.dede.inventory.binding) {
    throw new Error("STALE_DISCOVERY_BINDING: DEDE environment sidecar identity differs from Stage 0");
  }
  // Hash a canonical representation so the identity remains stable after the
  // Stage 0 document is serialized and reloaded (JSON.parse preserves the
  // canonical property order, while the original object may not have it).
  const environmentBytes = Buffer.from(canonicalJson({ schema: environment.schema, source_digest: environment.source_digest, binding: environment.binding, value: environment.value }));
  if (digestBytes(environmentBytes) !== environment.digest) throw new Error("DISCOVERY_DIGEST_MISMATCH: Stage 0 DEDE environment export digest mismatch");
  const directory = dirname(doc.dede_export.path);
  const stored = readDedeBytes(directory, resolve(directory, environment.path), 64 * 1024 * 1024);
  if (digestBytes(stored) !== environment.digest) throw new Error("DISCOVERY_DIGEST_MISMATCH: Published Stage 0 DEDE environment export digest mismatch");
  return doc;
}

/** Build inputs stay in the project binding. Findings readers use a directory selection within that binding. */
export function findingsScope(doc: Stage0Document, deny: readonly string[] = []) {
  return { ...DEFAULT_INVENTORY_SCOPE,
    allow: doc.findings_path ? [`${doc.findings_path}/**`] : DEFAULT_INVENTORY_SCOPE.allow,
    deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...deny], tools: [REPO_INTEL_TOOL] };
}

export function isFindingsPath(doc: Stage0Document, path: string): boolean {
  return !doc.findings_path || path.startsWith(`${doc.findings_path}/`);
}

export function matchesFindingsBinding(doc: Stage0Document, binding: SourceBinding): boolean {
  return doc.findings_path ? matchesFindingsFiles(doc, binding) : doc.dede?.inventory.binding === bindingHash(binding);
}

/** Consumers can have distinct policy components or analyzer identities over the same selected source bytes. */
export function matchesFindingsFiles(doc: Stage0Document, binding: SourceBinding): boolean {
  if (!doc.dede) return false;
  const entries = doc.dede.inventory.entries.filter(entry => isFindingsPath(doc, entry.path));
  const digests = new Map(entries.map(entry => [entry.path, entry.digest]));
  return digests.size === binding.files.length && binding.files.every(file => digests.get(file.path) === `sha256:${file.sha256}`);
}

/** Compact, report-safe provenance derived only from the validated Stage 0 DEDE export. */
export function stage0DiscoverySummary(doc: Stage0Document | undefined): Record<string, unknown> {
  const profile = doc?.dede;
  if (!doc || !profile || !doc.dede_export) return { status: "UNAVAILABLE", engine: doc?.discovery_engine?.name ?? "unknown", reason: "No validated Stage 0 DEDE export was recorded" };
  const associations = profile.discovery?.associations ?? [];
  const environment = doc.dede_environment_export?.value;
  const emptyDiscoveryReason = environment && environment.units.length === 0
    ? environment.problems.length > 0
      ? "DISCOVERY_EVIDENCE_UNAVAILABLE"
      : environment.unsupported_build_files.length > 0
        ? "UNSUPPORTED_PROJECT_DECLARATION"
        : "NO_PROJECT_DECLARATION_IN_BOUND_SCOPE"
    : undefined;
  // Keep observed host facts separate from declared target constraints. These
  // are already part of DEDE's immutable Stage 0 export and later planners must
  // be able to use them without prompting the user to rediscover them.
  const hostPropertyNames = ["os", "architecture", "kernel", "node.version"] as const;
  const hostProperties = Object.fromEntries(hostPropertyNames.flatMap(name => {
    const property = profile.host?.properties?.[name];
    return property ? [[name, property]] : [];
  }));
  const selectedAssociations = associations.map(association => ({
    project: association.project, files: association.files.filter(file => isFindingsPath(doc, file.path)),
  }));
  const associated = new Set(selectedAssociations.flatMap(association => association.files.filter(file => file.status === "associated").map(file => file.path)));
  const ambiguous = new Set(selectedAssociations.flatMap(association => association.files.filter(file => file.status === "ambiguous").map(file => file.path)));
  const shared = new Set(selectedAssociations.flatMap(association => association.files.filter(file => file.status === "shared").map(file => file.path)));
  const workspaceInstallations = new Map<string, { install_project: string; manifest: string; lock: Profile["projects"][number]["lock"]; members: Array<{ project: string; manifest: string; association: unknown; lock: Profile["projects"][number]["lock"]; requirement_ids: string[] }> }>();
  for (const association of associations) {
    if (association.installProject.status !== "available" || association.installProject.value === association.project) continue;
    const installProjectId = association.installProject.value;
    const member = profile.projects.find(project => project.id === association.project);
    const installProject = profile.projects.find(project => project.id === installProjectId);
    if (!member || !installProject) continue;
    let group = workspaceInstallations.get(installProject.id);
    if (!group) {
      group = { install_project: installProject.id, manifest: installProject.manifest.path, lock: installProject.lock, members: [] };
      workspaceInstallations.set(installProject.id, group);
    }
    group.members.push({ project: member.id, manifest: member.manifest.path, association: association.installProject, lock: member.lock,
      requirement_ids: profile.requirements.filter(requirement => requirement.subject === member.id && requirement.id.startsWith("association:workspace-lock:")).map(requirement => requirement.id).sort() });
  }
  const unassociated = profile.inventory.entries.filter(e => /\.(?:py|pyi|c|cc|cpp|cxx|h|hh|hpp|hxx|js|jsx|mjs|cjs|ts|tsx|mts|cts|cs|fs|vb)$/i.test(e.path) && isFindingsPath(doc, e.path) && !associated.has(e.path) && !ambiguous.has(e.path) && !shared.has(e.path)).map(e => e.path).sort();
  return {
    status: "AVAILABLE", project_root: doc.root, findings_path: doc.findings_path ?? ".", findings_file_count: profile.inventory.entries.filter(entry => isFindingsPath(doc, entry.path)).length, engine: doc.dede_export.engine, version: profile.rulesVersion, export_path: doc.dede_export.path, export_digest: doc.dede_export.digest,
    environment_export: doc.dede_environment_export ? { schema: doc.dede_environment_export.schema, path: doc.dede_environment_export.path, digest: doc.dede_environment_export.digest, binding: doc.dede_environment_export.binding } : { status: "UNAVAILABLE", reason: "DEDE environment discovery sidecar was not exported" },
    findings_ownership: {
      project_ids: selectedAssociations.filter(association => association.files.some(file => file.status !== "ambiguous")).map(association => association.project),
      associated_files: associated.size, shared_files: shared.size, ambiguous_files: ambiguous.size, unassociated_files: unassociated.length,
    },
    profile_digest: profile.sourceDigest, source_binding_digest: doc.source_binding_digest, scope_identity: profile.inventory.scopeIdentity, policy_identity: doc.dede_export.policy_identity,
    ...(emptyDiscoveryReason ? { empty_discovery_reason: emptyDiscoveryReason } : {}),
    host: profile.host ? { provider: profile.host.provider, version: profile.host.version, observed_at: profile.host.observedAt, action: profile.host.action, properties: hostProperties } : { status: "UNAVAILABLE", reason: "DEDE export contains no host snapshot" },
    coverage: profile.coverage, projects: profile.projects.map(project => ({
      project_id: project.id, root: project.root, ecosystem: project.details?.ecosystem ?? "unknown", manifest: project.manifest.path,
      languages: project.languages.map(f => ({ value: f.value, evidence_class: f.evidenceClass, path: f.source.path })), runtime: project.runtime.map(r => ({ constraint: r.constraint, context: r.context, path: r.evidence.path })),
      package_manager: project.details?.packageManager ?? { status: "unprobed", reason: "DEDE did not identify a package manager" },
      dependencies: project.dependencies.filter(d => d.relationship !== "transitive").map(d => ({ name: d.name, relationship: d.relationship, constraint: d.constraint, version: d.version, evidence: d.evidence.path })),
      lock: project.lock, lock_origin: project.details?.lockOrigin ?? "unknown", frameworks: project.details?.frameworks ?? [], entry_points: project.details?.entryPoints ?? [], services: project.details?.services ?? [],
      associations: associations.filter(a => a.project === project.id).map(a => ({ install_project: a.installProject, files: a.files.filter(file => isFindingsPath(doc, file.path)) })),
    })),
    workspace_installations: [...workspaceInstallations.values()].map(group => ({ ...group, members: group.members.sort((a, b) => a.project.localeCompare(b.project)) })).sort((a, b) => a.install_project.localeCompare(b.install_project)),
    unresolved_requirements: profile.requirements.filter(r => r.disposition !== "resolved" && r.disposition !== "waived").map(r => ({ id: r.id, subject: r.subject, domain: r.domain, disposition: r.disposition, reason: r.reason, evidence: r.evidence })),
    unassociated_source_files: unassociated, limitations: profile.limitations,
    target_platform: { status: "unprobed", reason: "Stage 0 records declared target constraints; execution platform is recorded by applicable execution evidence" },
  };
}

function formatFor(path: string): string {
  const n = path.toLowerCase().split("/").pop() ?? path;
  if (n === "makefile" || n === "gnu makefile" || n === "gnumakefile") return "make";
  if (n === "cmakelists.txt" || /\.cmake$/.test(n)) return "cmake";
  if (n === "cargo.toml" || n === "cargo.lock" || n.startsWith("rust-toolchain")) return "rust";
  if (n === "go.mod" || n === "go.sum" || n === "go.work" || n === ".go-version") return "go";
  if (n === "pom.xml" || n === "mvnw" || n.endsWith(".gradle") || n.endsWith(".gradle.kts") || n === "gradle.properties" || n === "build.sbt") return "jvm";
  if (n.endsWith(".csproj") || n.endsWith(".fsproj") || n.endsWith(".vbproj") || n.endsWith(".props") || n.endsWith(".targets") || n === "nuget.config") return "dotnet";
  if (/package\.json|lock|\.npmrc|\.yarnrc|\.node-version|\.nvmrc|tsconfig|jsconfig|eslint|prettier/.test(n)) return "node";
  if (/pyproject|requirements|setup\.|pipfile|poetry|\.python-version/.test(n)) return "python";
  if (n === "meson.build" || n === "meson.options" || n === "cmakepresets.json") return "native-build";
  if (n === "pubspec.yaml") return "dart";
  if (n === "composer.json") return "php";
  if (n === "gemfile" || n === "gemfile.lock") return "ruby";
  if (n === "dockerfile" || n.startsWith("dockerfile.")) return "docker";
  if (n === ".editorconfig" || n === ".clang-format" || n === ".clang-tidy" || n === "rustfmt.toml") return "coding-style";
  return "project-tooling";
}

function scrubConfig(text: string): string {
  return sanitizer().text(text.replace(/(^\s*["']?[\w.-]*(?:password|passwd|secret|token|api[_-]?key|credential|connection.?string|private.?key|client.?secret)[\w.-]*["']?\s*[:=]\s*)([^\r\n,}]+)/gim, "$1[REDACTED]")
    .replace(/(<(?:password|passwd|secret|token|api[_-]?key|credential|client.?secret)[^>]*>)[\s\S]*?(<\/(?:password|passwd|secret|token|api[_-]?key|credential|client.?secret)\s*>)/gim, "$1[REDACTED]$2")
    .replace(/(https?:\/\/)[^/@\s]+:[^/@\s]+@/gi, "$1[REDACTED]@"));
}

function isLockfile(path: string): boolean {
  const name = path.toLowerCase().split("/").pop() ?? path;
  return /(?:\.lock$|(?:^|[-.])lock\.(?:json|ya?ml)$|\.sum$|shrinkwrap)/i.test(name);
}

function factsFromFile(file: Stage0File, analysisErrors: Stage0Document["analysis_errors"], collectNpm = true): Stage0Fact[] {
  if (!file.content) return [];
  const text = file.content;
  const out: Stage0Fact[] = [];
  const add = (kind: Stage0Fact["kind"], name: string, value: string, offset: number, evidence: string): void => {
    out.push({ kind, name: name.trim(), value: value.trim(), path: file.path, line: text.slice(0, offset).split("\n").length, evidence: evidence.trim().slice(0, 500) });
  };
  const scan = (re: RegExp, kind: Stage0Fact["kind"], nameGroup: number, valueGroup: number): void => {
    for (const m of text.matchAll(re)) add(kind, m[nameGroup] ?? "declaration", m[valueGroup] ?? "declared", m.index ?? 0, m[0]);
  };
  const name = file.path.toLowerCase().split("/").pop() ?? "";
  // Lockfiles are catalogued as files, but never used to infer project declarations.
  const lockFile = isLockfile(file.path);
  if (!lockFile && name === "package.json") {
    try {
      const pkg = JSON.parse(text) as Record<string, unknown>;
      // Keep the facade's exact parse diagnostics without independently extracting
      // npm dependencies when the shared DEDE profile owns that extraction.
      if (collectNpm) for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
        const deps = pkg[section];
        if (deps && typeof deps === "object" && !Array.isArray(deps)) for (const [pkgName, value] of Object.entries(deps as Record<string, unknown>)) {
          const offset = text.indexOf(JSON.stringify(pkgName)); add("dependency", pkgName, String(value), Math.max(0, offset), `${section}: ${pkgName} = ${String(value)}`);
        }
      }
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      analysisErrors.push({ path: file.path, phase: "json_declaration_parse", error: message });
      runLogLogger.event("stage0.configuration_parse.debug", { path: file.path, phase: "json_declaration_parse", error: message }, "DEBUG");
      runLogLogger.event("stage0.configuration_parse.failed", { path: file.path, phase: "json_declaration_parse", error: message }, "ERROR");
    }
  }
  if (!lockFile) {
    scan(/\bfind_package\s*\(\s*([A-Za-z0-9_.+-]+)(?:\s+([A-Za-z0-9_.+-]+))?/gi, "dependency", 1, 2);
    scan(/\b(?:FetchContent_Declare|pkg_check_modules)\s*\(\s*([A-Za-z0-9_.+-]+)(?:\s+([A-Za-z0-9_.+-]+))?/gi, "dependency", 1, 2);
    scan(/<PackageReference\b[^>]*\bInclude=["']([^"']+)["'][^>]*\bVersion=["']([^"']+)["'][^>]*\/?\s*>/gi, "dependency", 1, 2);
    scan(/\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*["']([^:"']+):([^"']+):([^"']+)["']/gi, "dependency", 1, 3);
    scan(/\bdependency\s*\(\s*["']([^"']+)["'](?:\s*,\s*version\s*:\s*["']([^"']+)["'])?/gi, "dependency", 1, 2);
    scan(/(?:^|\n)\s*require\s*\(\s*([^\s)]+)(?:\s+([^\s)]+))?\s*\)/g, "dependency", 1, 2);
    scan(/(?:^|\n)\s*([A-Za-z0-9_.@/-]+)\s*(?:==|~=|>=|<=|!=|>|<)\s*([^\s;#]+)/g, "dependency", 1, 2);
    scan(/\b-l([A-Za-z0-9_.+-]+)/g, "dependency", 1, 1);
    scan(/\b(?:CMAKE_CXX_STANDARD|CXX_STANDARD|std)\s*(?:[:=]|\s)\s*["']?(c\+\+\d+|gnu\+\+\d+|\d{2,4})/gi, "language_standard", 1, 2);
    scan(/\b(?:TargetFramework|TargetFrameworks)\s*[:=]\s*["']?([^"'\s<]+)/gi, "language_standard", 1, 1);
    scan(/\b(?:go|edition|sourceCompatibility|maven.compiler.(?:source|target))\s*[:=]?\s*["']?(1?\.?\d+(?:\.\d+)?|\d{4})/gi, "language_standard", 1, 1);
    scan(/\b(?:project|add_executable|add_library|include|set_target_properties)\s*\(\s*([A-Za-z0-9_.+-]+)/gi, "build", 1, 1);
    scan(/\b(?:CXXFLAGS|CFLAGS|CPPFLAGS|LDFLAGS|CMAKE_CXX_FLAGS)\s*[:?+]?=\s*([^\r\n]+)/gi, "build", 1, 2);
  }
  scan(/^\s*(indent_style|indent_size|tab_width|charset|end_of_line|insert_final_newline|trim_trailing_whitespace|c-basic-offset|BasedOnStyle|ColumnLimit|UseTabs|MaxLineLength|line-length|target|module|strict|noImplicitAny)\s*[:=]\s*([^\r\n#;]+)/gim, "coding_standard", 1, 2);
  return out;
}

export function captureStage0(root: string, deny: string[] = [], correctionAttempt = 0, reviewId = randomUUID(), runtimeStorage: RuntimeStorageContext | null = null, shared?: SharedStage0Baseline): Stage0Document {
  const started = systemClockNowMs();
  const errors: Stage0Document["capture_errors"] = [];
  runLogLogger.event("stage0.capture.start", { root, deny_count: deny.length, error_checking: true });
  try {
    // Stage 0 writes only to the selected cache/artifact location. A memory path is
    // validated by the context operation that actually opens that store, so a bad
    // memory setting cannot suppress the Stage 0 export or unrelated source review.
    if (runtimeStorage) assertRuntimeStorageOutsideReview({ cache: runtimeStorage.paths.cache }, root);
    const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...deny], tools: [REPO_INTEL_TOOL] };
    const { inventory, binding } = shared ?? runInventory(root, { scope, policy: cdasPolicy() });
    const bindingDigest = bindingHash(binding);
    const reader = createReader(root, binding);
    const d6Root = shared?.storage ?? runtimeStorage?.paths.cache ?? resolveCacheRoot();
    const endpoints = inventory.endpoints.filter((e) => e.origin === "production");
    const files: Stage0File[] = [];
    for (const path of reader.files.filter((p) => CONFIG_NAME.test(p) && !isLockfile(p)).sort()) {
      try {
        const raw = reader.read(path);
        if (raw === null) { files.push({ path, sha256: binding.files.find((f) => f.path === path)?.sha256 ?? "", format: formatFor(path), capture_status: "READ_ONLY" }); runLogLogger.event("stage0.configuration_capture.debug", { path, format: formatFor(path), outcome: "READ_ONLY_SYMLINK" }, "DEBUG"); continue; }
        files.push({ path, sha256: binding.files.find(f => f.path === path)!.sha256, format: formatFor(path), capture_status: "CAPTURED", content: scrubConfig(raw) });
        runLogLogger.event("stage0.configuration_capture.debug", { path, format: formatFor(path), outcome: "CAPTURED", bytes: Buffer.byteLength(raw) }, "DEBUG");
      } catch (e) {
        const message = e instanceof Error ? e.message : String(e);
        errors.push({ path, phase: "configuration_read", error: message });
        runLogLogger.event("stage0.configuration_capture.debug", { path, phase: "configuration_read", error: message, stack: e instanceof Error ? e.stack : undefined }, "DEBUG");
        runLogLogger.event("stage0.configuration_capture.failed", { path, phase: "configuration_read", error: message }, "ERROR");
        files.push({ path, sha256: binding.files.find((f) => f.path === path)?.sha256 ?? "", format: formatFor(path), capture_status: "READ_FAILED", error: message });
      }
    }
    const analysisErrors: Stage0Document["analysis_errors"] = [];
    const declaredFacts = files.flatMap((f) => factsFromFile(f, analysisErrors, !shared));
    if (shared) {
      // The compatibility projection keeps host-owned non-environment facts and exact source locations.
      // npm dependencies are generated from DEDE's shared profile rather than a second dependency parser.
      const npmPaths = new Set(shared.profile.projects.filter((p) => p.details?.ecosystem === "npm").map((p) => p.manifest.path));
      for (let i = declaredFacts.length - 1; i >= 0; i--) if (declaredFacts[i]!.kind === "dependency" && npmPaths.has(declaredFacts[i]!.path)) declaredFacts.splice(i, 1);
      for (const project of shared.profile.projects.filter(p => p.details?.ecosystem === "npm")) for (const dependency of project.dependencies.filter((d) => d.relationship !== "transitive")) {
        const content = files.find((f) => f.path === dependency.evidence.path)?.content ?? "";
        const offset = Math.max(0, content.indexOf(JSON.stringify(dependency.name)));
        const section = dependency.evidence.key.split("/")[1] ?? "dependencies";
        declaredFacts.push({ kind: "dependency", name: dependency.name, value: dependency.constraint ?? dependency.version ?? "unresolved", path: dependency.evidence.path,
          line: content.slice(0, offset).split("\n").length, evidence: `${section}: ${dependency.name} = ${dependency.constraint ?? dependency.version ?? "unresolved"}` });
      }
    }
    const sdkEvidence = files.filter((f) => /\.(?:csproj|fsproj|vbproj)$/i.test(f.path)).flatMap((f) => {
      const m = f.content?.match(/<Project\b[^>]*\bSdk=["']([^"']+)["']/i);
      return m ? [{ path: f.path, sdk: m[1]! }] : [];
    });
    if (errors.length > 0 && correctionAttempt === 0 && !shared) {
      runLogLogger.event("stage0.capture.corrective_retry", { failed_configuration_files: errors.length, source_binding: bindingDigest.slice(0, 16), action: "rebind_once_from_current_working_tree" }, "WARN");
      return captureStage0(root, deny, 1, reviewId, runtimeStorage, shared);
    }
    const doc: Stage0Document = {
      schema: "cdas.stage0_intake.v3", review_id: reviewId, created_at: systemClock.nowIso(), root: resolve(root), source_binding_digest: bindingDigest, file_count: binding.files.length, files: files.map(({ content: _content, ...identity }) => identity),
      inventory: { projects: inventory.inventory.projects, languages: inventory.files.by_language, configuration_file_count: files.length },
      application_profile: { production_endpoints: endpoints.length, web_based: endpoints.length > 0 || sdkEvidence.some((e) => /\.Web$/i.test(e.sdk)), web_service_evidence: endpoints.map((e) => ({ language: e.language, kind: e.kind, method: e.method, path: e.path, source: e.registration })), web_project_evidence: sdkEvidence, adversarial_review: { applicable: true, mode: endpoints.length > 0 || sdkEvidence.some((e) => /\.Web$/i.test(e.sdk)) ? "HTTP_RUNTIME_AND_SOURCE" : "SOURCE_LEVEL", evidence: "Review applicability is independent of web/runtime service availability." } },
      runtime_storage: runtimeStorage, declared_facts: declaredFacts, capture_errors: errors, analysis_errors: analysisErrors, artifact_path: join(d6Root, "stage0", `${reviewId}.json`),
      ...(shared ? { dede: shared.profile, ...(shared.environmentDiscovery && shared.environmentArtifact ? { dede_environment_export: { schema: "cdas.dede_environment_discovery.v1" as const, ...shared.environmentArtifact, source_digest: shared.profile.sourceDigest, binding: shared.profile.inventory.binding, value: shared.environmentDiscovery } } : {}), ...(shared.dedeExport ? { dede_export: shared.dedeExport } : {}), discovery_engine: { name: "@cdas/dede", version: shared.profile.rulesVersion, scope: shared.profile.inventory.scopeIdentity, policy: shared.policyIdentity } } : { discovery_engine: { name: "legacy", version: "cdas.stage0_intake.v3", scope: "legacy", policy: "legacy" } }),
    };
    mkdirSync(join(d6Root, "stage0"), { recursive: true });
    writeFileSync(doc.artifact_path, canonicalJson(doc), "utf8");
    runLogLogger.event("stage0.capture.complete", { source_binding: bindingDigest.slice(0, 16), source_files: binding.files.length, configuration_files: files.length, declared_facts: declaredFacts.length, read_failures: errors.length, analysis_failures: analysisErrors.length, artifact: doc.artifact_path, storage: runtimeStorage, elapsed_ms: systemClockNowMs() - started }, errors.length || analysisErrors.length ? "WARN" : "INFO");
    return doc;
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    runLogLogger.event("stage0.capture.failed", { root, phase: "inventory_or_analysis", error: message, elapsed_ms: systemClockNowMs() - started }, "ERROR");
    throw e;
  }
}
