/**
 * Stage 11 production review (cdas.stage11_review.v2): runs the pinned supply-chain scanners against the reviewed tree and evaluates
 * Gates A-F from what actually ran. Nothing here is synthetic: every gate input is derived from a scanner run in this review, its
 * recorded database, or the reviewed files themselves.
 *
 * Order: discovery (pure, from the bound file list) -> in-process source analyses on one inventory binding (runReviewSourceAnalyses:
 * Node dataflow, Python structure, C# Roslyn syntax, C++ structure; no Docker, no repository code executed; checked file by file
 * against the review's bound tree) -> per-tool catalog approval (requireVerifiedScannerImage) -> sandbox probe ->
 * binary identity in the scanner image (verifyScannerIdentity) -> vulnerability databases (prepareScannerDb; scans are offline against
 * a read-only, digest-bound mount) -> offline scans in the sandbox (--network none) -> strict output checks -> advisory verification of
 * the toolchain (with reviewed determinations) -> the analysis inventory (every STAGE11_ANALYSIS_REGISTRY entry, including the
 * ones that did not run) -> evaluateStage11Gates (Gates A-E, S, F). READY_FOR_REVIEW needs a completed, source-bound Level A source
 * analysis; supporting checks, discovery and the scanners never substitute for one.
 *
 * v2 (user decision 2026-10-22) adds `references`: reference evidence (stage11-references.ts) read from the bound files after the
 * analysis inventory, reported by Gate A (referenceCoverage). v1 had no such field; a v1 review is never read as v2.
 *
 * Fail closed: a tool that is not approved, not identical to its catalog binary, without a current database, or whose run did not
 * complete with valid output is NOT_PERFORMED / INCONCLUSIVE / ERROR, never clean. Repository files that would silently change a
 * scanner's rules (.trivyignore, trivy.yaml, osv-scanner.toml, .gitleaksignore, gitleaks:allow) are neutralised by flags; a root
 * .gitleaks.toml is overridden by the CDAS-pinned config (--config, recorded as an observation); where the pinned scanner offers no
 * such control (inline `zizmor: ignore[...]` comments) the run is INCONCLUSIVE, naming the file, line and comment. READY_FOR_REVIEW is never release authorization: the Stage 14 human gate stays mandatory.
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join, posix } from "node:path";
import { defaultLogger, errorText, hashJson, nativeBuildOutput, type Clock, logSwallowed } from "@cdas/core";
import { dotnetBuildOutput } from "@cdas/store";
import {
  CDAS_UNIFIED_SCANNER_IMAGE,
  DEFAULT_SANDBOX,
  OFFICIAL_SCANNER_MANIFESTS,
  OSV_DB_ECOSYSTEMS,
  WorkspaceError,
  createWorkspace,
  dependencyCheckScanArgv,
  loadDeterminations as realLoadDeterminations,
  prepareScannerDb as realPrepareScannerDb,
  probeSandbox as realProbeSandbox,
  requireVerifiedScannerImage,
  runInSandbox as realRunInSandbox,
  scannerAdvisorySubjects,
  scannerDbScanConfig,
  verifyAdvisoriesAndToolchain as realVerifyAdvisories,
  verifyScannerIdentity as realVerifyIdentity,
  type AdvisoryCheckResult,
  type AdvisoryTransport,
  type BoundFile,
  type DeterminationLoad,
  type ProbeResult,
  type SandboxConfig,
  type SandboxMount,
  type SandboxResult,
  type SandboxRunSpec,
  type ScannerDbOptions,
  type ScannerDbResult,
  type ScannerDbTool,
  type ScannerIdentityOptions,
  type ScannerIdentityResult,
  type ScannerProvisioningManifest,
} from "@cdas/runner";
import { NATIVE_SUPPLY_CANDIDATE_CONFIGS } from "./native-supply-chain.js";
import { assessDependencyEvidence, withParseEvidence, type LockCoverage, type NoDeclarationRecord } from "./lock-coverage.js";
import { GITLEAKS_PINNED_CONFIG, gitleaksPinnedConfigPath, prepareGitleaksConfig } from "./gitleaks-pinned-config.js";
import type { ZizmorAlert } from "./ci-zizmor.js";
import { parseDepCheckOutput } from "./supply-depcheck.js";
import { parseGitleaksOutput, type NormalizedGitleaksFinding } from "./supply-gitleaks.js";
import { OSV_OFFLINE_SCAN_ARGS, osvCoverage, parseOsvOutput } from "./supply-osv.js";
import { parseTrivyOutput } from "./supply-trivy.js";
import { reconcileDependencyRecords, redactSecretValue, type NormalizedDependencyRecord } from "./stage11-dependency-record.js";
import { collectReferenceEvidence, type ReferenceEvidence } from "./stage11-references.js";
import { evaluateStage11Gates, normalizePolicyConfig, ZIZMOR_API_AUDITS, type Stage11EvaluationContext, type Stage11EvaluationResult, type Stage11PolicyInput, type WorkflowAuditStatus } from "./stage11-gates.js";
import { createScannerExecutionRecord, type AuditableScannerExecutionRecord } from "./scanner-execution-record.js";
import { DEFAULT_INVENTORY_SCOPE, defaultPolicy, REPO_INTEL_TOOL, runReviewSourceAnalyses, type ReviewSourceAnalyses, type RunInventoryOptions } from "@cdas/repo-intel";
import {
  analysisRegistration, assessSourceAnalyses, STAGE11_ANALYSIS_REGISTRY, STAGE11_ANALYSIS_REGISTRY_VERSION, unexaminedSource,
  type AnalysisInventoryEntry, type AnalysisStatus, type UnexaminedSource,
} from "./stage11-analyses.js";

export const STAGE11_REVIEW_SCHEMA = "cdas.stage11_review.v2";

// ---------------------------------------------------------------------------------------------------------------------------------
// Discovery (pure over the bound file list; manifest contents are read only to decide whether a lockfile is required)
// ---------------------------------------------------------------------------------------------------------------------------------

/**
 * Gate A declared files: resolved-dependency files (lockfiles and equivalents) that at least one completed scanner must report having
 * parsed. A file matching none of these is not declared; the evidence for each dependency-declaring project (declaration, lock link,
 * lock parsed, graph) is assessed by lock-coverage.ts.
 */
export const CDAS_DEPENDENCY_FILE_PATTERNS: readonly { ecosystem: string; pattern: RegExp }[] = [
  { ecosystem: "npm", pattern: /^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/ },
  { ecosystem: "NuGet", pattern: /^(packages(\.[^/]+)?\.lock\.json|packages\.config|.+\.deps\.json)$/ },
  { ecosystem: "PyPI", pattern: /^(requirements[^/]*\.txt|Pipfile\.lock|poetry\.lock|pdm\.lock|uv\.lock|pylock(\.[^/]+)?\.toml)$/ },
  { ecosystem: "Go", pattern: /^go\.mod$/ },
  { ecosystem: "Maven", pattern: /^(pom\.xml|gradle\.lockfile|buildscript-gradle\.lockfile)$/ },
  { ecosystem: "crates.io", pattern: /^Cargo\.lock$/ },
  { ecosystem: "RubyGems", pattern: /^Gemfile\.lock$/ },
  { ecosystem: "Packagist", pattern: /^composer\.lock$/ },
];

const WORKFLOW_FILE = /^\.github\/workflows\/[^/]+\.ya?ml$/;
const ZIZMOR_INLINE_IGNORE = /#\s*zizmor:\s*ignore\[[^\]\r\n]*\]?/;

export interface Stage11Discovery {
  declared: { path: string; ecosystem: string }[];
  /** Manifests that declare dependencies but whose lock link is not COVERED (see lockCoverage for the status and reason). */
  missingLockfiles: string[];
  /** Per dependency-declaring project: declaration, lock link (COVERED / MISSING / UNSUPPORTED / AMBIGUOUS / MALFORMED), graph;
   *  lock-parse evidence is PENDING here and attached in the review's dependency_evidence. */
  lockCoverage: LockCoverage[];
  /** Manifests that declare no dependencies requiring resolution, with the limits of CDAS's reading of their format. */
  noDeclarations: NoDeclarationRecord[];
  workflows: string[];
  nativeConfigs: string[];
  /** Repository files that would replace a scanner's rules and that CDAS cannot neutralise with a flag. */
  unneutralisedScannerConfig: { tool: "gitleaks" | "zizmor"; file: string; sha256: string; reason: string; suppressions: { line: number; comment: string }[] }[];
  /** Repository scanner configuration CDAS overrides with its own pinned configuration: recorded as an observation, never used. */
  overriddenScannerConfig: { tool: "gitleaks"; file: string; sha256: string; effect: string }[];
  /** Files left out of the scan workspace (dependency trees are assessed through their lockfiles). */
  excluded: string[];
}

const base = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
const sha256 = (b: Buffer | string): string => createHash("sha256").update(b).digest("hex");

/** Read a bound file; null (with the reason) when it no longer matches its bound digest. */
function readBound(root: string, f: BoundFile): { text: string } | { problem: string } {
  let buf: Buffer;
  try { buf = readFileSync(join(root, ...f.path.split("/"))); } catch (e) { logSwallowed("stage11_review.read_bound_failed", e);  return { problem: `${f.path}: could not be read (${(e as Error).message})` }; }
  if (sha256(buf) !== f.sha256) return { problem: `${f.path}: changed after it was bound (digest mismatch); its dependencies cannot be assessed` };
  return { text: buf.toString("utf8") };
}

export function discoverStage11(root: string, files: readonly BoundFile[]): Stage11Discovery {
  const excluded = files.filter((f) => f.path.split("/").includes("node_modules")).map((f) => f.path);
  const scanned = files.filter((f) => !f.path.split("/").includes("node_modules"));
  const declared: Stage11Discovery["declared"] = [];
  for (const f of scanned) {
    const hit = CDAS_DEPENDENCY_FILE_PATTERNS.find((p) => p.pattern.test(base(f.path)));
    if (hit !== undefined) declared.push({ path: f.path, ecosystem: hit.ecosystem });
  }
  // Coverage from lockfile and workspace semantics (lock-coverage.ts); only COVERED is complete.
  const byPath = new Map(scanned.map((f) => [f.path, f]));
  const { coverage: lockCoverage, noDeclarations } = assessDependencyEvidence(scanned.map((f) => f.path), (p) => readBound(root, byPath.get(p)!));
  const missingLockfiles = lockCoverage.filter((c) => c.status !== "COVERED").map((c) => c.manifest);
  const workflows = scanned.filter((f) => WORKFLOW_FILE.test(f.path)).map((f) => f.path);
  const nativeConfigs = scanned.filter((f) => (NATIVE_SUPPLY_CANDIDATE_CONFIGS as readonly string[]).includes(base(f.path))).map((f) => f.path);
  const unneutralisedScannerConfig: Stage11Discovery["unneutralisedScannerConfig"] = [];
  const overriddenScannerConfig: Stage11Discovery["overriddenScannerConfig"] = [];
  const gl = scanned.find((f) => f.path === ".gitleaks.toml");
  if (gl !== undefined)
    overriddenScannerConfig.push({ tool: "gitleaks", file: ".gitleaks.toml", sha256: gl.sha256,
      effect: `not used: gitleaks runs with --config ${GITLEAKS_PINNED_CONFIG.containerPath} (${GITLEAKS_PINNED_CONFIG.ruleset}, sha256 ${GITLEAKS_PINNED_CONFIG.sha256})` });
  for (const w of workflows) {
    const f = scanned.find((x) => x.path === w)!;
    const read = readBound(root, f);
    if ("problem" in read) { unneutralisedScannerConfig.push({ tool: "zizmor", file: w, sha256: f.sha256, suppressions: [], reason: read.problem }); continue; }
    // Recorded, never stripped: rewriting the copy would shift line numbers and create a second, unvalidated version of the source.
    const suppressions = read.text.split(/\r?\n/).flatMap((l, i) => { const m = ZIZMOR_INLINE_IGNORE.exec(l); return m === null ? [] : [{ line: i + 1, comment: m[0] }]; });
    if (suppressions.length)
      unneutralisedScannerConfig.push({ tool: "zizmor", file: w, sha256: f.sha256, suppressions,
        reason: "contains `# zizmor: ignore[...]`, which drops findings from zizmor 0.9.2's output with no flag to disable it" });
  }
  return { declared, missingLockfiles, lockCoverage, noDeclarations, workflows, nativeConfigs, unneutralisedScannerConfig, overriddenScannerConfig, excluded };
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Scanner runs
// ---------------------------------------------------------------------------------------------------------------------------------

export type Stage11Tool = "gitleaks" | "trivy" | "osv_scanner" | "dependency_check" | "zizmor";
const DB_TOOL: Partial<Record<Stage11Tool, ScannerDbTool>> = { trivy: "trivy", osv_scanner: "osv-scanner", dependency_check: "dependency-check" };
const VULN_TOOLS: readonly Stage11Tool[] = ["trivy", "osv_scanner", "dependency_check"];

/** Container limits per tool (recorded as evidence in every run). */
export const STAGE11_TOOL_LIMITS: Record<Stage11Tool, { memory_mb: number; cpus: number; pids: number; tmpfs_mb: number; timeoutMs: number }> = {
  gitleaks: { memory_mb: 1024, cpus: 2, pids: 256, tmpfs_mb: 64, timeoutMs: 600_000 },
  trivy: { memory_mb: 2048, cpus: 2, pids: 256, tmpfs_mb: 256, timeoutMs: 900_000 },
  osv_scanner: { memory_mb: 2048, cpus: 2, pids: 256, tmpfs_mb: 256, timeoutMs: 900_000 },
  dependency_check: { memory_mb: 4096, cpus: 2, pids: 512, tmpfs_mb: 512, timeoutMs: 1_800_000 },
  zizmor: { memory_mb: 512, cpus: 1, pids: 128, tmpfs_mb: 64, timeoutMs: 300_000 },
};
const MAX_OUTPUT_BYTES = 64 * 1024 * 1024;

/** Exit codes this review treats as "the scan completed" (anything else is ERROR). gitleaks reports leaks with 3 (set below). */
export const COMPLETED_EXIT: Record<Stage11Tool, readonly number[]> = { gitleaks: [0, 3], trivy: [0], osv_scanner: [0, 1, 128], dependency_check: [0], zizmor: [0] };

/** The argv for each scan. Repository-supplied scanner configuration is disabled wherever the pinned scanner allows it. */
export function stage11ScanArgv(tool: Stage11Tool): string[] {
  switch (tool) {
    case "gitleaks":
      // --gitleaks-ignore-path /tmp: an empty tmpfs, so /work/.gitleaksignore is not read. --ignore-gitleaks-allow: inline allows ignored.
      // --config: the CDAS-pinned ruleset (gitleaks-pinned-config.ts), so <target>/.gitleaks.toml is never loaded.
      return ["gitleaks", "dir", "/work", "--config", GITLEAKS_PINNED_CONFIG.containerPath, "--no-banner", "--redact", "--exit-code", "3", "--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/tmp",
        "--report-format", "json", "--report-path", "/dev/stdout", "--log-level", "error"];
    case "trivy":
      // --config "" / --ignorefile "": trivy.yaml and .trivyignore in the reviewed tree are not loaded.
      return ["trivy", "fs", "--format", "json", "--scanners", "vuln", "--list-all-pkgs", "--config", "", "--ignorefile", "", "--exit-code", "0",
        "--quiet", "--skip-version-check", "--disable-telemetry", ...scannerDbScanConfig("trivy").args, "/work"];
    case "osv_scanner":
      // --config /dev/null overrides every osv-scanner.toml (ignored vulnerabilities) in the tree; --no-ignore: .gitignore cannot hide lockfiles;
      // --no-call-analysis=all: no vulnerability is dropped as "unreachable".
      return ["osv-scanner", ...OSV_OFFLINE_SCAN_ARGS, "--config", "/dev/null", "--no-ignore", "--no-call-analysis=all", "-r", "/work"];
    case "dependency_check":
      return dependencyCheckScanArgv(["/work"]);
    case "zizmor":
      // --no-config: zizmor.yml in the tree is not loaded. Inline ignore comments cannot be disabled (see discovery).
      return ["zizmor", "--offline", "--no-config", "--no-exit-codes", "--format", "json", "--persona", "regular", "/work"];
  }
}

export type RunOutcome = "PASS" | "FINDINGS" | "NOT_PERFORMED" | "INCONCLUSIVE" | "ERROR" | "NOT_APPLICABLE";

export interface Stage11ToolRun {
  tool: Stage11Tool;
  toolId: string;
  pinnedVersion: string;
  outcome: RunOutcome;
  reasonCode: string | null;
  reasons: string[];
  limitations: string[];
  /** Workspace-relative source files the scanner reports having parsed (Gate A). */
  parsedSources: string[];
  database: ScannerDbResult["record"] | null;
  sandbox: SandboxResult["evidence"] | null;
  exitCode: number | null;
  outputSha256: string | null;
  record: AuditableScannerExecutionRecord | null;
  /** The effective ruleset a rule-driven scanner ran with (gitleaks: the CDAS-pinned config), or null. */
  ruleset: { name: string; sha256: string } | null;
  /**
   * osv-scanner only, when its validated output covered some ecosystems but not others (INCONCLUSIVE, UNSUPPORTED_ECOSYSTEM): the
   * ecosystems analyzed, and those parsed but not analyzed with the reason. Its findings from the analyzed ecosystems are retained.
   */
  ecosystemCoverage?: {
    analyzed: Array<{ ecosystem: string; packages: number }>;
    not_analyzed: Array<{ ecosystem: string; packages: number; sources: string[]; reason: string }>;
  } | undefined;
}

/** Strip the container mount prefix and any dependency-check package suffix ("?name:version"). */
const relSource = (p: string): string => {
  const noQuery = p.split("?")[0]!;
  const n = posix.normalize(noQuery.replace(/\\/g, "/"));
  return n.startsWith("/work/") ? n.slice(6) : n.replace(/^\.\//, "");
};

function jsonOf(stdout: string): { ok: true; value: unknown } | { ok: false; reason: string } {
  const t = stdout.trim();
  if (t === "") return { ok: false, reason: "the scanner wrote no output" };
  try { return { ok: true, value: JSON.parse(t) }; } catch (e) { logSwallowed("stage11_review.json_of_failed", e, {}, "INFO");  return { ok: false, reason: `output is not JSON: ${(e as Error).message}` }; }
}

/** dependency-check's own record of its NVD data (scanInfo.dataSource). Field names are to be confirmed on a full database. */
export function depCheckNvdTimestamps(report: unknown, now: Date, maxAgeHours = 24): string[] {
  const problems: string[] = [];
  const si = (report as { scanInfo?: { dataSource?: unknown } } | null)?.scanInfo;
  const ds = Array.isArray(si?.dataSource) ? (si.dataSource as unknown[]) : null;
  if (ds === null) return ["the report has no scanInfo.dataSource, so the NVD data it used cannot be shown to be complete and current"];
  const entry = (re: RegExp): { name: string; at: Date } | null => {
    for (const d of ds) {
      const o = d as { name?: unknown; timestamp?: unknown };
      if (typeof o.name === "string" && re.test(o.name) && typeof o.timestamp === "string") {
        const at = new Date(o.timestamp);
        if (!Number.isNaN(at.getTime())) return { name: o.name, at };
      }
    }
    return null;
  };
  const checked = entry(/NVD.*Last Checked/i);
  const modified = entry(/NVD.*Last Modified/i);
  if (checked === null) problems.push("the report records no NVD 'Last Checked' timestamp (a partial or never-completed NVD download)");
  if (modified === null) problems.push("the report records no NVD 'Last Modified' timestamp (a partial or never-completed NVD download)");
  for (const e of [checked, modified]) {
    if (e === null) continue;
    if (e.at.getTime() > now.getTime() + 5 * 60_000) problems.push(`${e.name} ${e.at.toISOString()} is in the future`);
  }
  if (checked !== null && now.getTime() - checked.at.getTime() > maxAgeHours * 3_600_000)
    problems.push(`${checked.name} ${checked.at.toISOString()} is older than ${maxAgeHours}h`);
  return problems;
}

/** zizmor 0.9.2 JSON (ident, determinations.severity, locations[].symbolic.key.Local.path, concrete.location.start_point.row). */
export function zizmorAlertsFromOutput(value: unknown): { alerts: ZizmorAlert[]; problems: string[]; rawPaths: string[] } {
  if (!Array.isArray(value)) return { alerts: [], problems: ["zizmor output is not a JSON array of findings"], rawPaths: [] };
  const alerts: ZizmorAlert[] = [];
  const problems: string[] = [];
  // The paths exactly as zizmor reported them, for the provenance check (alerts carry them workspace-relative).
  const rawPaths: string[] = [];
  value.forEach((raw, i) => {
    const f = raw as { ident?: unknown; desc?: unknown; determinations?: { severity?: unknown }; locations?: unknown; ignored?: unknown };
    if (typeof f?.ident !== "string" || typeof f.determinations?.severity !== "string" || !Array.isArray(f.locations)) {
      problems.push(`zizmor finding ${i} lacks ident, determinations.severity or locations`);
      return;
    }
    const loc = f.locations[0] as { symbolic?: { key?: { Local?: { path?: unknown } } }; concrete?: { location?: { start_point?: { row?: unknown } } } } | undefined;
    const path = loc?.symbolic?.key?.Local?.path;
    const row = loc?.concrete?.location?.start_point?.row;
    const alert: ZizmorAlert = { rule: f.ident, desc: typeof f.desc === "string" ? f.desc : f.ident, severity: f.determinations.severity.toUpperCase() };
    if (typeof path === "string") {
      rawPaths.push(path);
      alert.location = typeof row === "number" ? { path: relSource(path), line: row + 1 } : { path: relSource(path) };
    }
    alerts.push(alert);
  });
  return { alerts, problems, rawPaths };
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Scorecard: local checks only, explicit allowlist
// ---------------------------------------------------------------------------------------------------------------------------------

/**
 * Scorecard checks verified to work with `--local` and `--network none`. EMPTY: none has been verified yet (user decision 2026-10-21:
 * never infer offline compatibility from a check's name). Each verified check is added here with its evidence.
 */
export const SCORECARD_OFFLINE_VERIFIED_CHECKS: readonly { check: string; evidence: string }[] = [];
export const SCORECARD_ALL_CHECKS = ["Binary-Artifacts", "Branch-Protection", "CI-Tests", "CII-Best-Practices", "Code-Review", "Contributors", "Dangerous-Workflow",
  "Dependency-Update-Tool", "Fuzzing", "License", "Maintained", "Packaging", "Pinned-Dependencies", "SAST", "Security-Policy", "Signed-Releases", "Token-Permissions",
  "Vulnerabilities"] as const;

export interface ScorecardCheckStatus { check: string; status: "PASSED" | "FAILED" | "NOT_PERFORMED"; reason: string; missingEvidence: string[] }
export interface Stage11Scorecard {
  /** Observation only unless policy sets minScorecardScore with defined coverage; this review computes no score. */
  mode: "OBSERVATION_ONLY";
  catalog: "VERIFIED" | "BLOCKED_CATALOG_UNVERIFIED";
  checks: ScorecardCheckStatus[];
  score: null;
  scoreReason: string;
}

function scorecardStatus(m: ScannerProvisioningManifest): Stage11Scorecard {
  const cat = requireVerifiedScannerImage(m);
  const allowed = new Set(SCORECARD_OFFLINE_VERIFIED_CHECKS.map((c) => c.check));
  const checks = SCORECARD_ALL_CHECKS.map((check): ScorecardCheckStatus => {
    if (!cat.ok) return { check, status: "NOT_PERFORMED", reason: `BLOCKED_CATALOG_UNVERIFIED: ${cat.reason}`, missingEvidence: ["verified scorecard binary and provenance"] };
    if (!allowed.has(check)) return { check, status: "NOT_PERFORMED", reason: "not verified to work with --local and --network none", missingEvidence: ["an offline verification run of this check"] };
    return { check, status: "NOT_PERFORMED", reason: "local scorecard execution is not implemented yet", missingEvidence: ["scorecard --local run"] };
  });
  return { mode: "OBSERVATION_ONLY", catalog: cat.ok ? "VERIFIED" : "BLOCKED_CATALOG_UNVERIFIED", checks, score: null,
    scoreReason: "no score is calculated: no policy defines how unperformed checks affect it" };
}

// ---------------------------------------------------------------------------------------------------------------------------------
// The review
// ---------------------------------------------------------------------------------------------------------------------------------

export interface Stage11ReviewDeps {
  probeSandbox(config: SandboxConfig): Promise<ProbeResult>;
  verifyScannerIdentity(opts: ScannerIdentityOptions): Promise<ScannerIdentityResult>;
  prepareScannerDb(tool: ScannerDbTool, opts: ScannerDbOptions): Promise<ScannerDbResult>;
  runInSandbox(spec: SandboxRunSpec): Promise<SandboxResult>;
  loadDeterminations(opts: { clock: Clock }): DeterminationLoad;
  verifyAdvisories(opts: { cacheRoot: string; clock: Clock; offline: boolean; determinations: DeterminationLoad; transport?: AdvisoryTransport | undefined },
    manifests: Record<string, ScannerProvisioningManifest>): Promise<AdvisoryCheckResult>;
  /** The in-process source analyses, all on one inventory binding (throws only when the inventory itself fails). */
  runSourceAnalyses(root: string, opts: RunInventoryOptions): Promise<ReviewSourceAnalyses>;
}

export const realStage11Deps: Stage11ReviewDeps = {
  probeSandbox: (c) => realProbeSandbox(c),
  verifyScannerIdentity: (o) => realVerifyIdentity(o),
  prepareScannerDb: (t, o) => realPrepareScannerDb(t, o),
  runInSandbox: (s) => realRunInSandbox(s),
  loadDeterminations: (o) => realLoadDeterminations({ clock: o.clock }),
  verifyAdvisories: (o, manifests) => realVerifyAdvisories(scannerAdvisorySubjects(manifests), o),
  runSourceAnalyses: (root, o) => runReviewSourceAnalyses(root, o),
};

export interface Stage11ReviewOptions {
  root: string;
  /** The reviewed tree: every FILE of the source manifest with its SHA-256. */
  files: readonly BoundFile[];
  /** Source digest the review is bound to (detectSourceModeAndDigest), and how to recompute it after the scans. */
  sourceDigest: string;
  currentSourceDigest(): string;
  /** Absolute CDAS scratch directory (workspaces); never inside the reviewed tree. */
  scratchParent: string;
  /** Fresh per-review working directory for scanner databases; never reuse it across reviews. */
  cacheRoot: string;
  clock: Clock;
  policy?: Stage11PolicyInput | undefined;
  /** Never contact the network. With no cross-review response/database cache, network-dependent vulnerability checks are unavailable. */
  offline?: boolean | undefined;
  image?: string | undefined;
  manifests?: Record<string, ScannerProvisioningManifest> | undefined;
  advisoryTransport?: AdvisoryTransport | undefined;
  dockerBin?: string | undefined;
  /** The CDAS-pinned gitleaks config (default: gitleaksPinnedConfigPath()); verified by hash before every scan. */
  gitleaksConfigFile?: string | undefined;
  /** Scope and policy of the source inventory (default: DEFAULT_INVENTORY_SCOPE with the built-in CDAS policy). */
  inventoryOptions?: RunInventoryOptions | undefined;
  deps?: Partial<Stage11ReviewDeps> | undefined;
  /**
   * Lockfiles CDAS generated for this tree during cdas_build (path -> content), never written into the repository. They are added to
   * the scan copy where the project has none, so the scanners read the versions the project's own restore resolved.
   */
  generatedLocks?: Readonly<Record<string, string>> | undefined;
}

export interface Stage11ScannerFindings {
  secrets: Array<{ rule_id: string; file: string; line: number; status: "CONFIRMED_SECRET" | "CANDIDATE_SECRET" }>;
  /** source: the bound file the finding's package was read from (scanner evidence), or null when the scanner did not name one. */
  vulnerabilities: Array<{ ecosystem: string; package: string; version: string | null; id: string; severity: string; source_tool: string; source: string | null; fixed_version?: string | null }>;
  workflow_alerts: Array<{ rule: string; path: string | null; line: number | null; severity: string | null }>;
}

export interface Stage11Review {
  schema: typeof STAGE11_REVIEW_SCHEMA;
  source_digest: string;
  source_unchanged: boolean;
  image: string;
  started_at: string;
  completed_at: string;
  discovery: Stage11Discovery;
  /** Per project: declaration, lock link, lock parsed (by which completed scanners), graph. */
  dependency_evidence: LockCoverage[];
  /**
   * v2: every reference CDAS's reference discovery reads (submodules, project references, git / URL / path dependencies, CMake
   * downloads), each with its snapshot, verification and analysis status and gap codes, plus declarations it did not read (notes).
   * Full records stay here; the receipt carries only the gap list.
   */
  references: ReferenceEvidence;
  containment: { status: "AVAILABLE" | "UNAVAILABLE"; reasons: string[] };
  identity: ScannerIdentityResult | null;
  runs: Stage11ToolRun[];
  scorecard: Stage11Scorecard;
  advisory: AdvisoryCheckResult;
  /** Every registered analysis (STAGE11_ANALYSIS_REGISTRY) with its outcome in this review, including the ones that did not run. */
  analysis_registry_version: typeof STAGE11_ANALYSIS_REGISTRY_VERSION;
  analyses: AnalysisInventoryEntry[];
  /** Recognized code no registered analysis examines. */
  unexamined_source: UnexaminedSource[];
  /** Validated findings of the scanners that completed (secret values never included: rule, file and line only). */
  findings: Stage11ScannerFindings;
  evaluation: Stage11EvaluationResult;
  /** hashJson of every field above. */
  review_sha256: string;
}

const CATALOG_KEY: Record<Stage11Tool, string> = { gitleaks: "gitleaks", trivy: "trivy", osv_scanner: "osv_scanner", dependency_check: "dependency_check", zizmor: "zizmor" };

export async function runStage11Review(opts: Stage11ReviewOptions): Promise<Stage11Review> {
  const deps: Stage11ReviewDeps = { ...realStage11Deps, ...opts.deps };
  const manifests = opts.manifests ?? OFFICIAL_SCANNER_MANIFESTS;
  const image = opts.image ?? CDAS_UNIFIED_SCANNER_IMAGE;
  const clock = opts.clock;
  const startedAt = clock.nowIso();
  const policy = normalizePolicyConfig(opts.policy);
  const policyHash = policy.config?.policyHash ?? "0".repeat(64);
  const discovery = discoverStage11(opts.root, opts.files);
  const boundPaths: ReadonlySet<string> = new Set(opts.files.map((f) => f.path));

  // 0. Source analyses: in-process, no Docker, on one inventory binding that is checked against the review's bound tree.
  let sourceRaw: ReviewSourceAnalyses | { error: string };
  try {
    sourceRaw = await deps.runSourceAnalyses(opts.root, opts.inventoryOptions ?? { scope: { ...DEFAULT_INVENTORY_SCOPE, tools: [REPO_INTEL_TOOL] }, policy: defaultPolicy() });
  } catch (e) { logSwallowed("stage11_review.run_stage11_review_failed", e);
    sourceRaw = { error: e instanceof Error ? `${e.name}: ${e.message}` : String(e) };
  }
  const sourceAnalyses = assessSourceAnalyses(sourceRaw, opts.files);
  const unexamined = unexaminedSource(sourceRaw);

  const tools: Stage11Tool[] = ["gitleaks", "trivy", "osv_scanner", "dependency_check", "zizmor"];
  const runs = new Map<Stage11Tool, Stage11ToolRun>();
  const mk = (tool: Stage11Tool, outcome: RunOutcome, reasonCode: string | null, reasons: string[]): Stage11ToolRun => {
    const m = manifests[CATALOG_KEY[tool]];
    return { tool, toolId: m?.toolId ?? CATALOG_KEY[tool], pinnedVersion: m?.pinnedVersion ?? "unknown", outcome, reasonCode, reasons, limitations: [], parsedSources: [], database: null, sandbox: null,
      exitCode: null, outputSha256: null, record: null, ruleset: null };
  };

  // 1. Applicability and catalog approval.
  const pending: Stage11Tool[] = [];
  for (const t of tools) {
    const m = manifests[CATALOG_KEY[t]];
    if (t === "zizmor" && discovery.workflows.length === 0) { runs.set(t, mk(t, "NOT_APPLICABLE", "NOT_APPLICABLE_TO_TARGET", ["no GitHub Actions workflows in the reviewed tree"])); continue; }
    if (m === undefined) {
      logSwallowed("stage11_review.fallback_catalog_missing", new Error(`scanner catalog has no entry '${CATALOG_KEY[t]}'`), { tool: t });
      runs.set(t, mk(t, "NOT_PERFORMED", "BLOCKED_CATALOG_UNVERIFIED", [`scanner catalog has no entry '${CATALOG_KEY[t]}'`]));
      continue;
    }
    let cat: ReturnType<typeof requireVerifiedScannerImage>;
    try { cat = requireVerifiedScannerImage(m); }
    catch (e) {
      logSwallowed("stage11_review.fallback_catalog_check_failed", e, { tool: t });
      runs.set(t, mk(t, "NOT_PERFORMED", "BLOCKED_CATALOG_UNVERIFIED", [`scanner catalog check failed: ${errorText(e)}`]));
      continue;
    }
    if (!cat.ok) { runs.set(t, mk(t, "NOT_PERFORMED", cat.status, [cat.reason])); continue; }
    pending.push(t);
  }

  // 2. Containment.
  const sandboxConfig: SandboxConfig = { ...DEFAULT_SANDBOX, image, ...(opts.dockerBin !== undefined ? { dockerBin: opts.dockerBin } : {}) };
  let containment: Stage11Review["containment"] = { status: "AVAILABLE", reasons: [] };
  let identity: ScannerIdentityResult | null = null;
  if (pending.length > 0) {
    let probe: ProbeResult;
    try { probe = await deps.probeSandbox(sandboxConfig); }
    catch (e) {
      logSwallowed("stage11_review.fallback_probe_failed", e, { routes: pending });
      probe = { available: false, image, checks: [], reasons: [`scanner containment probe failed: ${errorText(e)}`] };
    }
    if (!probe.available) {
      containment = { status: "UNAVAILABLE", reasons: probe.reasons };
      for (const t of pending.splice(0)) runs.set(t, mk(t, "NOT_PERFORMED", "CONTAINMENT_UNAVAILABLE", probe.reasons));
    }
  }

  // 3. Binary identity of every approved tool inside the scanner image.
  if (pending.length > 0) {
    try {
      mkdirSync(opts.scratchParent, { recursive: true });
      identity = await deps.verifyScannerIdentity({ config: sandboxConfig, scratchParent: opts.scratchParent, manifests: pending.map((t) => manifests[CATALOG_KEY[t]]!) });
    } catch (e) {
      logSwallowed("stage11_review.fallback_identity_failed", e, { routes: pending });
      for (const t of pending.splice(0)) runs.set(t, mk(t, "NOT_PERFORMED", "BLOCKED_CATALOG_UNVERIFIED", [`scanner identity verification failed: ${errorText(e)}`]));
    }
    if (identity !== null) {
    for (const t of pending.splice(0)) {
      const check = identity.checks.find((c) => c.toolId === manifests[CATALOG_KEY[t]]!.toolId);
      if (check?.ok === true) pending.push(t);
      else runs.set(t, mk(t, "NOT_PERFORMED", "BLOCKED_CATALOG_UNVERIFIED", check?.problems.length ? check.problems : identity.reasons.length ? identity.reasons : ["binary identity not established"]));
    }
    }
  }

  // 4. Vulnerability databases (the updater runs in its own networked container; the scan only mounts the result read-only).
  const mounts = new Map<Stage11Tool, { mount: SandboxMount; record: NonNullable<ScannerDbResult["record"]> }>();
  for (const t of [...pending]) {
    const dbTool = DB_TOOL[t];
    if (dbTool === undefined) continue;
    let db: ScannerDbResult;
    try { db = await deps.prepareScannerDb(dbTool, { cacheRoot: opts.cacheRoot, image, clock, offline: opts.offline === true }); }
    catch (e) {
      logSwallowed("stage11_review.fallback_database_failed", e, { tool: t, database: dbTool });
      pending.splice(pending.indexOf(t), 1);
      runs.set(t, mk(t, "NOT_PERFORMED", "DATABASE_UNAVAILABLE", [`${dbTool} database preparation failed: ${errorText(e)}`]));
      continue;
    }
    if (db.status !== "CURRENT" || db.mount === null || db.record === null) {
      pending.splice(pending.indexOf(t), 1);
      const r = mk(t, "NOT_PERFORMED", db.status === "STALE" ? "DATABASE_STALE" : "DATABASE_UNAVAILABLE", db.reasons.length ? db.reasons : [`${dbTool} database is ${db.status}`]);
      r.database = db.record;
      runs.set(t, r);
    } else mounts.set(t, { mount: db.mount, record: db.record });
  }

  // 5. Offline scans in one workspace copy of the reviewed tree (without dependency trees or earlier .NET build output). A .NET
  // project's resolved versions come from its lockfile or the lock CDAS generated for it; only a project with neither keeps the
  // *.deps.json of an earlier build, which is the one record left of what it resolved (reported as possibly stale).
  const boundSet = new Set(opts.files.map((f) => f.path));
  const injectedLocks = Object.entries(opts.generatedLocks ?? {}).filter(([p]) => !boundSet.has(p)).map(([path, content]) => ({ path, content }));
  const lockDirs = new Set([...boundSet, ...injectedLocks.map((l) => l.path)].filter((p) => posix.basename(p) === "packages.lock.json").map((p) => posix.dirname(p)));
  const projectDirOf = (p: string): string => { const segs = p.split("/"); const i = segs.findIndex((x) => x === "bin" || x === "obj"); return i <= 0 ? "." : segs.slice(0, i).join("/"); };
  const buildOutput = new Set([...dotnetBuildOutput(opts.files.map((f) => f.path)), ...nativeBuildOutput(opts.files.map((f) => f.path))]);
  const staleDepsKept = [...buildOutput].filter((p) => p.endsWith(".deps.json") && !lockDirs.has(projectDirOf(p)));
  const scanFiles = opts.files.filter((f) => !f.path.split("/").includes("node_modules") && (!buildOutput.has(f.path) || staleDepsKept.includes(f.path)));
  if (pending.length > 0) {
    let ws: ReturnType<typeof createWorkspace> | null = null;
    const stagedConfigDirs: string[] = [];
    try {
      ws = createWorkspace({ root: opts.root, files: scanFiles, inject: injectedLocks, parent: opts.scratchParent,
        name: `stage11-${process.pid}-${process.hrtime.bigint().toString(36)}` });
    } catch (e) {
      logSwallowed("stage11_review.fallback_workspace_failed", e, { routes: pending });
      const code = e instanceof WorkspaceError ? "REVISION_MISMATCH" : "PROCESS_ERROR";
      for (const t of pending.splice(0)) runs.set(t, mk(t, "NOT_PERFORMED", code, [`the scan workspace could not be built: ${errorText(e)}`]));
    }
    try {
      for (const t of pending) {
        try {
        const db = mounts.get(t);
        if (t === "gitleaks" || t === "zizmor") {
          const blocked = discovery.unneutralisedScannerConfig.filter((c) => c.tool === t);
          if (blocked.length > 0) {
            runs.set(t, mk(t, "INCONCLUSIVE", "SCANNER_CONFIG_SUPPLIED_BY_REPOSITORY", blocked.flatMap((b) => b.suppressions.length
              ? b.suppressions.map((s) => `${b.file}:${s.line}: ${s.comment} (file sha256 ${b.sha256}): ${b.reason}`)
              : [`${b.file} (sha256 ${b.sha256}): ${b.reason}`])));
            continue;
          }
        }
        let configMount: SandboxMount | null = null;
        let ruleset: Stage11ToolRun["ruleset"] = null;
        if (t === "gitleaks") {
          const cfg = prepareGitleaksConfig({ configFile: opts.gitleaksConfigFile ?? gitleaksPinnedConfigPath(), scratchParent: opts.scratchParent,
            binarySha256: manifests[CATALOG_KEY[t]]!.binary?.sha256 ?? "" });
          if (!cfg.ok) { runs.set(t, mk(t, "NOT_PERFORMED", "SCANNER_CONFIG_UNVERIFIED", [cfg.reason])); continue; }
          configMount = cfg.mount;
          stagedConfigDirs.push(cfg.mount.source);
          ruleset = { name: cfg.ruleset, sha256: cfg.sha256 };
        }
        const lim = STAGE11_TOOL_LIMITS[t];
        const env: Record<string, string> = { HOME: "/tmp", ...(DB_TOOL[t] !== undefined ? scannerDbScanConfig(DB_TOOL[t]).env : {}) };
        const runStart = clock.nowIso();
        let res: SandboxResult;
        try {
          res = await deps.runInSandbox({
            config: { ...sandboxConfig, memory_mb: lim.memory_mb, cpus: lim.cpus, pids: lim.pids, tmpfs_mb: lim.tmpfs_mb },
            workspaceDir: ws!.dir, workspaceManifestSha256: ws!.manifest_sha256, argv: stage11ScanArgv(t), env, timeoutMs: lim.timeoutMs, maxOutputBytes: MAX_OUTPUT_BYTES,
            ...(db !== undefined ? { mounts: [db.mount] } : configMount !== null ? { mounts: [configMount] } : {}),
          });
        } catch (e) {
          logSwallowed("stage11_review.fallback_scanner_failed", e, { tool: t, route: "sandbox-scan" });
          runs.set(t, mk(t, "ERROR", "PROCESS_ERROR", [`${t} scanner route failed: ${errorText(e)}`]));
          continue;
        }
        let run: Stage11ToolRun;
        try { run = interpretRun(t, res, discovery, clock, boundPaths); }
        catch (e) {
          logSwallowed("stage11_review.fallback_result_invalid", e, { tool: t, route: "result-validation" });
          runs.set(t, mk(t, "ERROR", "MALFORMED_OUTPUT", [`${t} scanner output could not be validated: ${errorText(e)}`]));
          continue;
        }
        const m = manifests[CATALOG_KEY[t]]!;
        run.toolId = m.toolId;
        run.pinnedVersion = m.pinnedVersion;
        run.database = db?.record ?? null;
        run.ruleset = ruleset;
        run.record = executionRecord(run, res, { image, sourceDigest: opts.sourceDigest, root: opts.root, policyHash, startedAt: runStart, completedAt: clock.nowIso() });
        runs.set(t, run);
        } catch (e) {
          logSwallowed("stage11_review.fallback_route_failed", e, { tool: t, route: "scanner" });
          runs.set(t, mk(t, "ERROR", "PROCESS_ERROR", [`${t} scanner route failed before a validated result: ${errorText(e)}`]));
        }
      }
    } finally {
      try { ws?.destroy(); }
      catch (e) {
        logSwallowed("stage11_review.fallback_workspace_cleanup_failed", e, { routes: [...runs.keys()] }, "ERROR");
        for (const t of tools) {
          const run = runs.get(t);
          if (run && run.record) {
            run.limitations.push(`scanner workspace cleanup failed: ${errorText(e)}`);
            if (run.record.containment) run.record.containment.verifiedCleanup = false;
          }
        }
      }
      for (const d of stagedConfigDirs) {
        try {
          rmSync(d, { recursive: true, force: true });
          if (existsSync(d)) throw new Error("staged config directory still exists after removal");
        } catch (e) {
          logSwallowed("stage11_review.gitleaks_config_cleanup_failed", e, { scratch_path: d }, "ERROR");
          const run = runs.get("gitleaks");
          if (run) {
            run.limitations.push(`pinned Gitleaks config scratch cleanup could not be verified at ${d}: ${(e as Error).message}`);
            if (run.record) run.record.containment.verifiedCleanup = false;
          }
        }
      }
    }
  }

  // 6. Records for runs that did not execute.
  for (const r of runs.values())
    if (r.record === null && r.outcome !== "NOT_APPLICABLE")
      r.record = executionRecord(r, null, { image: null, sourceDigest: opts.sourceDigest, root: opts.root, policyHash, startedAt, completedAt: clock.nowIso() });

  // 7. Advisory verification of the toolchain, with reviewed NOT_AFFECTED determinations.
  let advisory: AdvisoryCheckResult;
  try {
    const determinations = deps.loadDeterminations({ clock });
    advisory = await deps.verifyAdvisories({ cacheRoot: opts.cacheRoot, clock, offline: opts.offline === true, determinations, transport: opts.advisoryTransport }, manifests);
  } catch (e) {
    logSwallowed("stage11_review.fallback_advisory_failed", e, { route: "toolchain-advisory-verification" });
    const reason = `toolchain advisory verification failed: ${errorText(e)}`;
    const emptyTier = { status: "UNAVAILABLE" as const, oldestDataAt: null, dataDigest: hashJson([]), responses: [] };
    advisory = { schema: "cdas.advisory_check.v1", checkedAt: clock.nowIso(), maxAgeHours: 24, blockingThreshold: "HIGH", hosts: [],
      tier1_frontline_provider: { ...emptyTier, source: "OSV" }, tier2_secondary_nist: { ...emptyTier, source: "NIST_NVD" },
      subjects: [], findings: [], determinations: { applied: [], rejected: [] }, summary: "INCONCLUSIVE", reasons: [reason], receiptHash: hashJson({ status: "INCONCLUSIVE", reason }) };
  }

  // 8. Gates.
  const ordered = tools.map((t) => runs.get(t)!);
  const completed = (t: Stage11Tool): boolean => { const o = runs.get(t)?.outcome; return o === "PASS" || o === "FINDINGS"; };
  const why = (t: Stage11Tool): string => { const r = runs.get(t)!; return `${r.outcome}${r.reasonCode !== null ? ` ${r.reasonCode}` : ""}${r.reasons.length ? `: ${r.reasons.slice(0, 3).join("; ")}` : ""}`; };
  const parsed = new Set(ordered.filter((r) => r.outcome === "PASS" || r.outcome === "FINDINGS").flatMap((r) => r.parsedSources));
  // Per project: which completed scanners parsed the file it takes resolved versions from (kept apart from the lock link and graph).
  const dependencyEvidence = withParseEvidence(discovery.lockCoverage,
    new Map(ordered.filter((r) => r.outcome === "PASS" || r.outcome === "FINDINGS").map((r) => [r.tool, r.parsedSources])));
  const records: NormalizedDependencyRecord[] = [];
  let gitleaksFindings: NormalizedGitleaksFinding[] = [];
  let zizmorAlerts: ZizmorAlert[] = [];
  for (const r of ordered) {
    const extra = extras.get(r);
    if (extra === undefined) continue;
    records.push(...extra.records);
    if (extra.gitleaks) gitleaksFindings = extra.gitleaks;
    if (extra.zizmor) zizmorAlerts = extra.zizmor;
  }
  const trivyRun = runs.get("trivy");
  if (trivyRun && injectedLocks.length) trivyRun.limitations.push(`scanned with lockfiles CDAS generated from the project's own restore (not in the repository): ${injectedLocks.map((l) => l.path).join(", ")}`);
  if (trivyRun && staleDepsKept.length) trivyRun.limitations.push(`no lockfile (own or CDAS-generated) for these projects, so the *.deps.json of an earlier build was scanned; it may be stale: run cdas_build to generate locks. ${staleDepsKept.join(", ")}`);
  const sourceNow = opts.currentSourceDigest();
  const sourceUnchanged = sourceNow === opts.sourceDigest;
  const zizmorRun = runs.get("zizmor")!;
  const scorecard = scorecardStatus(manifests["scorecard"]!);
  // In registry order (deterministic), every registered analysis exactly once.
  const order = new Map(STAGE11_ANALYSIS_REGISTRY.map((r, i) => [r.analysis_id, i]));
  const analyses = [discoveryEntry(discovery), ...sourceAnalyses, ...ordered.map(scannerEntry), scorecardEntry(scorecard), nativeSupplyEntry(discovery)]
    .sort((a, b) => (order.get(a.analysis_id) ?? Infinity) - (order.get(b.analysis_id) ?? Infinity));
  for (const run of ordered) defaultLogger.event("stage11.fallback.scanner", {
    tool: run.tool, outcome: run.outcome, reason_code: run.reasonCode, reasons: run.reasons, limitations: run.limitations,
    exit_code: run.exitCode, parsed_sources: run.parsedSources, output_sha256: run.outputSha256,
    database_tool: run.database?.tool ?? null, database_tree_sha256: run.database?.tree_sha256 ?? null,
    execution_record: run.record ? { image_digest: run.record.imageDigest, target_revision: run.record.targetRevision, containment: run.record.containment } : null,
  }, "DEBUG");
  for (const route of analyses) defaultLogger.event("stage11.fallback.route", {
    route: route.analysis_id, applicability: route.applicability, status: route.status, completed: route.completed,
    reason_code: route.reason_code, summary: route.summary, scope: route.scope, limitations: route.limitations, result_sha256: route.result_sha256,
  }, "DEBUG");
  // Reference evidence over the same bound files (digest-checked reads), with the analysis inventory and dependency evidence above.
  const bound = new Map(opts.files.map((f) => [f.path, f]));
  const references = collectReferenceEvidence(opts.files.map((f) => f.path), (p) => readBound(opts.root, bound.get(p)!),
    { analyses, dependencyEvidence: dependencyEvidence.map((c) => ({ manifest: c.manifest, status: c.status })) });
  const gateContext: Stage11EvaluationContext = {
    policy: opts.policy,
    declaredManifests: discovery.declared.map((d) => d.path),
    inventoriedManifests: [...parsed],
    missingLockfiles: discovery.missingLockfiles,
    lockCoverage: dependencyEvidence,
    noDependencyDeclarations: discovery.noDeclarations,
    referenceEvidence: references,
    gitleaksFindings,
    isGitleaksCompleted: completed("gitleaks"),
    isSecretScanScoped: completed("gitleaks"),
    secretScanReason: why("gitleaks"),
    dependencyRecords: reconcileDependencyRecords(records),
    isVulnerabilityScanCompleted: VULN_TOOLS.every(completed),
    vulnerabilityScanners: VULN_TOOLS.map((t) => ({ tool: t, completed: completed(t), reason: why(t), ...(runs.get(t)!.ecosystemCoverage !== undefined ? { partial: true } : {}) })),
    uncoveredEcosystems: ordered.flatMap((r) => (r.ecosystemCoverage?.not_analyzed ?? []).map((u) => ({ tool: r.tool, ...u }))),
    nativeConfigFiles: discovery.nativeConfigs,
    workflowFilesPresent: discovery.workflows.length > 0,
    workflowFiles: discovery.workflows,
    zizmorAlerts,
    isWorkflowScanCompleted: discovery.workflows.length === 0 || completed("zizmor"),
    workflowScanReason: `${zizmorRun.outcome}: ${zizmorRun.reasons.join("; ")}`,
    workflowAudits: extras.get(zizmorRun)?.audits,
    containmentStatus: containment.status,
    containmentReasons: containment.reasons,
    advisoryCheckResult: advisory,
    analysisInventory: analyses,
    unexaminedSource: unexamined,
    executionRecords: ordered.flatMap((r) => (r.record !== null ? [r.record] : [])),
    mandatoryScannerToolIds: ordered.filter((r) => r.outcome !== "NOT_APPLICABLE").map((r) => r.toolId),
    completedExitCodes: Object.fromEntries(ordered.map((r) => [r.toolId, COMPLETED_EXIT[r.tool]])),
    expectedTargetRevision: opts.sourceDigest,
    expectedImageDigest: image,
    expectedDatabases: Object.fromEntries(ordered.flatMap((r) => (DB_TOOL[r.tool] !== undefined ? [[r.toolId, DB_TOOL[r.tool]!]] : []))),
    // Databases were CURRENT (<24h, digest-verified) when mounted; the source must still be what the review was bound to.
    isEvidenceCurrent: sourceUnchanged,
  };
  const build = (evaluation: Stage11EvaluationResult) => ({
    schema: STAGE11_REVIEW_SCHEMA, source_digest: opts.sourceDigest, source_unchanged: sourceUnchanged, image, started_at: startedAt, completed_at: clock.nowIso(),
    discovery, dependency_evidence: dependencyEvidence, references, containment, identity, runs: ordered, scorecard, advisory,
    analysis_registry_version: STAGE11_ANALYSIS_REGISTRY_VERSION, analyses, unexamined_source: unexamined,
    findings: {
      secrets: gitleaksFindings.map((f) => ({ rule_id: f.ruleId, file: f.file, line: f.startLine, status: f.status })),
      vulnerabilities: reconcileDependencyRecords(records).flatMap((d) => d.vulnerabilities.map((v) => ({
        ecosystem: d.ecosystem, package: d.packageName, version: d.resolvedVersion, id: v.id, severity: v.severity, source_tool: v.sourceTool,
        source: d.evidence?.sourceFile !== undefined ? relSource(d.evidence.sourceFile) : null, fixed_version: v.fixedVersion ?? null }))),
      workflow_alerts: zizmorAlerts.map((a) => ({ rule: a.rule, path: a.location?.path ?? null, line: a.location?.line ?? null, severity: a.severity ?? null })),
    },
    evaluation,
  });
  // Plain JSON (absent optional fields dropped), so the review and its hash are exactly what a receipt or a reader sees.
  let plain = JSON.parse(JSON.stringify(build(evaluateStage11Gates(gateContext)))) as Omit<Stage11Review, "review_sha256">;
  // Redaction happens before serialization (gitleaks --redact, then the parser). This checks the serialized review itself: a raw value
  // found anywhere is an evidence-handling failure (Gate B, EVIDENCE_INTEGRITY), and the value is withheld from the output.
  const raw = [...new Set(ordered.flatMap((r) => extras.get(r)?.rawSecrets ?? []))];
  const exposed = secretExposures(plain, raw);
  if (exposed.length > 0) {
    plain = withheld(JSON.parse(JSON.stringify(build(evaluateStage11Gates({ ...gateContext, secretEvidenceExposures: exposed })))), raw) as typeof plain;
  }
  return { ...plain, review_sha256: computeReviewSha256(plain) };
}

export function computeReviewSha256(review: Omit<Stage11Review, "review_sha256">): string {
  const { started_at: _sa, completed_at: _ca, advisory, runs, ...rest } = review;
  const { checkedAt: _chk, ...advisoryDeterministic } = advisory;
  const runsDeterministic = runs.map((r) => {
    if (!r.record) return r;
    const { targetRepository: _tr, execution, ...recRest } = r.record;
    const { startedAt: _st, completedAt: _ct, durationMs: _dur, ...execDeterministic } = execution;
    return {
      ...r,
      record: {
        ...recRest,
        execution: execDeterministic,
      },
    };
  });
  return hashJson({
    ...rest,
    advisory: advisoryDeterministic,
    runs: runsDeterministic,
  });
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Analysis inventory entries for discovery, the scanners, scorecard and the native supply-chain sensor
// ---------------------------------------------------------------------------------------------------------------------------------

const SCANNER_ANALYSIS: Record<Stage11Tool, string> = {
  gitleaks: "cdas.secrets.gitleaks", trivy: "cdas.vuln.trivy", osv_scanner: "cdas.vuln.osv-scanner", dependency_check: "cdas.vuln.dependency-check", zizmor: "cdas.ci.zizmor",
};
const RUN_STATUS: Record<RunOutcome, AnalysisStatus> = {
  PASS: "PASS", FINDINGS: "FAIL", NOT_PERFORMED: "NOT_PERFORMED", INCONCLUSIVE: "INCONCLUSIVE", ERROR: "NOT_PERFORMED", NOT_APPLICABLE: "NOT_APPLICABLE",
};

function baseEntry(id: string): Omit<AnalysisInventoryEntry, "applicability" | "status" | "completed" | "summary" | "reason_code" | "scope"> {
  const r = analysisRegistration(id);
  if (r === undefined) throw new Error(`analysis '${id}' is not in the Stage 11 analysis registry`);
  return { analysis_id: id, analysis_class: r.analysis_class, source_level: r.source_level, implementation: r.implementation, version: r.version, gate: r.gate,
    limitations: [...r.scope_limitations], result_sha256: null, binding: null, findings: [], findings_total: 0 };
}
const scope = (examined: string[], notExamined: Array<{ unit: string; reason: string }> = []): AnalysisInventoryEntry["scope"] => ({
  examined: examined.length, examined_units: examined.slice(0, 200), not_examined: notExamined.slice(0, 200), inconclusive: [], not_examined_total: notExamined.length,
  truncated: examined.length > 200 || notExamined.length > 200 });

function discoveryEntry(d: Stage11Discovery): AnalysisInventoryEntry {
  const gaps = d.lockCoverage.filter((c) => c.status !== "COVERED");
  return { ...baseEntry("cdas.discovery.stage11"), applicability: "APPLICABLE", status: gaps.length || d.missingLockfiles.length ? "INCONCLUSIVE" : "PASS", completed: true,
    reason_code: null, scope: { ...scope(d.declared.map((x) => x.path)), inconclusive: gaps.map((g) => ({ part: g.manifest, reason: `${g.status}: ${g.reason}`, units: 1 })) },
    summary: `${d.declared.length} lockfile(s), ${d.lockCoverage.length} project manifest(s), ${d.workflows.length} workflow(s), ${d.nativeConfigs.length} native build configuration(s) discovered; ${gaps.length} project(s) without established lock coverage (Gate A)` };
}

function scannerEntry(r: Stage11ToolRun): AnalysisInventoryEntry {
  const completed = r.outcome === "PASS" || r.outcome === "FINDINGS";
  const units = r.tool === "zizmor" ? [] : r.parsedSources;
  const cov = r.ecosystemCoverage;
  if (cov !== undefined) {
    // Validated partial output: its hash references the retained findings; each ecosystem it did not analyze is not examined.
    const findings = (extras.get(r)?.records ?? []).reduce((n, d) => n + d.vulnerabilities.length, 0);
    const list = (xs: Array<{ ecosystem: string; packages: number }>) => xs.map((x) => `${x.ecosystem} (${x.packages} package(s))`).join(", ") || "none";
    return { ...baseEntry(SCANNER_ANALYSIS[r.tool]), applicability: "APPLICABLE", status: RUN_STATUS[r.outcome], completed: false, reason_code: r.reasonCode,
      result_sha256: r.outputSha256,
      scope: scope(units, cov.not_analyzed.map((u) => ({ unit: `ecosystem ${u.ecosystem}`, reason: `${u.reason} (${u.packages} package(s) in ${u.sources.join(", ") || "no named source"})` }))),
      summary: `${r.tool} ${r.outcome}: partial ecosystem coverage; analyzed: ${list(cov.analyzed)}; not analyzed: ${list(cov.not_analyzed)}; ${findings} vulnerability finding(s) from the analyzed ecosystems retained` };
  }
  return { ...baseEntry(SCANNER_ANALYSIS[r.tool]), applicability: r.outcome === "NOT_APPLICABLE" ? "NOT_APPLICABLE" : "APPLICABLE", status: RUN_STATUS[r.outcome], completed,
    reason_code: r.reasonCode, result_sha256: completed ? r.outputSha256 : null, scope: scope(units),
    summary: `${r.tool} ${r.outcome}${r.reasons.length ? `: ${r.reasons.slice(0, 3).join("; ")}` : ""}` };
}

function scorecardEntry(s: Stage11Scorecard): AnalysisInventoryEntry {
  return { ...baseEntry("cdas.ci.scorecard"), applicability: "APPLICABLE", status: "NOT_PERFORMED", completed: false,
    reason_code: s.catalog === "VERIFIED" ? "SCORECARD_NOT_EXECUTED" : "BLOCKED_CATALOG_UNVERIFIED", scope: scope([], s.checks.map((c) => ({ unit: c.check, reason: c.reason }))),
    summary: `OpenSSF Scorecard was not executed: ${s.checks.length} check(s) NOT_PERFORMED (${s.checks[0]?.reason ?? "no checks"}); no posture score` };
}

function nativeSupplyEntry(d: Stage11Discovery): AnalysisInventoryEntry {
  if (d.nativeConfigs.length === 0)
    return { ...baseEntry("cdas.native.supply-chain"), applicability: "NOT_APPLICABLE", status: "NOT_APPLICABLE", completed: false, reason_code: "NOT_APPLICABLE_TO_TARGET",
      scope: scope([]), summary: "No native build configuration in the bound tree" };
  return { ...baseEntry("cdas.native.supply-chain"), applicability: "APPLICABLE", status: "NOT_PERFORMED", completed: false, reason_code: "EXECUTION_NOT_INTEGRATED",
    scope: scope([], d.nativeConfigs.map((unit) => ({ unit, reason: "the native supply-chain sensor is registered but this review does not execute it" }))),
    summary: `${d.nativeConfigs.length} native build configuration(s) not assessed: the native supply-chain sensor is not executed by Stage 11 (Gate D reports native analysis NOT_PERFORMED)` };
}

/**
 * Parsed products of a completed run, kept beside the run (not serialized twice in the review). `rawSecrets` holds the secret values
 * gitleaks reported (normally already "REDACTED" by --redact), only to check that none reaches the serialized review; never serialized.
 */
const extras = new WeakMap<Stage11ToolRun, { records: NormalizedDependencyRecord[]; gitleaks?: NormalizedGitleaksFinding[]; rawSecrets?: string[]; zizmor?: ZizmorAlert[];
  audits?: Omit<WorkflowAuditStatus, "required">[] }>();

/** The field paths of the serialized review whose text contains one of the raw values (never the values themselves). */
export function secretExposures(value: unknown, raw: readonly string[], path = "review"): string[] {
  if (raw.length === 0) return [];
  if (typeof value === "string") return raw.some((v) => value.includes(v)) ? [path] : [];
  if (Array.isArray(value)) return value.flatMap((v, i) => secretExposures(v, raw, `${path}[${i}]`));
  if (value !== null && typeof value === "object") return Object.entries(value).flatMap(([k, v]) => [...(raw.some((r) => k.includes(r)) ? [`${path} (key)`] : []), ...secretExposures(v, raw, `${path}.${k}`)]);
  return [];
}

/** The value with every occurrence of a raw secret replaced by its redaction token. */
function withheld(value: unknown, raw: readonly string[]): unknown {
  const scrub = (t: string): string => raw.reduce((acc, r) => acc.split(r).join(redactSecretValue(r)), t);
  if (typeof value === "string") return scrub(value);
  if (Array.isArray(value)) return value.map((v) => withheld(v, raw));
  if (value !== null && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [scrub(k), withheld(v, raw)]));
  return value;
}

/** Turn one sandbox result into a run outcome. Completed only with an expected exit code and output of the expected shape. */
export function interpretRun(tool: Stage11Tool, res: SandboxResult, discovery: Stage11Discovery, clock: Clock, boundPaths?: ReadonlySet<string>): Stage11ToolRun {
  const run: Stage11ToolRun = {
    tool, toolId: "", pinnedVersion: "", outcome: "ERROR", reasonCode: null, reasons: [], limitations: [], parsedSources: [], database: null,
    sandbox: res.evidence, exitCode: res.exit_code, outputSha256: sha256(res.stdout), record: null, ruleset: null,
  };
  // The run object is mutated and returned (never copied): parsed products are kept beside it in `extras`, keyed by identity.
  const fail = (outcome: RunOutcome, code: string, reasons: string[]): Stage11ToolRun => {
    extras.delete(run);
    return Object.assign(run, { outcome, reasonCode: code, reasons });
  };
  if (res.outcome === "SANDBOX_UNAVAILABLE") return fail("NOT_PERFORMED", "CONTAINMENT_UNAVAILABLE", res.reasons);
  // Output that cannot be validated or safely interpreted (timed out, oversized, malformed, from a run whose cleanup is unverified, or
  // against a stale database) is no usable result: NOT_PERFORMED, with the detailed reason code. INCONCLUSIVE is kept for runs whose
  // validated evidence cannot establish a conclusion for the full scope (repository-supplied scanner config, partial ecosystem coverage).
  if (res.outcome === "TIMEOUT") return fail("NOT_PERFORMED", "TIMEOUT_EXCEEDED", [`${tool} exceeded ${res.evidence.limits.timeout_ms} ms; its partial output is not validated and is not used`]);
  if (res.outcome === "OUTPUT_LIMIT") return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", [`${tool} output exceeded ${res.evidence.limits.max_output_bytes} bytes`]);
  if (res.outcome !== "EXITED" || res.exit_code === null) return fail("ERROR", "PROCESS_ERROR", res.reasons.length ? res.reasons : [`${tool} did not run (${res.outcome})`]);
  if (!res.evidence.cleanup_verified) return fail("NOT_PERFORMED", "CLEANUP_UNVERIFIED", ["the scan container's removal could not be verified; the result is not admissible"]);
  const stderrTail = res.stderr.trim().split(/\r?\n/).slice(-3).join(" | ").slice(0, 400);
  if (!COMPLETED_EXIT[tool].includes(res.exit_code)) return fail("ERROR", "NONZERO_EXIT", [`${tool} exited ${res.exit_code}: ${stderrTail || "no diagnostics"}`]);

  let stdout = res.stdout;
  if (tool === "osv_scanner" && res.exit_code === 128) {
    if (!/No package sources found/.test(res.stderr + res.stdout)) return fail("ERROR", "NONZERO_EXIT", [`osv-scanner exited 128: ${stderrTail || "no diagnostics"}`]);
    // "Nothing to scan" is a completed scan only when discovery also found nothing; otherwise the output is incomplete, not clean.
    const expected = [...discovery.declared.map((d) => d.path), ...discovery.missingLockfiles];
    if (expected.length) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", expected.map((p) => `${p}: declared dependency evidence, but osv-scanner found no package sources`));
    stdout = '{"results":[]}';
    run.limitations.push("osv-scanner found no package sources in the tree");
  }
  const j = jsonOf(stdout);
  if (!j.ok) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", [`${tool}: ${j.reason}`]);
  const v = j.value as Record<string, unknown>;
  let records: NormalizedDependencyRecord[] = [];
  let findings = 0;
  switch (tool) {
    case "gitleaks": {
      if (!Array.isArray(j.value)) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", ["gitleaks report is not a JSON array"]);
      if ((res.exit_code === 3) !== (j.value.length > 0)) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", [`gitleaks exit ${res.exit_code} disagrees with its report of ${j.value.length} finding(s)`]);
      const p = parseGitleaksOutput(stdout);
      if (p.limitations.length) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", p.limitations);
      // Every finding must name a file of the reviewed tree (in the scanned /work mount); otherwise none of the output is used.
      const prov = provenanceFailure(p.findings.flatMap((f) => sourceProblem("gitleaks", "a finding", f.file, boundPaths) ?? []));
      if (prov) return fail("NOT_PERFORMED", prov.code, prov.reasons);
      // The values gitleaks reported, for the exposure check only: "REDACTED" (from --redact) and empty values are not secrets.
      const rawSecrets = (j.value as Array<{ Secret?: unknown }>).flatMap((x) => (typeof x.Secret === "string" && x.Secret !== "" && x.Secret !== "REDACTED" ? [x.Secret] : []));
      extras.set(run, { records: [], gitleaks: p.findings.map((f) => ({ ...f, file: relSource(f.file) })), rawSecrets });
      findings = p.findings.length;
      break;
    }
    case "trivy": {
      if (v === null || typeof v !== "object" || v["SchemaVersion"] !== 2) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", ["trivy report is not SchemaVersion 2"]);
      const results = v["Results"] ?? [];
      if (!Array.isArray(results)) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", ["trivy Results is not an array"]);
      run.parsedSources = results.filter((r) => (r as { Class?: unknown }).Class === "lang-pkgs").map((r) => relSource(String((r as { Target?: unknown }).Target)));
      const p = parseTrivyOutput(stdout);
      if (p.limitations.length) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", p.limitations);
      records = p.records;
      break;
    }
    case "osv_scanner": {
      // The whole report is validated first (structure, and every source a bound file of the scanned /work tree); any problem rejects
      // all of it, findings included: a partial result is retained only from output CDAS can trust.
      const problems = provenanceFailure(osvReportProblems(j.value, boundPaths));
      if (problems) return fail("NOT_PERFORMED", problems.code, problems.reasons);
      const p = parseOsvOutput(stdout);
      if (p.limitations.length) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", p.limitations);
      const cov = osvCoverage(stdout, [], OSV_DB_ECOSYSTEMS);
      run.parsedSources = cov.scannedSources.map(relSource);
      records = p.records;
      if (cov.status !== "COMPLETE") {
        // Valid output with incomplete ecosystem coverage: INCONCLUSIVE, the analyzed ecosystems' findings kept, the others named.
        run.ecosystemCoverage = osvEcosystemCoverage(j.value as OsvReportShape);
        if (records.length) extras.set(run, { records });
        return Object.assign(run, { outcome: "INCONCLUSIVE", reasonCode: "UNSUPPORTED_ECOSYSTEM", reasons: cov.reasons });
      }
      break;
    }
    case "dependency_check": {
      if (v === null || typeof v !== "object" || !Array.isArray(v["dependencies"])) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", ["dependency-check report has no dependencies array"]);
      const nvd = depCheckNvdTimestamps(v, new Date(clock.nowIso()));
      if (nvd.length) return fail("NOT_PERFORMED", "DATABASE_STALE", nvd);
      run.parsedSources = [...new Set((v["dependencies"] as { filePath?: unknown }[]).flatMap((d) => (typeof d.filePath === "string" ? [relSource(d.filePath)] : [])))];
      const p = parseDepCheckOutput(stdout);
      if (p.limitations.length) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", p.limitations);
      records = p.records;
      break;
    }
    case "zizmor": {
      const z = zizmorAlertsFromOutput(j.value);
      if (z.problems.length) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", z.problems);
      const zprov = provenanceFailure(z.rawPaths.flatMap((p) => sourceProblem("zizmor", "a finding", p, boundPaths) ?? []));
      if (zprov) return fail("NOT_PERFORMED", zprov.code, zprov.reasons);
      const done = new Set([...res.stderr.matchAll(/completed (\S+)/g)].map((m) => relSource(m[1]!)));
      const missed = discovery.workflows.filter((w) => !done.has(w));
      if (missed.length) return fail("NOT_PERFORMED", "MALFORMED_OUTPUT", missed.map((w) => `${w}: zizmor did not report auditing this workflow`));
      // The API audits are never performed under --offline, whether or not zizmor says so; any other skipped audit is listed as well.
      const skipped = new Set([...res.stderr.matchAll(/skipping ([\w-]+):/g)].map((m) => m[1]!));
      const audits = [...new Set([...ZIZMOR_API_AUDITS, ...skipped])].sort().map((audit) => (ZIZMOR_API_AUDITS as readonly string[]).includes(audit)
        ? { audit, status: "NOT_PERFORMED" as const, reason: "zizmor ran with --offline; this audit queries GitHub", dependency: "GitHub API access (network and token)" }
        : { audit, status: "NOT_PERFORMED" as const, reason: "zizmor reported skipping this audit" });
      run.limitations.push(...audits.map((a) => `zizmor audit ${a.audit}: NOT_PERFORMED (${a.reason})`));
      extras.set(run, { records: [], zizmor: z.alerts, audits });
      findings = z.alerts.length;
      break;
    }
  }
  if (records.length) extras.set(run, { records });
  findings += records.reduce((n, r) => n + r.vulnerabilities.length, 0);
  return Object.assign(run, { outcome: findings > 0 ? "FINDINGS" : "PASS", reasonCode: null, reasons: [] });
}

/** A problem with scanner output: structurally invalid (MALFORMED_OUTPUT), or naming a source the review did not bind. */
type OutputProblem = { code: "MALFORMED_OUTPUT" | "SCOPE_ESCAPE_REJECTED" | "OUTPUT_SOURCE_MISMATCH"; reason: string };

/**
 * Provenance of a path a scanner reported; null when it names a file of the reviewed tree. A path outside the scanned /work mount
 * is a scope escape (SCOPE_ESCAPE_REJECTED); a path inside /work that is not a bound file of the reviewed tree does not match the
 * reviewed source (OUTPUT_SOURCE_MISMATCH). Neither is malformed output: the report itself may be structurally valid.
 */
function sourceProblem(tool: string, what: string, path: string, boundPaths: ReadonlySet<string> | undefined): OutputProblem | null {
  const n = posix.normalize(path.replace(/\\/g, "/"));
  if (!n.startsWith("/work/")) return { code: "SCOPE_ESCAPE_REJECTED", reason: `${tool} reported ${what} outside /work: ${path}` };
  if (boundPaths !== undefined && !boundPaths.has(relSource(n))) return { code: "OUTPUT_SOURCE_MISMATCH", reason: `${tool} reported ${what} that is not a file of the reviewed tree: ${relSource(n)}` };
  return null;
}

/**
 * One reason code for a rejected report, with every problem kept in the reasons. A scope escape outranks a source mismatch, which
 * outranks a structural problem: the provenance violation is the more serious statement about where the output came from.
 */
function provenanceFailure(problems: readonly OutputProblem[]): { code: OutputProblem["code"]; reasons: string[] } | null {
  if (!problems.length) return null;
  const code = (["SCOPE_ESCAPE_REJECTED", "OUTPUT_SOURCE_MISMATCH", "MALFORMED_OUTPUT"] as const).find((c) => problems.some((p) => p.code === c))!;
  return { code, reasons: problems.map((p) => p.reason) };
}

type OsvReportShape = { results: Array<{ source: { path: string }; packages?: Array<{ package: { name: string; version: string; ecosystem?: unknown } }> }> };

/** Structural and provenance problems of an osv-scanner report; empty when every result names a bound source and well-formed packages. */
function osvReportProblems(value: unknown, boundPaths: ReadonlySet<string> | undefined): OutputProblem[] {
  const malformed = (reason: string): OutputProblem => ({ code: "MALFORMED_OUTPUT", reason });
  const v = value as { results?: unknown } | null;
  if (v === null || typeof v !== "object" || !Array.isArray(v.results)) return [malformed("osv-scanner report has no results array")];
  const out: OutputProblem[] = [];
  const str = (x: unknown): x is string => typeof x === "string" && x !== "";
  v.results.forEach((r: unknown, i) => {
    const res = r as { source?: { path?: unknown }; packages?: unknown } | null;
    const path = res?.source?.path;
    if (!str(path)) { out.push(malformed(`osv-scanner result ${i} names no source path`)); return; }
    const n = posix.normalize(path.replace(/\\/g, "/"));
    const prov = sourceProblem("osv-scanner", "a source", path, boundPaths);
    if (prov) out.push(prov);
    if (res!.packages !== undefined && !Array.isArray(res!.packages)) { out.push(malformed(`osv-scanner result ${i} (${relSource(n)}): packages is not an array`)); return; }
    ((res!.packages ?? []) as unknown[]).forEach((pk, k) => {
      const p = pk as { package?: { name?: unknown; version?: unknown }; vulnerabilities?: unknown } | null;
      if (!str(p?.package?.name) || typeof p?.package?.version !== "string") out.push(malformed(`osv-scanner result ${i} (${relSource(n)}) package ${k}: no package name and version`));
      else if (p.vulnerabilities !== undefined && (!Array.isArray(p.vulnerabilities) || p.vulnerabilities.some((x) => !str((x as { id?: unknown } | null)?.id))))
        out.push(malformed(`osv-scanner result ${i} (${relSource(n)}) package ${p.package.name}: vulnerabilities without an id`));
    });
  });
  return out;
}

/** Which ecosystems the offline scan analyzed (a database was supplied) and which it parsed but could not analyze, per source. */
function osvEcosystemCoverage(report: OsvReportShape): NonNullable<Stage11ToolRun["ecosystemCoverage"]> {
  const count = new Map<string, { packages: number; sources: Set<string> }>();
  for (const r of report.results)
    for (const p of r.packages ?? []) {
      const eco = typeof p.package.ecosystem === "string" && p.package.ecosystem !== "" ? p.package.ecosystem : "(no ecosystem)";
      const c = count.get(eco) ?? { packages: 0, sources: new Set<string>() };
      c.packages++;
      c.sources.add(relSource(r.source.path));
      count.set(eco, c);
    }
  const ecos = [...count.keys()].sort();
  const supplied = (e: string) => (OSV_DB_ECOSYSTEMS as readonly string[]).includes(e);
  return {
    analyzed: ecos.filter(supplied).map((ecosystem) => ({ ecosystem, packages: count.get(ecosystem)!.packages })),
    not_analyzed: ecos.filter((e) => !supplied(e)).map((ecosystem) => ({ ecosystem, packages: count.get(ecosystem)!.packages, sources: [...count.get(ecosystem)!.sources].sort(),
      reason: `no ${ecosystem} vulnerability database was supplied to the offline scan` })),
  };
}

function executionRecord(run: Stage11ToolRun, res: SandboxResult | null, b: { image: string | null; sourceDigest: string; root: string; policyHash: string; startedAt: string; completedAt: string }): AuditableScannerExecutionRecord {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const ex = extras.get(run);
  for (const r of ex?.records ?? [])
    for (const v of r.vulnerabilities) {
      const k = v.severity.toLowerCase();
      if (k === "critical" || k === "high" || k === "medium" || k === "low") counts[k]++;
      else counts.info++;
    }
  for (const a of ex?.zizmor ?? []) {
    const k = (a.severity ?? "").toLowerCase();
    if (k === "high" || k === "medium" || k === "low") counts[k]++;
    else counts.info++;
  }
  counts.high += ex?.gitleaks?.length ?? 0;
  const ran = res !== null && res.outcome !== "SANDBOX_UNAVAILABLE";
  const outcome = run.outcome === "NOT_APPLICABLE" ? "NOT_PERFORMED" : run.outcome;
  return createScannerExecutionRecord({
    toolId: run.toolId, toolName: run.tool, pinnedVersion: run.pinnedVersion, imageDigest: ran ? b.image : null, targetRepository: b.root, targetRevision: b.sourceDigest,
    appliedPolicyHash: b.policyHash,
    ...(run.database !== null ? { databaseIdentity: { dbName: run.database.tool, versionDigest: run.database.tree_sha256, freshnessTimestamp: run.database.downloaded_at, isStale: false } } : {}),
    containment: { runner: "SANDBOX_DOCKER", networkPolicy: "none", readOnlyRootFs: true, verifiedCleanup: res?.evidence.cleanup_verified ?? true },
    execution: {
      startedAt: b.startedAt, completedAt: b.completedAt, durationMs: Math.max(0, Date.parse(b.completedAt) - Date.parse(b.startedAt)), exitCode: res?.exit_code ?? -1,
      // Validated: a completed run, or a partial run whose whole output passed validation (its findings are retained).
      timedOut: res?.outcome === "TIMEOUT", outputValidated: run.outcome === "PASS" || run.outcome === "FINDINGS" || run.ecosystemCoverage !== undefined, outputSha256: run.outputSha256 ?? sha256(""),
    },
    outcome,
    ...(run.reasonCode !== null ? { reasonCode: run.reasonCode } : {}),
    findingsCount: counts,
    normalizedFindingIds: (ex?.records ?? []).map((r) => r.recordId),
    secretsRedactedCount: ex?.gitleaks?.length ?? 0,
    // A scanner that did not complete limits its own analysis; it does not block the review (Gate F).
    gateEffect: outcome === "PASS" ? "NEUTRAL" : "NON_BLOCKING",
  });
}
