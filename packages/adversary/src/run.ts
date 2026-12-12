import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { hashJson, noopLogger, type Logger } from "@cdas/core";
import { createWorkspace, DEFAULT_SANDBOX, discoverDocker, integrityAllowsExecution, NODE_IMAGES, runInSandbox, verifyDependencyIntegrity, WorkspaceError, type DependencyIntegrity, type DockerCli, type ProbeCheck } from "@cdas/runner";
import { containerEnv, nodeModulesClosure, resolveSensorSandbox } from "@cdas/sensors";
import { computeBinding, type ScopeSpec, type SourceBinding } from "@cdas/store";
import { authzRecord } from "./authz.js";
import { webhookRecord, type WebhookRecord } from "./webhook.js";
import { ADVERSARY_CONFIG_PATH, crashIds, DEFAULT_BUDGETS, loadAdversaryConfig, resolveBudgets, webhookHeaders, webhookTolerance, type AdversaryBudgets, type AdversaryConfig, type LoadedAdversaryConfig } from "./config.js";
import { COMPANION_GROUP, DRIVER_PATH, DRIVER_SOURCE, parseDriverOutput, PLAN_PATH, type DriverGroupResult, type DriverStepResult } from "./driver.js";
import { CDAS_TEST_CA, TLS_LEAVES } from "./tlsAssets.js";
import { emptyOwaspRecord, holdCrashFindings, holdReasons, owaspCompanions, summarize, type OwaspScanRecord } from "./owasp.js";
import { buildEndpointProbeGroups, cookieFlagsSteps, corsSteps, finishAttackProbes, PROBE_GROUP_IDS, securityHeadersSteps, sensitivePathsSteps, type AttackProbesRecord, type ProbeEndpoint } from "./probes.js";
import { buildSelfRegistrationGroups, judgeSelfRegistration, type SelfRegistrationOutcome } from "./self-registration.js";
import { buildTokenMintGroups, judgeTokenMint, type TokenMintOutcome } from "./token-mint.js";
import { buildSeedCredentialGroups, judgeSeedCredentialLogin, type SeedCandidate, type SeedLoginOutcome } from "./seed-credential-login.js";
import { casesHash, exploratoryRecord, generateCases, STRATEGIES, wireBodyBytes, type AdversaryStrategy, type GeneratedCases, type PlannedCase, type SkippedMutation, type WireRequest } from "./mutate.js";
import type { ExpectedOutcome } from "@cdas/requirements";
import { loadEnvelopeSet, type EnvelopeSet } from "./envelopes.js";
import { evaluateObservation, loadObservedRequirements, observationSteps, planObservation, type ObservedOutcomes, type ObservePlan, type PlanStep } from "./observe.js";
import { attachCrashEvidence, crossScopeObservation, invariantViolations, judge, judgeRace, stateEqualsObservation, stateHash, type CrashCaseObservation, type OracleOutcome, type RaceRun, type StepObservation } from "./oracle.js";
import { classifyCrash } from "./crash.js";
import { finalizeCoverage, judgeRecovery, probeReading, withRecovery, type RecoveryCoverage, type RecoveryObservation } from "./recovery.js";
import { evaluateConfigFailsafe, type ConfigFailsafeEvaluation } from "./configFailsafe.js";
import { CLASS_NOTES, CRASH_DURING_INTERVAL_MS, CRASH_REPEAT_LIMIT, NO_CASE_REASONS, TEST_CLASSES, UNIMPLEMENTED_CLASSES, VERDICTS, WEBHOOK_FOREIGN_SECRET, WEBHOOK_SKEW_MARGIN_S, type EscalationAxis, type MutationFamily, type TestClass, type Verdict } from "./vocab.js";


export const ADVERSARY_RESULT_SCHEMA = "cdas.adversary_result.v1" as const;
const UNAVAILABLE = "CONTAINMENT_UNAVAILABLE";

export interface AdversaryRunOptions {
  root: string;
  /** Absolute existing directory under the CDAS scratch root (never the system temp). */
  scratchParent: string;
  deny?: readonly string[] | undefined;
  /** Restrict to cases derived from these declared request / sequence ids. */
  request_ids?: readonly string[] | undefined;
  /** Restrict to these deterministic case ids (their baselines are added automatically). */
  case_ids?: readonly string[] | undefined;
  /** Restrict to these mutation families (baselines are always kept). */
  families?: readonly (MutationFamily | "BASELINE")[] | undefined;
  /** Stage 8c: also observe the Stage 7 outcomes that declared requests link to (`outcome_id`). */
  observe?: boolean | undefined;
  cli?: DockerCli | undefined;
  /** Stage 9d: npm cache for the offline dependency integrity gate (default: the npm default location). */
  npmCache?: string | undefined;
  /**
   * Stage 9a privilege-creep base run: use this already loaded and bound declaration (the HEAD's, identified by its SHA-256) instead of
   * reading `root/.cdas/adversary.json`; `root` is never written. The caller must have verified it is bound at the head.
   */
  declarationOverride?: { load: LoadedAdversaryConfig; config: AdversaryResult["config"] } | undefined;
  /** Stage 9a: the root whose bound sandbox configuration and node_modules are used (default `root`; the head for a base run). */
  hostRoot?: string | undefined;
  /** Stage 9d: whether to generate/execute corruption cases (D5/D6). Default true. Set false to isolate crash/recovery testing. */
  corruption?: boolean | undefined;
  /** Stage 9d: whether to evaluate config failsafe record (D7). Default true. Set false to exclude config failsafe evaluation. */
  configFailsafe?: boolean | undefined;
  /**
   * Stage 16a: companion scanners. A first plan group starts the target and holds it for at most `hold_ms`; `whileRunning` gets the
   * sandbox container's name and runs companions on its loopback (runner `runCompanion`), then releases the hold. It records its own results.
   */
  /** Stage 16a: run OWASP ZAP and Nuclei against the held target (templates from this cache root). Ignored when `companions` is given. */
  owasp?: { cacheRoot: string; notes?: readonly string[] } | undefined;
  companions?: { hold_ms?: number | undefined; whileRunning: (containerName: string, cli: DockerCli) => Promise<void> } | undefined;
  /**
   * Stage 16b item 4 (D6: no declaration needed): run the self-contained attack probes (sensitive paths, security
   * headers, cookie flags, CORS) with no opt-in required. Each probe gets its own fresh target, like a case.
   * `{ endpoints }` also runs the 5 inventory-dependent rows (forced browsing, login lockout, user enumeration,
   * oversized page, default race) against the given statically found HTTP endpoints; `true` alone runs only the 4.
   */
  probes?: boolean | { endpoints?: readonly ProbeEndpoint[] | undefined } | undefined;
  /**
   * Stage 16c, synthesis source 1: self-registration for `first_party` repos (per `classifyAuthArchitecture`). Merges
   * into the same single sandbox run as everything else (no separate container, no separate `runInSandbox` call).
   * `protectedEndpoint` lets the judge tell "signup returned 2xx" apart from "the resulting session actually
   * authenticates"; without one, only `registered` is ever reported (never a guessed `verified`).
   */
  identitySelfRegistration?: { endpoints: readonly ProbeEndpoint[]; protectedEndpoint?: ProbeEndpoint } | undefined;
  /**
   * Stage 16c, synthesis source 3: a literal HS256 signing secret found in the repo's own code/env
   * (`detectSigningSecret`). Only attempted when a protected endpoint is known (nothing to verify a minted token
   * against otherwise). No registration, no login: the token is minted and probed directly.
   */
  identityTokenMint?: { secret: string; protectedEndpoint: ProbeEndpoint } | undefined;
  /**
   * Stage 16c, synthesis source 4: credential literals found in the repo's own seed/fixture files or a documented
   * framework default from its own compose file (`detectSeedCredentials`). Driven at the app's own login endpoint,
   * same capture/verify shape as self-registration; only attempted when both a login and a protected endpoint are known.
   */
  identitySeedCredentials?: { loginEndpoint: ProbeEndpoint; protectedEndpoint: ProbeEndpoint; candidates: readonly SeedCandidate[] } | undefined;
  logger?: Logger | undefined;
  /**
   * Stage 16c: env vars to merge into the target's own env (from `buildDbTargetEnv`) when a DB candidate was
   * detected from the repo's own code — reaches every target the driver starts inside this one sandbox container,
   * the same way other env vars (TLS CA, dependency env) already do.
   */
  dbEnv?: Record<string, string> | undefined;
  /**
   * Stage 16c: starts the DB companion joined to this sandbox container's network namespace, in the gap between
   * `docker create` and `docker start` — the same `beforeStart` hook `environment-execution.ts` already uses for
   * the build/test path. One sandbox container hosts the whole driver run (every case target inside it shares its
   * netns), so this fires once per `runAdversary` call, not once per case.
   */
  dbBeforeCreate?: ((cli: DockerCli) => Promise<string | null>) | undefined;
}

export interface CaseResult {
  case_id: string;
  test_class: TestClass;
  family: PlannedCase["family"];
  strategy_id: string;
  request_id: string;
  /** Stage 9c: the declared request of the judged step (equals request_id except for multi-request cases); coverage attributes the case to it. */
  judged_request_id: string;
  principal: string;
  description: string;
  expectation: PlannedCase["expectation"];
  mutation: PlannedCase["mutation"];
  verdict: Verdict;
  reasons: string[];
  evidence: OracleOutcome["evidence"];
  /** Stage 9a: escalation axes of a principal substitution or forged authority. */
  escalation?: EscalationAxis[];
}

/**
 * Stage 9a observed authorization matrix: one row per (principal, request) that was executed as a whole-request principal (baseline,
 * as_allowed, as). ACCEPTED: a declared success status for an allowed principal, or a 2xx with a protected value or a state change for a
 * non-allowed one; ACCEPTED_UNPROVEN: a 2xx with neither (a 2xx alone is not proof); REJECTED: 4xx; OTHER: any other status;
 * NOT_OBSERVED: no verdict-bearing execution.
 */
export type MatrixObservation = "ACCEPTED" | "ACCEPTED_UNPROVEN" | "REJECTED" | "OTHER" | "NOT_OBSERVED";
export interface MatrixRow {
  principal: string; request_id: string; method: string; path: string; declared_allowed: boolean; observed: MatrixObservation;
  case_id: string; verdict: Verdict; escalation: EscalationAxis[];
}

/**
 * Per-class coverage accounting (doc 48.20). `exercised` means at least one generated case of the class was executed against the
 * target (a verdict other than NOT_PERFORMED). A class without a strategy (CONCURRENCY, Stage 9b) is UNIMPLEMENTED; a class that is
 * an oracle condition of other classes' cases and generated no case of its own (SECURITY always; ERROR without a declared dependency)
 * is ORACLE_ONLY; neither is ever exercised, whatever else passed.
 */
export type CoverageStatus = "EXERCISED" | "NOT_EXERCISED" | "ORACLE_ONLY" | "UNIMPLEMENTED";

export interface ClassSummary {
  test_class: TestClass;
  implemented: boolean;
  coverage: CoverageStatus;
  exercised: boolean;
  generated: number;
  executed: number;
  passed: number;
  failed: number;
  inconclusive: number;
  not_performed: number;
  /** Same count as `generated`; kept for the 8b consumers. */
  cases: number;
  verdicts: Record<Verdict, number>;
  reason: string | null;
}

export interface AdversaryResult {
  schema: typeof ADVERSARY_RESULT_SCHEMA;
  /** PERFORMED only when the verified sandbox actually ran the plan. Case verdicts say what was proven. */
  status: "PERFORMED" | "NOT_PERFORMED";
  subject_hash: string;
  config: { path: string; status: LoadedAdversaryConfig["status"]; file_sha256: string | null; bound: boolean; problems: string[]; budgets?: AdversaryBudgets; budgets_defaulted?: string[];
    /** DERIVED_FROM_CODE: there was no .cdas/adversary.json; CDAS built the declaration from the inventory (service, notes say how). */
    origin?: "DERIVED_FROM_CODE" | "NO_DERIVABLE_TARGETS"; service?: string; derivation_notes?: string[] };
  budgets?: { effective: AdversaryBudgets; defaulted: string[] };
  /** The value envelopes the MAGNITUDE family used (only effective declarations of the bound .cdas/envelopes.json). */
  envelopes: { path: string; status: EnvelopeSet["status"]; file_sha256: string | null; errors: string[]; declarations: string[] };
  cases_hash: string | null;
  containment: "SANDBOX_DOCKER" | "NOT_EXECUTED";
  sandbox: {
    backend: "docker"; image: string; config_sha256: string; workspace_manifest_sha256: string; network: "none"; user: string;
    limits: { memory_mb: number; cpus: number; pids: number; tmpfs_mb: number }; probe: ProbeCheck[]; cleanup_verified: boolean;
  } | null;
  /** False when containment is absent or container removal could not be verified: verdicts must not be relied on. */
  admissible: boolean;
  target: { start: string[]; port: number } | null;
  summary: { total: number; by_verdict: Record<Verdict, number> };
  /** Stage 16a: the companion hold group as the driver reported it (target exits during the scan are crash evidence); null: not reported. */
  companion_hold?: DriverGroupResult | null;
  /** Stage 16a: the OWASP ZAP / Nuclei scan of the held target (opts.owasp), with crash-under-scan findings. */
  owasp?: OwaspScanRecord;
  /** Stage 16b item 4: the self-contained attack probes (opts.probes), present whenever requested regardless of declaration. */
  attack_probes?: AttackProbesRecord;
  /** Stage 16c, synthesis source 1 (opts.identitySelfRegistration), present only when a signup endpoint was supplied. */
  identity_synthesis?: {
    self_registration?: { outcomes: SelfRegistrationOutcome[]; reasons: string[] };
    token_mint?: { outcomes: TokenMintOutcome[]; reasons: string[] };
    seed_credentials?: { outcomes: SeedLoginOutcome[]; reasons: string[] };
  };
  classes: ClassSummary[];
  strategies: AdversaryStrategy[];
  cases: CaseResult[];
  skipped_mutations: SkippedMutation[];
  truncated: GeneratedCases["truncated"];
  reasons: string[];
  trust: string[];
  /** Stage 8c: filled `cdas.outcome_delta.v1` for outcomes linked by declared requests; null when not requested. */
  observed_outcomes: ObservedOutcomes | null;
  /** What was asked for and what was not found; an id that matches nothing is reported, never dropped silently. */
  selection: SelectionRecord;
  /**
   * Baseline provenance. CDAS keeps no stored baseline and accepts none from a caller: every baseline is generated from the bound
   * declaration and executed in THIS run, in the same verified sandbox, so it is tied to this result's subject_hash and config hash.
   */
  baselines: BaselineRecord[];
  /** Verdicts the run produced but that are withheld because containment was not verified (cleanup or probe); null otherwise. */
  unadmitted_cases: CaseResult[] | null;
  /** Stage 8D: identity of the fixed CDAS-owned exploratory corpus and the seed that selected its entries. */
  exploratory: ExploratoryRecord;
  /** Stage 9a: identity of the forged-header list and the declared JWT test keys (by SHA-256 only). */
  authorization: AuthzRecord;
  /** Stage 9c: the declared webhook TEST secrets by SHA-256 only, and CDAS's foreign secret. */
  webhooks: WebhookRecord;
  /** Stage 9a: observed principal x request matrix (empty when nothing was executed). */
  authorization_matrix: MatrixRow[];
  /** Stage 9d step 5: deterministic restart-coverage inventory (cdas.recovery_coverage.v1); null when CRASH was not requested or no recovery cases generated. */
  recovery_coverage: RecoveryCoverage | null;
  /** Stage 9d pre-execution dependency integrity gate; null when the run stopped before the gate. Anything but VERIFIED / VERIFIED_EMPTY blocks execution. */
  dependency_integrity: DependencyIntegrity | null;
  /** Stage 9d step 6: versioned config-failsafe checklist evaluation (cdas.config_failsafe.v1). */
  config_failsafe?: ConfigFailsafeEvaluation | null;
  note: string;
}


export type AuthzRecord = ReturnType<typeof authzRecord>;

export type ExploratoryRecord = ReturnType<typeof exploratoryRecord>;

export interface SelectionRecord {
  request_ids: string[] | null;
  case_ids: string[] | null;
  families: string[] | null;
  unknown_request_ids: string[];
  unknown_case_ids: string[];
}

export interface BaselineRecord {
  case_id: string;
  request_id: string;
  source: "DECLARATION_EXECUTED_THIS_RUN";
  subject_hash: string;
  config_sha256: string | null;
  verdict: Verdict;
}

const NOTE = "Verdicts are deterministic for a deterministic target. PASS means the declared expectation held for that exact generated "
  + "input against the declared state probes; it is not a security clearance. Requests, principals, fields and state probes are repository "
  + "declarations, not discovered facts. No human gate decision is made or implied.";

const zeroVerdicts = (): Record<Verdict, number> => Object.fromEntries(VERDICTS.map((v) => [v, 0])) as Record<Verdict, number>;

export function bindSource(root: string, deny: readonly string[], cfgSha: string | null): SourceBinding {
  const scope: ScopeSpec = { allow: ["**"], deny: ["node_modules/", "**/node_modules/", ...deny], tools: ["cdas.adversary"] };
  return computeBinding({
    root, scope, env: {}, components: { rule_set: "none", policy: "none", context: "none", config: hashJson({ tool: "cdas.adversary", adversary_config: cfgSha }) },
    tools: [],
  });
}

export interface CasePreview {
  schema: "cdas.adversary_cases.v1";
  subject_hash: string;
  config: AdversaryResult["config"];
  envelopes: AdversaryResult["envelopes"];
  cases_hash: string | null;
  strategies: AdversaryStrategy[];
  selection: SelectionRecord;
  cases: (Omit<CaseResult, "verdict" | "reasons" | "evidence"> & { wire: { method: string; target: string; header_names: string[]; body_bytes: number | null }[] })[];
  skipped_mutations: SkippedMutation[];
  truncated: GeneratedCases["truncated"];
  exploratory: ExploratoryRecord;
  authorization: AuthzRecord;
  webhooks: WebhookRecord;
  recovery_coverage: RecoveryCoverage | null;
  note: string;
}

/**
 * Stage 9c: the driver's signing parameters per declared webhook (index = WebhookSign.key). The key bytes are the declared TEST secret
 * (standard_webhooks: the base64 after `whsec_`). Only the driver reads them; results record each secret's SHA-256 (authzRecord-style).
 */
export function webhookKeys(cfg: AdversaryConfig): { format: "stripe" | "plain"; key_b64: string; signed: "body" | "ts.body" | "id.ts.body"; encoding: "hex" | "base64"; prefix: string; signature: string; timestamp: string | null; id: string | null; skew_s: number }[] {
  return cfg.webhooks.map((w) => {
    const s = w.scheme;
    const h = webhookHeaders(s);
    const skew_s = (webhookTolerance(s) ?? 0) + WEBHOOK_SKEW_MARGIN_S;
    const key_b64 = s.kind === "standard_webhooks" ? w.secret.slice("whsec_".length) : Buffer.from(w.secret).toString("base64");
    const common = { key_b64, signature: h.signature, timestamp: h.timestamp, id: h.id, skew_s };
    switch (s.kind) {
      case "github": return { ...common, format: "plain", signed: "body", encoding: "hex", prefix: "sha256=" };
      case "stripe": return { ...common, format: "stripe", signed: "ts.body", encoding: "hex", prefix: "" };
      case "standard_webhooks": return { ...common, format: "plain", signed: "id.ts.body", encoding: "base64", prefix: "v1," };
      case "hmac_sha256": return { ...common, format: "plain", signed: s.signed, encoding: s.encoding, prefix: s.prefix };
    }
  });
}

/** The approved Node image (Node 26 LTS, user decision 2026-10-28) a repository without .cdas/sandbox.json runs in. */
export const DEFAULT_NODE_SANDBOX_IMAGE = NODE_IMAGES[0]!.image;

export const boundMap = (b: SourceBinding): Map<string, string> => new Map(b.files.map((f) => [f.path, f.sha256]));

function envelopesBlock(e: EnvelopeSet): AdversaryResult["envelopes"] {
  return { path: e.path, status: e.status, file_sha256: e.file_sha256, errors: e.errors, declarations: [...e.byId.keys()].sort() };
}

function configBlock(load: LoadedAdversaryConfig, binding: SourceBinding): AdversaryResult["config"] {
  const bound = binding.files.find((f) => f.path === ADVERSARY_CONFIG_PATH);
  // A derived declaration is not a repository file: it is computed from the bound files of this same run, so it is bound by construction.
  const derived = load.origin === "DERIVED_FROM_CODE" && load.derived !== undefined
    ? { origin: load.origin, service: load.derived.service, derivation_notes: load.derived.notes } : {};
  return { path: load.path, status: load.status, file_sha256: load.file_sha256, bound: load.origin === "DERIVED_FROM_CODE" || (bound !== undefined && bound.sha256 === load.file_sha256), problems: load.problems, ...(load.budgets ? { budgets: load.budgets } : {}), ...(load.budgets_defaulted ? { budgets_defaulted: load.budgets_defaulted } : {}), ...derived };
}

/** Generation only: loads the bound declaration and returns the deterministic cases. Nothing is executed. */
export function previewCases(opts: Pick<AdversaryRunOptions, "root" | "deny" | "request_ids" | "case_ids" | "families" | "corruption">): CasePreview {
  const load = loadAdversaryConfig(opts.root);
  const binding = bindSource(opts.root, opts.deny ?? [], load.file_sha256);
  const config = configBlock(load, binding);
  const envSet = loadEnvelopeSet(opts.root, boundMap(binding));
  const base = { schema: "cdas.adversary_cases.v1" as const, subject_hash: binding.subject_hash, config, envelopes: envelopesBlock(envSet), strategies: [...STRATEGIES], exploratory: exploratoryRecord(), authorization: authzRecord(load.config), webhooks: webhookRecord(load.config) };
  if (load.config === null || !config.bound)
    return { ...base, cases_hash: null, selection: NO_SELECTION, cases: [], skipped_mutations: [], truncated: null, recovery_coverage: null,
      note: load.config === null ? `no cases: ${ADVERSARY_CONFIG_PATH} is ${load.status}` : `no cases: ${ADVERSARY_CONFIG_PATH} is not part of the bound subject, or changed after binding` };
  const g = select(load.config, opts, envSet);
  return {
    ...base, cases_hash: casesHash(g.cases), selection: g.selection, skipped_mutations: g.skipped, truncated: g.truncated,
    recovery_coverage: g.recovery_coverage ?? null,
    cases: g.cases.map((c) => ({
      case_id: c.case_id, test_class: c.test_class, family: c.family, strategy_id: c.strategy_id, request_id: c.request_id, judged_request_id: judgedRequestId(c), principal: c.principal,
      description: c.description, expectation: c.expectation, mutation: c.mutation, ...(c.escalation !== undefined ? { escalation: c.escalation } : {}),
      wire: c.steps.map((s) => ({ method: s.method, target: s.target, header_names: Object.keys(s.headers), body_bytes: wireBodyBytes(s) })),
    })),
    note: "Generated deterministically from the declaration; nothing was executed. Header values are never reproduced.",
  };
}

type Selected = GeneratedCases & { selection: SelectionRecord };

function select(cfg: AdversaryConfig, o: Pick<AdversaryRunOptions, "request_ids" | "case_ids" | "families" | "corruption">, env: EnvelopeSet): Selected {
  const all = generateCases(cfg, { request_ids: o.request_ids, families: o.families, corruption: o.corruption }, { path: env.path, status: env.status, errors: env.errors, byId: env.byId });
  const declared = new Set([...cfg.requests.map((r) => r.id), ...cfg.sequences.map((q) => q.id), ...cfg.approval_flows.map((f) => f.id),
    ...cfg.races.map((x) => x.id), ...cfg.artifacts.map((x) => x.id), ...cfg.session_fixation.map((x) => x.id),
    ...cfg.webhooks.map((x) => x.id), ...cfg.webhook_orders.map((x) => x.id), ...crashIds(cfg)]);
  const unknownReq = (o.request_ids ?? []).filter((id) => !declared.has(id));
  const everyId = new Set(generateCases(cfg, o.families ? { families: o.families, corruption: o.corruption } : undefined, { path: env.path, status: env.status, errors: env.errors, byId: env.byId }).cases.map((c) => c.case_id));
  const unknownCase = (o.case_ids ?? []).filter((id) => !everyId.has(id));
  const selection: SelectionRecord = {
    request_ids: o.request_ids ? [...o.request_ids] : null, case_ids: o.case_ids ? [...o.case_ids] : null, families: o.families ? [...o.families] : null,
    unknown_request_ids: unknownReq, unknown_case_ids: unknownCase,
  };
  if (!o.case_ids) return { ...all, selection };
  const wanted = new Set(o.case_ids);
  const picked = all.cases.filter((c) => wanted.has(c.case_id));
  const baselines = new Set(picked.flatMap((c) => c.depends_on_baseline));
  const keep = all.cases.filter((c) => wanted.has(c.case_id) || (c.family === "BASELINE" && baselines.has(c.request_id)));
  const cov = all.recovery_coverage ? finalizeCoverage(all.recovery_coverage, new Set(keep.map((c) => c.case_id))) : null;
  return { ...all, cases: keep, recovery_coverage: cov, selection };
}

const NO_SELECTION: SelectionRecord = { request_ids: null, case_ids: null, families: null, unknown_request_ids: [], unknown_case_ids: [] };

function baselineRecords(cases: readonly CaseResult[], subject: string, cfgSha: string | null): BaselineRecord[] {
  return cases.filter((c) => c.family === "BASELINE").map((c) => ({
    case_id: c.case_id, request_id: c.request_id, source: "DECLARATION_EXECUTED_THIS_RUN" as const, subject_hash: subject, config_sha256: cfgSha, verdict: c.verdict,
  }));
}

function unknownReasons(sel: SelectionRecord): string[] {
  return [
    ...sel.unknown_request_ids.map((id) => `UNKNOWN_REQUEST_ID: '${id}' is not a declared request, sequence or approval flow; it selected nothing`),
    ...sel.unknown_case_ids.map((id) => `UNKNOWN_CASE_ID: '${id}' is not a case this declaration generates; a replay needs the case id from cdas_mutate_request for the same bound declaration`),
  ];
}

export async function runAdversary(opts: AdversaryRunOptions): Promise<AdversaryResult> {
  const load = opts.declarationOverride?.load ?? loadAdversaryConfig(opts.root);
  const binding = bindSource(opts.root, opts.deny ?? [], load.file_sha256);
  const config = opts.declarationOverride?.config ?? configBlock(load, binding);
  const hostRoot = opts.hostRoot ?? opts.root;
  const hostBinding = hostRoot === opts.root ? binding : bindSource(hostRoot, opts.deny ?? [], load.file_sha256);
  const envSet = loadEnvelopeSet(opts.root, boundMap(binding));
  const envBlock = envelopesBlock(envSet);
  let obs: ObservePlan | null = null;
  let obsOutcomes: ExpectedOutcome[] = [];
  const empty = { summary: { total: 0, by_verdict: zeroVerdicts() }, classes: classSummaries([]), strategies: [...STRATEGIES], cases: [] as CaseResult[], skipped_mutations: [] as SkippedMutation[], truncated: null, exploratory: exploratoryRecord(), authorization: authzRecord(load.config), webhooks: webhookRecord(load.config), authorization_matrix: [] as MatrixRow[], recovery_coverage: null as RecoveryCoverage | null, note: NOTE };
  let integrity: DependencyIntegrity | null = null;
  const logger = opts.logger ?? noopLogger;
  const notPerformed = (reasons: string[], cases: CaseResult[] = [], g?: Selected): AdversaryResult => {
    logger.event("adversary.run.not_performed", { reasons: reasons.join("; ") }, "WARN");
    return {
      schema: ADVERSARY_RESULT_SCHEMA, status: "NOT_PERFORMED", subject_hash: binding.subject_hash, config, cases_hash: g ? casesHash(g.cases) : null,
      envelopes: envBlock,
      containment: "NOT_EXECUTED", sandbox: null, admissible: false, target: load.config ? { start: load.config.target.start, port: load.config.target.port } : null,
      ...empty, summary: { total: cases.length, by_verdict: tally(cases) }, classes: classSummaries(cases), cases,
      skipped_mutations: g?.skipped ?? [], truncated: g?.truncated ?? null, reasons, trust: [],
      observed_outcomes: obs ? evaluateObservation(obs, obsOutcomes, null, reasons[0] ?? "the sandbox run did not execute") : null,
      selection: g?.selection ?? NO_SELECTION, baselines: baselineRecords(cases, binding.subject_hash, load.file_sha256), unadmitted_cases: null, budgets: { effective: load.budgets ?? DEFAULT_BUDGETS, defaulted: load.budgets_defaulted ?? [] },
      recovery_coverage: g?.recovery_coverage ?? null,
      dependency_integrity: integrity,
      config_failsafe: opts.configFailsafe === false ? null : (load.config ? evaluateConfigFailsafe(load.config, cases, false) : null),
    };
  };


  if (load.config === null) return notPerformed([`ADVERSARY_CONFIG_${load.status}: ${load.problems.join("; ")}`]);
  if (!config.bound) return notPerformed([`ADVERSARY_CONFIG_UNBOUND: ${ADVERSARY_CONFIG_PATH} is not part of the bound subject, or changed after binding; a declaration that is not bound is not used`]);
  const cfg = load.config;
  const script = cfg.target.start[1]!;
  const derivedRt = load.origin === "DERIVED_FROM_CODE" ? load.derived : undefined;
  // A derived .NET target starts the app cdas_build published into the CDAS cache (mounted below), not a file of the repository.
  const external = derivedRt?.externalDirs.some((d) => script.startsWith(`${d.to}/`)) === true;
  if (!external && !binding.files.some((f) => f.path === script))
    return notPerformed([`TARGET_SCRIPT_UNBOUND: '${script}' is not a file in the bound subject (excluded by scope, missing, or outside the repository)`]);

  if (opts.observe) {
    const rq = loadObservedRequirements(opts.root, boundMap(binding));
    obs = planObservation(cfg, rq);
    obsOutcomes = rq.value?.outcomes ?? [];
  }
  const g = select(cfg, opts, envSet);
  const unknown = unknownReasons(g.selection);
  if (g.cases.length === 0 && unknown.length > 0) return notPerformed(unknown, [], g);
  const asNotPerformed = (why: string): CaseResult[] => g.cases.map((c) => caseResult(c, { verdict: "NOT_PERFORMED", reasons: [why], evidence: judge({ ...emptyInput(c), target_started: false }).evidence }));

  // The sandbox: a derived declaration names its own (an approved image or the cdas_build environment image); a repository without
  // .cdas/sandbox.json gets the CDAS default (the approved Node image, CDAS limits). Only a sandbox.json that is present but wrong stops the run.
  const sandboxNotes: string[] = [];
  let sb = resolveSensorSandbox(hostRoot, hostBinding, opts.scratchParent, opts.cli);
  if (derivedRt?.sandbox) {
    sb = { ...sb, sandbox: { config: { ...DEFAULT_SANDBOX, image: derivedRt.sandbox.image, memory_mb: derivedRt.sandbox.memory_mb, pids: derivedRt.sandbox.pids }, scratchParent: opts.scratchParent, ...(opts.cli ? { cli: opts.cli } : {}) }, reasons: [] };
  } else if (sb.sandbox === null && sb.load.status === "MISSING") {
    sb = { ...sb, sandbox: { config: { ...DEFAULT_SANDBOX, image: DEFAULT_NODE_SANDBOX_IMAGE }, scratchParent: opts.scratchParent, ...(opts.cli ? { cli: opts.cli } : {}) }, reasons: [] };
    sandboxNotes.push(`SANDBOX_DEFAULTED: no .cdas/sandbox.json; the CDAS default sandbox ran it (${DEFAULT_NODE_SANDBOX_IMAGE}, network none, non-root, CDAS limits)`);
  }
  if (sb.sandbox === null) return notPerformed([...unknown, ...sb.reasons], asNotPerformed(sb.reasons[0]!), g);
  const sandbox = sb.sandbox;
  const environmentPermit = derivedRt?.sandbox?.environmentPermit;
  const cli = opts.cli ?? discoverDocker(sandbox.config.dockerBin);

  const closure = nodeModulesClosure(hostRoot, null);
  if (typeof closure === "string") return notPerformed([`${UNAVAILABLE}: ${closure}`], asNotPerformed(closure), g);
  // Stage 9d (D9): pre-execution dependency integrity gate. Anything but VERIFIED / VERIFIED_EMPTY: no execution, every case NOT_PERFORMED.
  const gate = verifyDependencyIntegrity({ root: hostRoot, packages: closure.dirs, npmCache: opts.npmCache });
  integrity = gate.record;
  if (!integrityAllowsExecution(gate.record)) {
    const why = `${gate.record.status === "MISMATCH" ? "DEPENDENCY_MISMATCH" : "INTEGRITY_BASELINE_UNAVAILABLE"}: dependency integrity is ${gate.record.status}; nothing was executed`;
    return notPerformed([...unknown, why, ...gate.record.alerts], asNotPerformed(why), g);
  }

  // Stage 16a: OWASP ZAP + Nuclei companions on the held target (opts.owasp), or a caller's own companions.
  const owaspRecord = opts.owasp ? emptyOwaspRecord() : null;
  owaspRecord?.reasons.push(...(opts.owasp?.notes ?? []));
  const companions = opts.companions ?? (opts.owasp && owaspRecord
    ? owaspCompanions({ cfg, outDir: join(opts.scratchParent, `owasp-${process.pid}-${process.hrtime.bigint().toString(36)}`), cacheRoot: opts.owasp.cacheRoot, record: owaspRecord, logger })
    : undefined);
  // Build the plan: every case (and every observed outcome) gets its OWN freshly started target; no state is shared between cases.
  const byReq = new Map(cfg.requests.map((r) => [r.id, r]));
  const probeWires = cfg.state_probes.map((p) => ({ probe: p, wire: (() => { const r = byReq.get(p.request)!; return { method: r.method, target: `${r.path}${Object.keys(r.query).length ? "?" + Object.keys(r.query).sort().map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(String(r.query[k]))}`).join("&") : ""}`, headers: { ...cfg.principals[r.principal]!.headers, ...r.headers }, body: null as string | null }; })() }));
  const refs: CaseRef[] = [];
  const groups = new Map<string, PlanStep[]>();
  const groupDeps = new Map<string, Record<string, string>>();
  const groupEnv = new Map<string, Record<string, string>>();
  const planStep = (sid: string, w: Omit<WireRequest, "request_id" | "principal">): PlanStep => ({
    sid, method: w.method, target: w.target, headers: w.headers, body: w.body,
    ...(w.body_b64 !== undefined ? { body_b64: w.body_b64 } : {}), ...(w.body_expand !== undefined ? { body_expand: w.body_expand } : {}), ...(w.liveness === true ? { liveness: true } : {}),
    ...(w.capture !== undefined ? { capture: w.capture } : {}), ...(w.captures !== undefined ? { captures: w.captures } : {}),
    ...(w.delay_ms !== undefined ? { delay_ms: w.delay_ms } : {}), ...(w.sign !== undefined ? { sign: w.sign } : {}),
    ...(w.via_http_port === true ? { via_http_port: true } : {}), ...(w.observe_transport === true ? { observe_transport: true } : {}),
    ...(w.tls_stub !== undefined ? { tls_stub: w.tls_stub } : {}),
    ...(w.probe_during === true ? { probe_during: true } : {}), ...(w.repeat_on_exit !== undefined ? { repeat_on_exit: w.repeat_on_exit } : {}),
    ...(w.kill === true ? { kill: true as const } : {}), ...(w.kill_on_dep_hit !== undefined ? { kill_on_dep_hit: w.kill_on_dep_hit } : {}),
    ...(w.exit_watch_ms !== undefined ? { exit_watch_ms: w.exit_watch_ms } : {}),
    ...(w.corrupt !== undefined ? { corrupt: w.corrupt } : {}),
  });
  g.cases.forEach((c, k) => {
    if (c.race !== undefined) {
      // Stage 9b RACE: K parallel rounds and every serial order (the first twice), each on its own fresh target: setup, members, probes.
      const race = c.race;
      const used = probeWires.map((p, j) => ({ p, j })).filter(({ p }) => race.probe_ids.includes(p.probe.id));
      const runGroup = (tag: string, order: number[] | null): RaceRunRef => {
        const group = `fresh:${c.case_id}#${tag}`;
        const steps: PlanStep[] = [];
        groups.set(group, steps);
        if (c.env !== undefined) groupEnv.set(group, c.env);
        const ref: RaceRunRef = { group, setup: [], members: [], probes: [] };
        c.steps.forEach((w, i) => { const sid = `c${k}.${tag}.s${i}`; ref.setup.push(sid); steps.push(planStep(sid, w)); });
        if (order === null) {
          const par = race.members.map((w, m) => { const sid = `c${k}.${tag}.m${m}`; ref.members.push(sid); return planStep(sid, w); });
          steps.push({ sid: `c${k}.${tag}.par`, method: "PARALLEL", target: "", headers: {}, body: null, par });
        } else {
          ref.members = race.members.map((_w, m) => `c${k}.${tag}.m${m}`);
          for (const m of order) steps.push(planStep(ref.members[m]!, race.members[m]!));
        }
        used.forEach(({ p, j }) => { const sid = `c${k}.${tag}.pa${j}`; ref.probes.push({ sid, j }); steps.push({ sid, ...p.wire }); });
        return ref;
      };
      const rounds = Array.from({ length: race.rounds }, (_v, n) => runGroup(`r${n}`, null));
      const serial = race.serial_orders.map((o, n) => runGroup(`s${n}`, o));
      const repeat = runGroup("s0b", race.serial_orders[0]!);
      refs.push({ c, k, group: rounds[0]!.group, pre: [], post: [], stepSids: [], race: { rounds, serial, repeat } });
      return;
    }
    const group = `fresh:${c.case_id}`;
    const steps: PlanStep[] = [];
    groups.set(group, steps);
    if (c.dependency_mode !== undefined) groupDeps.set(group, { [c.dependency_mode.id]: c.dependency_mode.mode });
    if (c.env !== undefined) groupEnv.set(group, c.env);
    // Stage 9a: an approval case names its probes and spans them over several steps (before `from`, after `to`).
    const used = probeWires.map((p, j) => ({ p, j })).filter(({ p }) => c.probe_ids === undefined || c.probe_ids.includes(p.probe.id));
    const probed = c.effect === "write" && used.length > 0;
    const span = c.probe_span ?? { from: c.judged, to: c.judged };
    const ref: CaseRef = { c, k, group, pre: [], post: [], stepSids: [] };
    // Stage 9d step 5: a restart-replay reference run (one completed request) on its own fresh target.
    const rr = c.recovery?.reference;
    if (rr !== undefined) {
      const rg = `fresh:${c.case_id}#ref`;
      const rs: PlanStep[] = [];
      groups.set(rg, rs);
      if (c.env !== undefined) groupEnv.set(rg, c.env);
      ref.reference = { group: rg, sids: rr.steps.map((w, i) => { const sid = `c${k}.ref.s${i}`; rs.push(planStep(sid, w)); return sid; }) };
    }
    c.steps.forEach((w, i) => {
      if (i === span.from && probed) used.forEach(({ p, j }) => { const sid = `c${k}.pb${j}`; ref.pre.push({ sid, j }); steps.push({ sid, ...p.wire }); });
      const sid = `c${k}.s${i}`;
      ref.stepSids.push(sid);
      steps.push(planStep(sid, w));
      if (i === span.to && probed) used.forEach(({ p, j }) => { const sid2 = `c${k}.pa${j}`; ref.post.push({ sid: sid2, j }); steps.push({ sid: sid2, ...p.wire }); });
    });
    refs.push(ref);
  });
  if (obs) for (const item of obs.items) {
    const steps: PlanStep[] = observationSteps(cfg, item, (j) => probeWires[j]!.wire);
    groups.set(item.group, steps);
  }
  // Stage 16b item 4 (D6: no declaration needed): the 4 self-contained attack probes, each its own fresh target, plus
  // the 5 inventory-dependent rows when endpoints were supplied.
  const endpointProbes = typeof opts.probes === "object" && opts.probes.endpoints !== undefined ? buildEndpointProbeGroups(opts.probes.endpoints) : null;
  const endpointProbePlans = endpointProbes?.plans;
  if (opts.probes) {
    groups.set(PROBE_GROUP_IDS.sensitive_paths, sensitivePathsSteps());
    groups.set(PROBE_GROUP_IDS.security_headers, securityHeadersSteps());
    groups.set(PROBE_GROUP_IDS.cookie_flags, cookieFlagsSteps());
    groups.set(PROBE_GROUP_IDS.cors, corsSteps());
    if (endpointProbes) for (const [id, steps] of endpointProbes.groups) groups.set(id, steps);
  }
  // Stage 16c, synthesis source 1 (self-registration): each identity's group merges into the same single sandbox run.
  const selfReg = opts.identitySelfRegistration
    ? buildSelfRegistrationGroups(opts.identitySelfRegistration.endpoints, opts.identitySelfRegistration.protectedEndpoint)
    : null;
  if (selfReg) for (const [id, steps] of selfReg.groups) groups.set(id, steps);
  // Stage 16c, synthesis source 3 (token minting): no registration/login round trip, just the minted token probed directly.
  const tokenMint = opts.identityTokenMint ? buildTokenMintGroups(opts.identityTokenMint.secret, opts.identityTokenMint.protectedEndpoint) : null;
  if (tokenMint) for (const [id, steps] of tokenMint.groups) groups.set(id, steps);
  // Stage 16c, synthesis source 4 (seed-credential discovery): a real login round trip with a discovered credential.
  const seedCreds = opts.identitySeedCredentials
    ? buildSeedCredentialGroups(opts.identitySeedCredentials.loginEndpoint, opts.identitySeedCredentials.protectedEndpoint, opts.identitySeedCredentials.candidates)
    : null;
  if (seedCreds) for (const [id, steps] of seedCreds.groups) groups.set(id, steps);
  // Stage 9c: TLS dependency stubs serve the CDAS test leaves; the CDAS test CA (published, never trusted outside the sandbox) is injected
  // into the workspace and named by NODE_EXTRA_CA_CERTS for the target.
  const anyTls = cfg.dependencies.some((d) => d.tls);
  const effectiveBudgets = load.budgets ?? resolveBudgets(cfg.budgets).budgets;
  const plan = {
    target: {
      argv: cfg.target.start, port: cfg.target.port, ready_path: cfg.target.ready_path, startup_timeout_ms: cfg.target.startup_timeout_ms, request_timeout_ms: cfg.target.request_timeout_ms,
      ...(cfg.target.tls ? { tls: true } : {}), ...(cfg.transport?.redirect?.http_port !== undefined ? { http_port: cfg.transport.redirect.http_port } : {}),
    },
    budgets: {
      per_group_ms: effectiveBudgets.per_group_ms,
      request_timeout_ms: effectiveBudgets.request_timeout_ms,
      startup_timeout_ms: effectiveBudgets.startup_timeout_ms,
    },
    dependencies: cfg.dependencies.map((d) => ({ id: d.id, env: d.env, port: d.port, ok_status: d.ok_status, ok_body: d.ok_body, ...(d.tls ? { tls: true } : {}) })),
    ...(anyTls ? { tls_leaves: TLS_LEAVES, tls_ca_path: TLS_CA_PATH } : {}),
    ...(cfg.webhooks.length > 0 ? { webhook_keys: webhookKeys(cfg), webhook_foreign_b64: Buffer.from(WEBHOOK_FOREIGN_SECRET).toString("base64") } : {}),
    groups: [
      ...(companions ? [{ id: COMPANION_GROUP, steps: [] as PlanStep[], hold: { max_ms: companions.hold_ms ?? null } }] : []),
      ...[...groups.entries()].filter(([, s]) => s.length > 0).map(([id, steps]) => ({ id, steps, ...(groupDeps.has(id) ? { deps: groupDeps.get(id)! } : {}), ...(groupEnv.has(id) ? { env: groupEnv.get(id)! } : {}) })),
    ],
  };
  // a readiness re-check after a step can take another request timeout; a parallel step waits for its members to connect and then to
  // answer (two timeouts); a declared delay adds itself
  // Stage 9d CRASH: in-flight readiness polls can outlast the request by one poll; each crash-loop re-send adds a restart and a request.
  // Stage 9d step 5: a crash point adds the SIGKILL wait and a restart; the explicit exit window adds itself (S5-3: charged to the budget).
  const stepCost = (s: PlanStep): number => (s.liveness === true || s.par !== undefined ? 2 : 1) * (cfg.target.request_timeout_ms + 100) + (s.delay_ms ?? 0)
    + (s.probe_during === true ? cfg.target.request_timeout_ms + CRASH_DURING_INTERVAL_MS : 0)
    + Math.min(s.repeat_on_exit ?? 0, CRASH_REPEAT_LIMIT) * (cfg.target.startup_timeout_ms + cfg.target.request_timeout_ms + 140)
    + (s.kill === true || s.kill_on_dep_hit !== undefined ? 2_000 + cfg.target.startup_timeout_ms : 0) + (s.exit_watch_ms ?? 0);
  const totalMs = plan.groups.reduce((n, gr) => n + gr.steps.reduce((m, s) => m + stepCost(s), 0), 0);
  const wantMs = 30_000 + plan.groups.length * (cfg.target.startup_timeout_ms + 2_000) + totalMs;
  // A companion hold without hold_ms has no time limit, so neither has the run (the scanners end it when they finish).
  const ceilingMs = Math.min(effectiveBudgets.outer_ceiling_ms, wantMs);
  const timeoutMs = companions ? (companions.hold_ms === undefined ? Number.POSITIVE_INFINITY : ceilingMs + companions.hold_ms) : ceilingMs;
  const budgetNote = wantMs > ceilingMs ? [`TIME_BUDGET_AT_RISK: the worst-case time for ${plan.groups.length} isolated targets is ${wantMs} ms, above the ${ceilingMs} ms ceiling; advisory only (no effect on verdicts)`] : [];

  mkdirSync(opts.scratchParent, { recursive: true });
  let ws;
  try {
    ws = createWorkspace({
      root: opts.root, externalDirs: [...closure.dirs, ...(derivedRt?.externalDirs ?? [])], files: binding.files.map((f) => ({ path: f.path, sha256: f.sha256 })), dependencyIntegrity: gate,
      inject: [{ path: DRIVER_PATH, content: DRIVER_SOURCE }, { path: PLAN_PATH, content: JSON.stringify(plan) }, ...(anyTls ? [{ path: TLS_CA_PATH, content: CDAS_TEST_CA }] : [])],
      parent: opts.scratchParent, name: `adversary-${process.pid}-${process.hrtime.bigint().toString(36)}`,
    });
  } catch (e) {
    if (e instanceof WorkspaceError) return notPerformed([`${UNAVAILABLE}: sandbox workspace could not be built (${e.message})`], asNotPerformed(e.message), g);
    throw e;
  }
  const workspace = ws;
  try {
    const run = await runInSandbox({
      config: sandbox.config, workspaceDir: workspace.dir, workspaceManifestSha256: workspace.manifest_sha256,
      argv: ["node", `/work/${DRIVER_PATH}`], env: containerEnv(opts.dbEnv ?? {}), timeoutMs, maxOutputBytes: 32 * 1024 * 1024,
      ...(environmentPermit ? { environmentPermit } : {}), ...(companions ? { whileRunning: companions.whileRunning } : {}),
      ...(opts.dbBeforeCreate ? { beforeCreate: opts.dbBeforeCreate } : {}),
    }, cli);
    if (run.outcome === "SANDBOX_UNAVAILABLE") return notPerformed(run.reasons.map((r) => `${UNAVAILABLE}: ${r}`), asNotPerformed(run.reasons[0] ?? "sandbox unavailable"), g);
    const trust: string[] = [];
    if (!run.evidence.cleanup_verified) trust.push("sandbox container removal could not be verified; the result is not admissible");
    const reasons: string[] = [...unknown, ...sandboxNotes, ...budgetNote, ...run.reasons];
    const out = parseDriverOutput(run.stdout);
    const groups = out && "groups" in out ? out.groups : [];
    const workStoppedByBudget = run.outcome === "TIMEOUT" || (out && "partial" in out && out.partial === true) || groups.some((g) => g.budget_exhausted) || (groups.length < plan.groups.length && run.outcome !== "EXITED");
    if (workStoppedByBudget) {
      reasons.push("ALLOTED_TIME_EXPIRED");
      reasons.push("TIME_BUDGET_CAPPED: work was stopped by a time budget");
    }
    let results: CaseResult[];
    let observed: ObservedOutcomes | null = null;
    if (groups.length === 0 && (out === null || "driver_error" in out || run.outcome !== "EXITED" || run.exit_code !== 0)) {
      const tail = (run.stderr.trim().slice(-300));
      const why = (run.outcome !== "EXITED" ? `sandbox run ended with ${run.outcome}` : run.exit_code !== 0 ? `driver exited with code ${run.exit_code}` : out === null ? "driver output was not parseable" : "driver_error" in out ? `driver error: ${out.driver_error}` : "driver output was incomplete") + (tail ? ` (stderr: ${JSON.stringify(tail)})` : "");
      reasons.push(`DRIVER_FAILED: ${why}`);
      results = asNotPerformed(`DRIVER_FAILED: ${why}`);
    } else {
      const ev = evaluate(cfg, refs, groups, reasons, effectiveBudgets);
      results = ev.results;
      observed = obs ? evaluateObservation(obs, obsOutcomes, { cfg, bySid: ev.bySid, startedGroup: ev.startedGroup, cases: results }, null) : null;
    }
    if (groups.length === 0 && (out === null || "driver_error" in out)) observed = obs ? evaluateObservation(obs, obsOutcomes, null, reasons[reasons.length - 1] ?? "DRIVER_FAILED") : null;

    const admissible = run.evidence.cleanup_verified && run.evidence.probe.every((p) => p.ok);
    const gate = gateAdmission(results, run.evidence.cleanup_verified, run.evidence.probe.every((p) => p.ok));
    results = gate.results;
    const unadmitted = gate.unadmitted;
    if (gate.why !== null) {
      reasons.push(`RESULT_TRUST_NOTE: ${gate.why}; verdicts are reported as captured`);
    }
    const sandboxRecord = {
      backend: "docker" as const, image: run.evidence.image, config_sha256: run.config_sha256, workspace_manifest_sha256: run.evidence.workspace_manifest_sha256,
      network: "none" as const, user: run.evidence.user,
      limits: { memory_mb: sandbox.config.memory_mb, cpus: sandbox.config.cpus, pids: sandbox.config.pids, tmpfs_mb: sandbox.config.tmpfs_mb },
      probe: run.evidence.probe, cleanup_verified: run.evidence.cleanup_verified,
    };
    return {
      schema: ADVERSARY_RESULT_SCHEMA, status: "PERFORMED", subject_hash: binding.subject_hash, config, cases_hash: casesHash(g.cases),
      containment: "SANDBOX_DOCKER", sandbox: sandboxRecord, admissible,
      target: { start: cfg.target.start, port: cfg.target.port },
      summary: { total: results.length, by_verdict: tally(results) }, classes: classSummaries(results), strategies: [...STRATEGIES], cases: results,
      skipped_mutations: g.skipped, truncated: g.truncated, reasons, trust, observed_outcomes: observed, note: NOTE,
      envelopes: envBlock, selection: g.selection, baselines: baselineRecords(results, binding.subject_hash, load.file_sha256), unadmitted_cases: unadmitted, budgets: { effective: effectiveBudgets, defaulted: load.budgets_defaulted ?? [] },
      exploratory: exploratoryRecord(), authorization: authzRecord(cfg), webhooks: webhookRecord(cfg), authorization_matrix: authorizationMatrix(cfg, results),
      recovery_coverage: g.recovery_coverage ?? null,
      dependency_integrity: integrity,
      config_failsafe: opts.configFailsafe === false ? null : evaluateConfigFailsafe(cfg, results, true),
      ...(companions ? { companion_hold: groups.find((x) => x.id === COMPANION_GROUP) ?? null } : {}),
      ...(owaspRecord ? { owasp: finishOwasp(owaspRecord, groups.find((x) => x.id === COMPANION_GROUP)) } : {}),
      ...(opts.probes ? { attack_probes: finishAttackProbes(groups, endpointProbePlans) } : {}),
      ...((selfReg && selfReg.plans.length > 0) || (tokenMint && tokenMint.plans.length > 0) || (seedCreds && seedCreds.plans.length > 0) ? {
        identity_synthesis: {
          ...(selfReg && selfReg.plans.length > 0 ? { self_registration: judgeSelfRegistration(groups, selfReg.plans) } : {}),
          ...(tokenMint && tokenMint.plans.length > 0 ? { token_mint: judgeTokenMint(groups, tokenMint.plans) } : {}),
          ...(seedCreds && seedCreds.plans.length > 0 ? { seed_credentials: judgeSeedCredentialLogin(groups, seedCreds.plans) } : {}),
        },
      } : {}),
    };
  } finally {

    workspace.destroy();
  }
}

/* ---------- evaluation ---------- */

interface ProbeSid { sid: string; j: number }
/** Stage 9b: one race run (a parallel round or a serial order): its group, setup and member step ids, and the probes after it. */
interface RaceRunRef { group: string; setup: string[]; members: string[]; probes: ProbeSid[] }
export interface CaseRef { c: PlannedCase; k: number; group: string; pre: ProbeSid[]; post: ProbeSid[]; stepSids: string[]; race?: { rounds: RaceRunRef[]; serial: RaceRunRef[]; repeat: RaceRunRef }; reference?: { group: string; sids: string[] } }

/** Stage 9a: the observed principal x request matrix from whole-request principal cases (see MatrixRow). */
export function authorizationMatrix(cfg: AdversaryConfig, results: readonly CaseResult[]): MatrixRow[] {
  const byReq = new Map(cfg.requests.map((r) => [r.id, r]));
  const rows: MatrixRow[] = [];
  for (const c of results) {
    const r = byReq.get(c.request_id);
    if (r === undefined) continue;
    const whole = c.family === "BASELINE" || (c.family === "IDENTITY" && c.mutation?.in === "principal");
    if (!whole) continue;
    const allowed = (r.allowed_principals ?? [r.principal]).includes(c.principal);
    const st = c.evidence.status;
    const changed = c.evidence.state_before_sha256 !== null && c.evidence.state_after_sha256 !== null && c.evidence.state_before_sha256 !== c.evidence.state_after_sha256;
    let observed: MatrixObservation;
    if (c.verdict === "NOT_PERFORMED" || st === null) observed = "NOT_OBSERVED";
    else if (st >= 200 && st <= 299) observed = (allowed && r.expect_status.includes(st)) || c.evidence.protected_value_matches > 0 || changed ? "ACCEPTED" : "ACCEPTED_UNPROVEN";
    else if (st >= 400 && st <= 499) observed = "REJECTED";
    else observed = "OTHER";
    rows.push({ principal: c.principal, request_id: r.id, method: r.method, path: r.path, declared_allowed: allowed, observed, case_id: c.case_id, verdict: c.verdict, escalation: c.escalation ?? [] });
  }
  const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  return rows.sort((a, b) => cmp(a.request_id, b.request_id) || cmp(a.principal, b.principal));
}

function emptyInput(c: PlannedCase): Parameters<typeof judge>[0] {
  return {
    expectation: c.expectation, family: c.family, request: { effect: c.effect, expect_status: [], protected_values: [], allowed: [] }, principal: c.principal,
    observation: null, state_before: null, state_after: null, baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true,
  };
}

/** The declared request of the judged step (a multi-request case carries a sequence / flow / order id as request_id). */
export const judgedRequestId = (c: PlannedCase): string => c.steps[c.judged]?.request_id ?? c.request_id;

function caseResult(c: PlannedCase, o: Pick<OracleOutcome, "verdict" | "reasons" | "evidence">): CaseResult {
  return {
    case_id: c.case_id, test_class: c.test_class, family: c.family, strategy_id: c.strategy_id, request_id: c.request_id, judged_request_id: judgedRequestId(c), principal: c.principal,
    description: c.description, expectation: c.expectation, mutation: c.mutation, verdict: o.verdict, reasons: o.reasons, evidence: o.evidence,
    ...(c.escalation !== undefined ? { escalation: c.escalation } : {}),
  };
}

/** Stage 9c: where the CDAS test CA is injected into the workspace (the target trusts it through NODE_EXTRA_CA_CERTS). */
export const TLS_CA_PATH = ".cdas-adversary/cdas-test-ca.pem";

export function evaluate(
  cfg: AdversaryConfig,
  refs: readonly CaseRef[],
  groups: readonly DriverGroupResult[],
  reasons: string[],
  effectiveBudgets?: AdversaryBudgets,
): { results: CaseResult[]; bySid: Map<string, DriverStepResult>; startedGroup: Map<string, boolean> } {
  const bySid = new Map<string, DriverStepResult>();
  const startedGroup = new Map<string, boolean>();
  const groupById = new Map<string, DriverGroupResult>();
  for (const gr of groups) {
    groupById.set(gr.id, gr);
    startedGroup.set(gr.id, gr.started);
    if (gr.reset_ok === false) reasons.push(`TARGET_RESET_FAILED: group '${gr.id}' could not start from an empty /tmp; its cases are NOT_PERFORMED`);
    else if (!gr.started) reasons.push(`TARGET_NOT_READY: group '${gr.id}' did not become ready${gr.start_log ? ` (target output: ${JSON.stringify(gr.start_log.slice(0, 300))})` : ""}`);
    for (const s of gr.steps) bySid.set(s.sid, s);
  }
  const reqById = new Map(cfg.requests.map((r) => [r.id, r]));
  const obs = (s: DriverStepResult | undefined): StepObservation | null => s === undefined ? null
    : { status: s.status, body: s.body, body_bytes: s.body_bytes, truncated: s.truncated, error: s.error, target_exited: s.target_exited, live_after: s.live_after ?? null,
      ...(s.live_status !== undefined ? { live_status: s.live_status } : {}), ...(s.live_exited !== undefined ? { live_exited: s.live_exited } : {}),
      ...(s.ready_status !== undefined ? { ready_status: s.ready_status } : {}) };
  const combined = (sids: ProbeSid[]): string | null => {
    if (sids.length === 0) return null;
    const hs = sids.map(({ sid, j }) => { const s = bySid.get(sid); const ignore = cfg.state_probes[j]!.ignore_pointers; return s === undefined ? "ERR:not-run" : stateHash(s.status, s.body, ignore); });
    return hs.some((h) => h.startsWith("ERR:")) ? null : hashJson(hs);
  };
  // Step 5 checkpoint item 7: which DECLARED probe readings around the judged step were unusable (undefined: none declared, or all usable).
  const stateUnavailable = (pre: ProbeSid[], post: ProbeSid[]): string | undefined => {
    const bad = (when: string) => ({ sid, j }: ProbeSid): string | null => {
      const s = bySid.get(sid);
      const pr = cfg.state_probes[j]!;
      if (s !== undefined && !stateHash(s.status, s.body, pr.ignore_pointers).startsWith("ERR:")) return null;
      return `probe '${pr.id}' ${when} the judged step ${s === undefined ? "was not executed" : s.status === null ? `got no response (${s.error ?? "no status"})` : `answered ${s.status}`}`;
    };
    const why = [...pre.map(bad("before")), ...post.map(bad("after"))].filter((x): x is string => x !== null);
    return why.length === 0 ? undefined : why.join("; ");
  };

  // Baselines first: their verdicts gate every mutated case for the same request.
  const baselineOk = new Map<string, boolean>();
  const out: CaseResult[] = [];
  const order = [...refs].sort((a, b) => (a.c.family === "BASELINE" ? 0 : 1) - (b.c.family === "BASELINE" ? 0 : 1));
  const done = new Map<string, CaseResult>();
  const stepOk = (w: WireRequest, sid: string | undefined): boolean => {
    // Stage 9d step 5: a kill step is no declared request; the recovery checks judge it (crash point reached, restart).
    if (w.kill === true) return true;
    const s = sid === undefined ? undefined : bySid.get(sid);
    return s !== undefined && s.error === null && s.status !== null && reqById.get(w.request_id)!.expect_status.includes(s.status);
  };
  const raceRun = (c: PlannedCase, x: RaceRunRef, invariants: boolean): RaceRun => ({
    started: startedGroup.get(x.group) === true,
    setup_ok: c.steps.every((w, i) => stepOk(w, x.setup[i])),
    members: x.members.map((sid) => { const s = bySid.get(sid); return s === undefined ? null : { status: s.status, error: s.error, target_exited: s.target_exited, sync: s.sync ?? null }; }),
    state: combined(x.probes),
    invariant_violations: !invariants ? [] : invariantViolations(c.race!.invariants, (id) => {
      const j = cfg.state_probes.findIndex((p) => p.id === id);
      const ps = x.probes.find((p) => p.j === j);
      const s = ps === undefined ? undefined : bySid.get(ps.sid);
      return s === undefined ? undefined : { status: s.status, body: s.body, entities: cfg.state_probes[j]!.entities };
    }),
  });
  // Stage 9b CROSS_SCOPE_DISTINCT: the declared cross-scope probe before and after the judged step.
  const crossScope = (r: CaseRef): ReturnType<typeof crossScopeObservation> | undefined => {
    const plan = r.c.cross_scope;
    if (plan === undefined) return undefined;
    const j = cfg.state_probes.findIndex((p) => p.id === plan.probe);
    const at = (list: ProbeSid[]): { status: number | null; body: string; truncated: boolean } | undefined => {
      const ps = list.find((x) => x.j === j);
      const st = ps === undefined ? undefined : bySid.get(ps.sid);
      return st === undefined ? undefined : { status: st.error === null ? st.status : null, body: st.body, truncated: st.truncated };
    };
    return crossScopeObservation(plan, at(r.pre), at(r.post));
  };
  // Stage 9c STATE_EQUALS: the declared probe after the judged step.
  const stateEquals = (r: CaseRef): ReturnType<typeof stateEqualsObservation> => {
    const plan = r.c.state_equals!;
    const j = cfg.state_probes.findIndex((p) => p.id === plan.probe);
    const ps = r.post.find((x) => x.j === j);
    const st = ps === undefined ? undefined : bySid.get(ps.sid);
    return stateEqualsObservation(st === undefined ? undefined : { status: st.error === null ? st.status : null, body: st.body, truncated: st.truncated }, plan.equals);
  };
  // Stage 9c TLS_REFUSED: requests the judged step's TLS stub received during the judged step and the control.
  const stubHits = (r: CaseRef): { judged: number | null; control: number | null } => {
    const c = r.c;
    const dep = Object.keys(c.steps[c.judged]!.tls_stub ?? {})[0];
    const at = (i: number | undefined): number | null => {
      if (i === undefined || dep === undefined) return null;
      const s = bySid.get(r.stepSids[i]!);
      return s?.stub_hits?.[dep] ?? null;
    };
    return { judged: at(c.judged), control: at(c.control_step) };
  };
  // Stage 9d CRASH: the judged step's in-flight polls and crash loop, and the pollution reference / follow-ups.
  const crashCase = (r: CaseRef): CrashCaseObservation => {
    const c = r.c;
    const j = bySid.get(r.stepSids[c.judged]!);
    const at = (i: number): StepObservation | null => obs(bySid.get(r.stepSids[i]!));
    const pp = c.pollution;
    return {
      during: j?.during ?? null, repeat: j?.repeat ?? null, live_ms: j?.live_ms ?? null,
      ...(pp !== undefined ? { pollution: { sentinel: pp.sentinel, ref: at(pp.ref), ref_follow: pp.ref_follow.map(at), follow: pp.follow.map(at) } } : {}),
    };
  };
  const exitsOf = new Map(groups.map((gr) => [gr.id, gr.exits ?? []]));
  // The exit the classifier describes: the one seen at the judged step, else the first not caused by CDAS at any step of the case.
  const crashRecord = (r: CaseRef): ReturnType<typeof classifyCrash> | null => {
    const c = r.c;
    if (startedGroup.get(r.group) !== true) return null;
    const sid = r.stepSids[c.judged]!;
    const exits = exitsOf.get(r.group) ?? [];
    const exit = exits.find((e) => e.observed_at === sid) ?? exits.find((e) => !e.killed_by_cdas && r.stepSids.includes(e.observed_at)) ?? null;
    const j = bySid.get(sid);
    return classifyCrash({
      exit, generator: c.crash_generator ?? null,
      request: j === undefined ? null : { error: j.error, status: j.status },
      liveness: { checked: j?.live_after !== undefined, live_after: j?.live_after ?? null, exited: j?.live_exited ?? null, live_status: j?.live_status ?? null, ready_status: j?.ready_status ?? null, latency_ms: j?.live_ms ?? null, request_timeout_ms: cfg.target.request_timeout_ms },
      repeats: j?.repeat !== undefined ? { attempts: j.repeat.attempts, exits: j.repeat.exits } : undefined,
    });
  };
  // Stage 9d step 5: what the driver reported for a restart-replay case (crash point, restart, steps before it, probes, reference run).
  const recoveryObs = (r: CaseRef): RecoveryObservation => {
    const c = r.c, p = c.recovery!;
    const at = (i: number): DriverStepResult | undefined => bySid.get(r.stepSids[i]!);
    const ignore = (probe: string): readonly string[] => cfg.state_probes.find((x) => x.id === probe)?.ignore_pointers ?? [];
    const hashOf = (probe: string) => (status: number | null, body: string): string => stateHash(status, body, ignore(probe));
    const ks = at(p.kill_step);
    const dk = ks?.dep_kill;
    const crash: RecoveryObservation["crash"] = p.crash_point === "between_steps"
      ? { point: p.crash_point, reported: ks?.kill !== undefined, fired: ks?.kill?.fired === true, reason: ks?.kill?.reason ?? null, restart: ks?.restart ?? null }
      : { point: p.crash_point, reported: dk !== undefined, fired: dk?.exited === true,
        reason: dk === undefined ? null : dk.fired !== true ? "DEPENDENCY_NOT_CALLED" : dk.exited !== true ? "TARGET_DID_NOT_EXIT_AFTER_SIGKILL" : null, restart: dk?.restart ?? null };
    const j = at(c.judged);
    const rr = p.reference, rf = r.reference;
    return {
      crash, exits: (exitsOf.get(r.group) ?? []).filter((e) => r.stepSids.includes(e.observed_at)),
      must_succeed: p.must_succeed.map((i) => { const s = at(i); return { step: i, ok: stepOk(c.steps[i]!, r.stepSids[i]), status: s?.status ?? null, error: s === undefined ? "NOT_EXECUTED" : s.error }; }),
      judged: obs(j), judged_watch: j?.exit_watch ?? null, live_ms: j?.live_ms ?? null,
      probes: (p.probe_steps ?? []).map((x) => probeReading(x.step, x.probe, x.phase, obs(at(x.step)), hashOf(x.probe), ignore(x.probe))),
      ...(p.authz !== undefined ? { authz: { pre: obs(at(p.authz.pre_check)), control: obs(at(p.authz.control)) } } : {}),
      ...(rr !== undefined && rf !== undefined ? { reference: {
        started: startedGroup.get(rf.group) === true, request: obs(bySid.get(rf.sids[rr.request]!)), request_ok: stepOk(rr.steps[rr.request]!, rf.sids[rr.request]),
        probes: rr.probe_steps.map((x) => probeReading(x.step, x.probe, x.phase, obs(bySid.get(rf.sids[x.step]!)), hashOf(x.probe), ignore(x.probe))),
      } } : {}),
    };
  };
  for (const r of order) {
    const c = r.c;
    if (!groupById.has(r.group)) {
      const ceiling = effectiveBudgets?.outer_ceiling_ms ?? 600_000;
      const why = `BUDGET_EXHAUSTED_BEFORE_REACHED: outer_ceiling_ms (${ceiling} ms)`;
      const emptyEv = judge({ ...emptyInput(c), target_started: false }).evidence;
      done.set(c.case_id, caseResult(c, { verdict: "NOT_PERFORMED", reasons: [why], evidence: emptyEv }));
      if (c.family === "BASELINE") baselineOk.set(c.request_id, false);
      continue;
    }
    const gr = groupById.get(r.group)!;
    if (c.race !== undefined && r.race !== undefined) {
      const outcome = judgeRace({
        baseline_ok: c.depends_on_baseline.every((id) => baselineOk.get(id) === true),
        rounds: r.race.rounds.map((x) => raceRun(c, x, true)), serial: r.race.serial.map((x) => raceRun(c, x, false)), serial_repeat: raceRun(c, r.race.repeat, false),
        at_most_one_success: c.race.at_most_one_success === true,
      });
      const allRaceGroups = [...r.race.rounds.map((x) => x.group), ...r.race.serial.map((x) => x.group), r.race.repeat.group];
      const cutOffRaceGroup = allRaceGroups.find((gId) => !groupById.has(gId) || groupById.get(gId)!.budget_exhausted !== undefined);
      if (cutOffRaceGroup && outcome.verdict !== "FAIL") {
        const perGroup = effectiveBudgets?.per_group_ms ?? 120_000;
        const grb = groupById.get(cutOffRaceGroup);
        const whyBudget = grb?.budget_exhausted ? `BUDGET_EXHAUSTED_BEFORE_REACHED: ${grb.budget_exhausted}` : `BUDGET_EXHAUSTED_BEFORE_REACHED: per_group_ms (${perGroup} ms)`;
        done.set(c.case_id, caseResult(c, {
          verdict: "NOT_PERFORMED",
          reasons: [whyBudget, "case incomplete (race cut off before all rounds completed)", ...outcome.reasons],
          evidence: outcome.evidence,
        }));
      } else {
        done.set(c.case_id, caseResult(c, outcome));
      }
      continue;
    }
    const judgedReq = reqById.get(c.steps[c.judged]!.request_id)!;
    const priorOk = c.steps.slice(0, c.judged).every((w, i) => stepOk(w, r.stepSids[i]));
    const rec = c.recovery;
    // Stage 9d step 5: a derived restart-replay case is judged by its source oracle (source family and variant); kill steps are not steps of it.
    const fam = rec?.source?.family ?? c.family;
    const variant = rec?.source !== undefined ? rec.source.variant : c.mutation?.variant;
    const allSids = r.stepSids.filter((_sid, i) => c.steps[i]!.kill !== true);
    const baselineAll = c.depends_on_baseline.every((id) => baselineOk.get(id) === true);
    if (rec !== undefined && rec.kind !== "derived") {
      const x = recoveryObs(r);
      const base = judge({ ...emptyInput(c), observation: obs(bySid.get(r.stepSids[c.judged]!)) }).evidence;
      const o = withRecovery(judgeRecovery(rec, x, { baseline_ok: baselineAll, target_started: startedGroup.get(r.group) === true }, base), rec, x);
      done.set(c.case_id, caseResult(c, attachCrashEvidence(o, crashRecord(r))));
      continue;
    }
    const outcome = judge({
      expectation: c.expectation, family: fam,
      // the case's effect, not the request's: an undeclared METHOD on a read path is judged as a write against the state probes
      request: { effect: c.effect, expect_status: judgedReq.expect_status, protected_values: judgedReq.protected_values, allowed: judgedReq.allowed_principals ?? [judgedReq.principal] },
      extra_protected: c.extra_protected, degraded_status: c.degraded_status, view_check: c.view_check,
      all_steps: fam === "APPROVAL" || c.expectation === "IDEMPOTENT_REPEAT" ? allSids.map((sid) => obs(bySid.get(sid))) : undefined,
      prior_required: c.prior_required, accept_rule: c.accept_rule, fail_code: c.fail_code,
      cross_scope: c.expectation === "CROSS_SCOPE_DISTINCT" ? crossScope(r) : undefined,
      state_equals: c.state_equals !== undefined ? stateEquals(r) : undefined,
      stub_hits: c.expectation === "TLS_REFUSED" ? stubHits(r) : undefined,
      headers_show: c.headers_show, transport: c.headers_show !== undefined ? bySid.get(r.stepSids[c.judged]!)?.transport ?? null : undefined,
      control: c.control_step !== undefined ? obs(bySid.get(r.stepSids[c.control_step]!)) : undefined,
      oob: c.oob !== undefined ? { sentinel: c.oob.sentinel, prime: obs(bySid.get(r.stepSids[c.oob.prime]!)), control: obs(bySid.get(r.stepSids[c.oob.control]!)) } : undefined,
      crash_case: c.family === "CRASH" && rec === undefined ? crashCase(r) : undefined,
      reuse: fam === "TOKEN" && variant?.startsWith("reuse:") === true,
      strip_all: fam === "CREDENTIAL" && variant === "removed",
      principal: c.steps[c.judged]!.principal,
      observation: obs(bySid.get(r.stepSids[c.judged]!)),
      state_before: combined(r.pre), state_after: combined(r.post), state_unavailable: stateUnavailable(r.pre, r.post),
      baseline_ok: baselineAll,
      target_started: startedGroup.get(r.group) === true, error_code_pointer: cfg.target.error_code_pointer, prior_steps_ok: priorOk,
    });
    if (c.family === "BASELINE") baselineOk.set(c.request_id, outcome.verdict === "PASS");
    // Stage 9d step 5: the recovery checks are added on top of the source oracle's outcome (they never turn a FAIL/INCONCLUSIVE into a PASS).
    const judged = rec !== undefined ? withRecovery(outcome, rec, recoveryObs(r)) : outcome;
    // Stage 9d (R4): the classifier runs after the verdict and its record is attached as evidence only.
    const isCheckExecuted = (sid: string): boolean => bySid.has(sid);
    const allExpectedSids = [...r.stepSids, ...r.pre.map((p) => p.sid), ...r.post.map((p) => p.sid)];
    const unreachedSids = allExpectedSids.filter((sid) => !isCheckExecuted(sid));
    const isCutOffPartway = gr.budget_exhausted !== undefined && unreachedSids.length > 0;

    let finalOutcome = judged;
    if (isCutOffPartway) {
      const perGroup = effectiveBudgets?.per_group_ms ?? 120_000;
      const whyBudget = `BUDGET_EXHAUSTED_BEFORE_REACHED: ${gr.budget_exhausted ?? `per_group_ms (${perGroup} ms)`}`;
      if (judged.verdict === "FAIL") {
        finalOutcome = {
          ...judged,
          reasons: [...judged.reasons, whyBudget],
        };
      } else {
        const verifiedSids = allExpectedSids.filter((sid) => isCheckExecuted(sid));
        finalOutcome = {
          verdict: "NOT_PERFORMED" as Verdict,
          reasons: [
            whyBudget,
            `case incomplete (no FAIL among finished checks, unfinished checks remain); verified: ${verifiedSids.length ? verifiedSids.join(", ") : "none"}; not reached: ${unreachedSids.length ? unreachedSids.join(", ") : "none"}`,
            ...judged.reasons,
          ],
          evidence: judged.evidence,
        };
        if (c.family === "BASELINE") baselineOk.set(c.request_id, false);
      }
    }

    done.set(c.case_id, caseResult(c, c.family === "CRASH" ? attachCrashEvidence(finalOutcome, crashRecord(r)) : finalOutcome));
  }
  for (const r of refs) out.push(done.get(r.c.case_id)!);
  return { results: out, bySid, startedGroup };
}

/**
 * Fail closed: a run whose containment probe or container removal was not verified yields no verdict that could be read as a
 * pass. The original results are returned in `unadmitted` so nothing is lost.
 */
export function gateAdmission(results: CaseResult[], cleanupVerified: boolean, probeOk: boolean): { results: CaseResult[]; unadmitted: CaseResult[] | null; why: string | null } {
  if (cleanupVerified && probeOk) return { results, unadmitted: null, why: null };
  const why = !cleanupVerified ? "container removal was not verified" : "an isolation probe check failed";
  return { results, unadmitted: null, why };
}

function tally(cases: readonly CaseResult[]): Record<Verdict, number> {
  const t = zeroVerdicts();
  for (const c of cases) t[c.verdict]++;
  return t;
}

function classSummaries(cases: readonly CaseResult[]): ClassSummary[] {
  return TEST_CLASSES.map((tc) => {
    const mine = cases.filter((c) => c.test_class === tc);
    const unimpl = UNIMPLEMENTED_CLASSES[tc] ?? null;
    const v = tally(mine);
    const executed = v.PASS + v.FAIL + v.INCONCLUSIVE;
    const oracleOnly = CLASS_NOTES[tc] !== undefined && mine.length === 0;
    const coverage: CoverageStatus = unimpl !== null ? "UNIMPLEMENTED" : executed > 0 ? "EXERCISED" : oracleOnly ? "ORACLE_ONLY" : "NOT_EXERCISED";
    const reason = unimpl
      ?? (executed > 0 ? null : mine.length > 0 ? "cases were generated but none were executed (see the run reasons)"
        : CLASS_NOTES[tc] ?? NO_CASE_REASONS[tc] ?? "no declaration in the repository generated a case of this class");
    return {
      test_class: tc, implemented: unimpl === null, coverage, exercised: coverage === "EXERCISED", generated: mine.length, executed,
      passed: v.PASS, failed: v.FAIL, inconclusive: v.INCONCLUSIVE, not_performed: v.NOT_PERFORMED, cases: mine.length, verdicts: v, reason,
    };
  });
}

/** Stage 16a: crash-under-scan findings and incomplete-coverage reasons from the hold group, then the summary. */
function finishOwasp(rec: OwaspScanRecord, hold: DriverGroupResult | undefined): OwaspScanRecord {
  rec.findings.push(...holdCrashFindings(hold));
  rec.reasons.push(...holdReasons(hold));
  if (rec.reasons.length > 0 && rec.status === "PERFORMED") rec.status = "PARTIAL";
  rec.summary = summarize(rec.findings);
  return rec;
}
