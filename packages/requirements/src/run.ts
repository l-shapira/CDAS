import { DEFAULT_LIMITS, hashJson } from "@cdas/core";
import type { SpecRequest } from "@cdas/findings";
import { bindingHash, computeBinding, type ScopeSpec } from "@cdas/store";
import {
  buildInventory, buildPatternCatalog, createReader, DEFAULT_INVENTORY_SCOPE, defaultPolicy, prepareInputs, REPO_INTEL_TOOL, TOOL_ID,
  type InventoryCapture, type LoadedPolicy,
} from "@cdas/repo-intel";
import { challengePlan } from "./challenge.js";
import { evidenceFrom } from "./evidence.js";
import { loadPlan, loadRequirements, type ArtifactSource, type LoadedArtifact } from "./load.js";
import { analyzeRequirements } from "./requirements.js";
import {
  PLAN_FILE_PATH, REQUIREMENTS_FILE_PATH, OUTCOME_DELTA_SCHEMA, PLAN_CHALLENGE_SCHEMA, PlanChallengeSchema, type PlanChallenge, type RuleOutcome,
} from "./schemas.js";
import { PLAN_RULE_IDS, PLAN_RULES, VOCAB_VERSION, vocabHash } from "./vocab.js";

export const REQUIREMENTS_TOOL_ID = "cdas.requirements@stage-7";

export interface PlanChallengeOptions {
  scope?: ScopeSpec;
  policy?: LoadedPolicy;
  /** Explicit plan path (root-relative). Allowed only when bound and in scope; never combined with `.cdas/plan.json`. */
  planPath?: string | null;
}

/**
 * The Stage 7 context component that is bound into the subject binding (`components.context`). A change to the tool id,
 * the vocabulary (rules, assertions, queries), or either artifact path therefore changes `binding_hash`.
 */
export function challengeContextComponent(c: { tool: string; vocabulary_hash: string; requirements_path: string; plan_path: string }): string {
  return hashJson({ stage: "7", tool: c.tool, vocabulary_hash: c.vocabulary_hash, requirements_path: c.requirements_path, plan_path: c.plan_path });
}

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const NON_BLOCKING = new Set(["PASS", "NOT_APPLICABLE", "WAIVED"]);
const report = (a: LoadedArtifact<unknown>) => ({
  path: a.path, status: a.status, file_sha256: a.file_sha256, content_digest: a.content_digest, errors: a.errors,
});

/**
 * Plan challenge over one bound subject. Nothing is executed: the repository is read through the scope-checked,
 * hash-verified reader and analysed with the existing syntax-only Stage 4a/4b analyses. A missing, blocked, stale or
 * conflicting input never yields PASS; the affected checks are NOT_PERFORMED and block readiness.
 */
export function runPlanChallenge(root: string, opts: PlanChallengeOptions = {}): PlanChallenge {
  let cap: InventoryCapture | null = null;
  const scope = opts.scope ?? DEFAULT_INVENTORY_SCOPE;
  const bindLimits = DEFAULT_LIMITS;
  const prepared = prepareInputs(root, bindLimits, opts.policy ?? defaultPolicy());
  const context = challengeContextComponent({
    tool: REQUIREMENTS_TOOL_ID, vocabulary_hash: vocabHash(), requirements_path: REQUIREMENTS_FILE_PATH, plan_path: opts.planPath ?? PLAN_FILE_PATH,
  });
  const binding = computeBinding({
    root, scope, limits: bindLimits, env: {},
    components: { rule_set: prepared.rule_set_component, policy: prepared.policy_component, context, config: hashJson({ tool: TOOL_ID, requirements: REQUIREMENTS_TOOL_ID }) },
    tools: [{ name: REPO_INTEL_TOOL, version: TOOL_ID }, { name: "cdas.requirements", version: REQUIREMENTS_TOOL_ID }],
  });
  const inventory = buildInventory(root, binding, prepared, (c) => { cap = c; });
  if (cap === null) throw new Error("inventory did not produce intermediate results");
  const capture: InventoryCapture = cap;
  const reader = createReader(root, binding);
  const shas = new Map(binding.files.map((f) => [f.path, f.sha256]));
  const src: ArtifactSource = { has: (p) => reader.has(p), read: (p) => reader.read(p), sha256: (p) => shas.get(p) ?? null };

  const requirements = loadRequirements(src);
  const plan = loadPlan(src, opts.planPath ?? null);
  const patternIds = buildPatternCatalog(inventory.endpoints).patterns.map((p) => p.pattern_id);
  const ev = evidenceFrom(inventory, capture, patternIds);

  const blockers: string[] = [];
  const gaps: PlanChallenge["gaps"] = [];
  const requirementChecks: RuleOutcome[] = [];
  let planRules: RuleOutcome[] = [];
  let counterfactuals: PlanChallenge["counterfactuals"] = [];
  let specs: SpecRequest[] = [];
  let limits: string[] = [];
  let traceabilityDigest: string | null = null;
  let coverageDigest: string | null = null;

  const planUsable = plan.status === "VALID" && plan.value !== null;
  const reqUsable = requirements.status === "VALID" && requirements.value !== null;
  let digestMatches: boolean | null = null;
  if (reqUsable && planUsable) digestMatches = plan.value!.requirements_digest === requirements.content_digest;

  if (!reqUsable) {
    blockers.push(`REQUIREMENTS_${requirements.status}: ${requirements.path}`);
    gaps.push({
      gap_id: "GAP-REQUIREMENTS-ARTIFACT", area: "requirements", status: requirements.status === "ABSENT" ? "NEEDS_SPECIFICATION" : "NOT_PERFORMED",
      reason: requirements.status === "ABSENT"
        ? `${requirements.path} is absent. CDAS never derives requirements from prose; an external caller must supply the structured file.`
        : `${requirements.path} is blocked (${requirements.errors.map((e) => e.code).join(", ")}); nothing is used from a blocked artifact.`,
    });
  }
  if (!planUsable) {
    blockers.push(`PLAN_${plan.status}: ${plan.path}`);
    gaps.push({
      gap_id: "GAP-PLAN-ARTIFACT", area: "plan", status: plan.status === "ABSENT" ? "NEEDS_SPECIFICATION" : "NOT_PERFORMED",
      reason: plan.status === "ABSENT"
        ? `${plan.path} is absent. CDAS never derives a plan from prose; an external caller must supply the structured file.`
        : `${plan.path} is blocked (${plan.errors.map((e) => e.code).join(", ")}); nothing is used from a blocked artifact.`,
    });
  }

  if (reqUsable) {
    const a = analyzeRequirements(requirements.value!, digestMatches === false ? null : plan.value, ev, requirements.path);
    requirementChecks.push(...a.checks);
    gaps.push(...a.gaps);
    traceabilityDigest = a.traceability.digest;
    coverageDigest = a.coverage.digest;
    limits = [...a.limits];
  }

  if (digestMatches === false) {
    blockers.push("PLAN_STALE_REQUIREMENTS_DIGEST");
    requirementChecks.push({
      rule_id: "CDAS-PLAN-REQUIREMENTS-DIGEST", subject: plan.value!.plan_id, status: "FAIL", blocking: true, evidence_basis: "FILE_BOUND",
      reason: `Plan ${plan.value!.plan_id} was authored against requirements digest ${plan.value!.requirements_digest}, but ${requirements.path} now has digest ${requirements.content_digest}. The plan is stale; it is not interpreted and must be re-authored or re-confirmed.`,
      locations: [{ path: plan.path, line: null, column: null, symbol: null }],
    });
  }

  if (reqUsable && planUsable && digestMatches === true) {
    const c = challengePlan({ plan: plan.value!, planPath: plan.path, requirements: requirements.value!, evidence: ev, scope: binding.scope });
    planRules = c.plan_rules;
    counterfactuals = c.counterfactuals;
    specs = c.specification_requests;
    gaps.push(...c.gaps);
    limits = [...new Set([...limits, ...c.limits])];
  } else {
    const why = !reqUsable || !planUsable ? "a required input artifact is not VALID" : "the plan is stale against the requirements digest";
    planRules = PLAN_RULE_IDS.map((id) => ({
      rule_id: id, subject: null, status: "NOT_PERFORMED" as const, blocking: true, evidence_basis: "DECLARED_ONLY",
      reason: `${PLAN_RULES[id].title}: not performed because ${why}.`, locations: [],
    }));
  }

  const outcomeDeltas: PlanChallenge["outcome_deltas"] = !reqUsable ? [] : [...requirements.value!.outcomes].sort((a, b) => cmp(a.outcome_id, b.outcome_id)).map((o) => ({
    schema: OUTCOME_DELTA_SCHEMA as typeof OUTCOME_DELTA_SCHEMA, outcome_id: o.outcome_id, expected: o.expected,
    observed: { status: "NOT_PERFORMED" as const, value: null, reason: "Stage 7 executes nothing; observed outcomes are produced by the Stage 8 sandbox run." },
    delta: [], evidence: [], status: "NOT_PERFORMED" as const,
  }));
  gaps.push({ gap_id: "GAP-OBSERVED-OUTCOMES", area: "observed outcomes", status: "NOT_PERFORMED", reason: "No repository code, test or build was executed; observed outcomes remain NOT_PERFORMED until Stage 8." });

  const failed = (r: { status: string; blocking: boolean }): boolean => r.blocking && !NON_BLOCKING.has(r.status);
  for (const r of [...requirementChecks, ...planRules]) if (failed(r)) blockers.push(`${r.rule_id}${r.subject ? `:${r.subject}` : ""} ${r.status}`);
  for (const s of specs) if (s.status === "OPEN") blockers.push(`${s.request_id} OPEN`);
  // Fail closed: only a PASS counterfactual satisfies readiness. FAIL, INCONCLUSIVE and NOT_PERFORMED all block, and the
  // precise status stays in the result (uncertainty is never converted into FAIL).
  for (const c of counterfactuals) if (c.status !== "PASS") blockers.push(`${c.assumption_id} counterfactual ${c.status}`);
  const uniqueBlockers = [...new Set(blockers)].sort(cmp);

  const body = {
    schema: PLAN_CHALLENGE_SCHEMA as typeof PLAN_CHALLENGE_SCHEMA,
    stage: "7" as const,
    tool: REQUIREMENTS_TOOL_ID,
    vocabulary: { version: VOCAB_VERSION, hash: vocabHash() },
    inputs: {
      requirements: report(requirements), plan: report(plan),
      subject_hash: binding.subject_hash, binding_hash: bindingHash(binding), context_component: context,
      plan_requirements_digest_matches: digestMatches,
    },
    bound: {
      plan: planUsable ? { path: plan.path, file_sha256: plan.file_sha256!, content_digest: plan.content_digest! } : null,
      requirements: reqUsable ? { path: requirements.path, file_sha256: requirements.file_sha256!, content_digest: requirements.content_digest! } : null,
      traceability_digest: traceabilityDigest, coverage_digest: coverageDigest,
    },
    requirement_checks: requirementChecks,
    plan_rules: planRules,
    counterfactuals,
    specification_requests: specs,
    outcome_deltas: outcomeDeltas,
    gaps: gaps.sort((a, b) => cmp(a.gap_id, b.gap_id)),
    limits: [...new Set([
      ...limits,
      "READY states only that the Stage 7 inputs are complete and consistent; it is not a PASS and authorizes no gate.",
      "Observed outcomes are NOT_PERFORMED until Stage 8; no repository code, test or build is executed.",
    ])].sort(cmp),
    readiness: { verdict: uniqueBlockers.length === 0 ? ("READY" as const) : ("NOT_READY" as const), blockers: uniqueBlockers },
    execution: "NONE: no repository code, test or build was executed" as const,
    authority: "NONE: this report authorizes no gate, waives nothing and converts no prose into a requirement or plan" as const,
  };
  return PlanChallengeSchema.parse({ ...body, digest: hashJson(body) });
}

export interface ChallengeFreshness { fresh: boolean; reasons: string[] }

export interface ChallengeCurrentState {
  subject_hash: string;
  binding_hash: string;
  vocabulary_hash: string;
  plan_content_digest: string | null;
  requirements_content_digest: string | null;
}

/** The state a fresh run of the challenge would bind to (reads the repository; executes nothing). */
export function currentChallengeState(root: string, opts: PlanChallengeOptions = {}): ChallengeCurrentState {
  const c = runPlanChallenge(root, opts);
  return {
    subject_hash: c.inputs.subject_hash, binding_hash: c.inputs.binding_hash, vocabulary_hash: c.vocabulary.hash,
    plan_content_digest: c.bound.plan?.content_digest ?? null, requirements_content_digest: c.bound.requirements?.content_digest ?? null,
  };
}

/**
 * Dependent evidence records the binding it was produced against (§48.21). A material change to the bound subject,
 * the Stage 7 context (tool, vocabulary, artifact paths), the plan or the requirements invalidates it; there is no new
 * state-machine state for this.
 */
export function assessChallengeFreshness(challenge: PlanChallenge, current: ChallengeCurrentState): ChallengeFreshness {
  const reasons: string[] = [];
  if (challenge.inputs.subject_hash !== current.subject_hash) reasons.push("SUBJECT_CHANGED");
  if (challenge.inputs.binding_hash !== current.binding_hash) reasons.push("BINDING_CHANGED");
  if (challenge.vocabulary.hash !== current.vocabulary_hash) reasons.push("VOCABULARY_CHANGED");
  if ((challenge.bound.plan?.content_digest ?? null) !== current.plan_content_digest) reasons.push("PLAN_CHANGED");
  if ((challenge.bound.requirements?.content_digest ?? null) !== current.requirements_content_digest) reasons.push("REQUIREMENTS_CHANGED");
  return { fresh: reasons.length === 0, reasons };
}
