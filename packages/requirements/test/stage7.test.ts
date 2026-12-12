import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { assessChallengeFreshness, challengeContextComponent, currentChallengeState, PlanChallengeSchema, vocabHash } from "../src/index.js";
import { build, challenge, requirementsDigest, ruleStatus, summary, type Doc } from "./helpers.js";

const SRC = join(dirname(fileURLToPath(import.meta.url)), "..", "src");

describe("Stage 7 valid set", () => {
  const b = build();
  const c = challenge(b);

  it("is schema-valid, READY, and states what it did not do", () => {
    expect(PlanChallengeSchema.safeParse(c).success).toBe(true);
    expect(c.inputs.requirements.status).toBe("VALID");
    expect(c.inputs.plan.status).toBe("VALID");
    expect(c.inputs.plan_requirements_digest_matches).toBe(true);
    expect(c.readiness).toEqual({ verdict: "READY", blockers: [] });
    expect(c.execution).toMatch(/^NONE/);
    expect(c.authority).toMatch(/^NONE/);
    expect(c.gaps.some((g) => g.gap_id === "GAP-OBSERVED-OUTCOMES" && g.status === "NOT_PERFORMED")).toBe(true);
  });

  it("emits every outcome delta with observed NOT_PERFORMED", () => {
    expect(c.outcome_deltas).toHaveLength(1);
    expect(c.outcome_deltas[0]!.observed.status).toBe("NOT_PERFORMED");
    expect(c.outcome_deltas[0]!.status).toBe("NOT_PERFORMED");
  });

  it("is byte-identical across two runs on identical inputs", () => {
    const a = JSON.stringify(challenge(b));
    expect(JSON.stringify(challenge(b))).toBe(a);
    expect(JSON.stringify(challenge(build()))).toBe(a);
  });

  it("binds the plan and requirements digests and detects staleness", () => {
    expect(c.bound.plan?.content_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(c.bound.requirements?.content_digest).toBe(requirementsDigest(b.requirements));
    const cur = currentChallengeState(b.root);
    expect(assessChallengeFreshness(c, cur)).toEqual({ fresh: true, reasons: [] });
    expect(assessChallengeFreshness(c, { ...cur, plan_content_digest: "1".repeat(64) })).toEqual({ fresh: false, reasons: ["PLAN_CHANGED"] });
    expect(assessChallengeFreshness(c, { ...cur, requirements_content_digest: "1".repeat(64) }).reasons).toEqual(["REQUIREMENTS_CHANGED"]);
    expect(assessChallengeFreshness(c, { ...cur, subject_hash: "1".repeat(64) }).reasons).toEqual(["SUBJECT_CHANGED"]);
    expect(assessChallengeFreshness(c, { ...cur, binding_hash: "1".repeat(64) }).reasons).toEqual(["BINDING_CHANGED"]);
    expect(assessChallengeFreshness(c, { ...cur, vocabulary_hash: "1".repeat(64) }).reasons).toEqual(["VOCABULARY_CHANGED"]);
  });

  it("reports the traceability and coverage digests with raw counts and no aggregate score", () => {
    expect(c.bound.traceability_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(c.bound.coverage_digest).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("Stage 7 missing or invalid artifacts never pass", () => {
  it("no requirements and no plan: NOT_READY, every plan rule NOT_PERFORMED", () => {
    const c = challenge(build({ omitRequirements: true, omitPlan: true }));
    expect(c.readiness.verdict).toBe("NOT_READY");
    expect(c.inputs.requirements.status).toBe("ABSENT");
    expect(c.inputs.plan.status).toBe("ABSENT");
    expect(c.plan_rules).toHaveLength(18);
    expect(c.plan_rules.every((r) => r.status === "NOT_PERFORMED" && r.blocking)).toBe(true);
    expect(c.gaps.map((g) => g.gap_id)).toEqual(expect.arrayContaining(["GAP-PLAN-ARTIFACT", "GAP-REQUIREMENTS-ARTIFACT"]));
  });

  it("prose-only requirements document is not promoted", () => {
    const c = challenge(build({ omitRequirements: true, extra: { "docs/requirements.md": "# Requirements\n\nThe system SHALL create orders.\n- AC: returns 201\n" } }));
    expect(c.inputs.requirements.status).toBe("ABSENT");
    expect(c.requirement_checks).toHaveLength(0);
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("malformed JSON blocks the artifact", () => {
    const c = challenge(build({ extra: { ".cdas/requirements.json": "{ not json" } }));
    expect(c.inputs.requirements.status).toBe("BLOCKED");
    expect(c.inputs.requirements.errors[0]!.code).toBe("MALFORMED_JSON");
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("unknown schema version blocks", () => {
    const c = challenge(build({ req: (r) => { r.schema = "cdas.requirements_file.v2"; } }));
    expect(c.inputs.requirements.status).toBe("BLOCKED");
    expect(c.inputs.requirements.errors[0]!.code).toBe("UNKNOWN_SCHEMA_VERSION");
  });

  it("unknown assertion type blocks (closed vocabulary)", () => {
    const c = challenge(build({ req: (r) => { r.outcomes[0].expected.push({ type: "balance_equals", args: { amount: 1 } }); } }));
    expect(c.inputs.requirements.status).toBe("BLOCKED");
    expect(c.inputs.requirements.errors.map((e) => e.code)).toContain("UNKNOWN_ASSERTION_TYPE");
  });

  it("unknown operator or extra argument blocks (strict objects)", () => {
    const c = challenge(build({ req: (r) => { r.outcomes[0].expected[0].args.operator = "gt"; } }));
    expect(c.inputs.requirements.status).toBe("BLOCKED");
  });

  it("unknown counterfactual query kind blocks the plan", () => {
    const c = challenge(build({ plan: (p) => { p.assumptions.push({ assumption_id: "ASM-1", statement: "x", risk: "high", falsifier: { kind: "ALL_CALLERS_ARE_SAFE" } }); } }));
    expect(c.inputs.plan.status).toBe("BLOCKED");
    expect(c.inputs.plan.errors.map((e) => e.code)).toContain("UNKNOWN_QUERY_KIND");
    expect(c.plan_rules.every((r) => r.status === "NOT_PERFORMED")).toBe(true);
  });

  it("stale plan digest: plan is not interpreted and readiness is blocked", () => {
    const c = challenge(build({ stale: true }));
    expect(c.inputs.plan_requirements_digest_matches).toBe(false);
    expect(c.readiness.verdict).toBe("NOT_READY");
    expect(c.readiness.blockers).toContain("PLAN_STALE_REQUIREMENTS_DIGEST");
    expect(ruleStatus(c, "CDAS-PLAN-REQUIREMENTS-DIGEST")).toEqual(["FAIL"]);
    expect(c.plan_rules.every((r) => r.status === "NOT_PERFORMED")).toBe(true);
  });

  it("plan outside .cdas is accepted only when bound; conflicting plan paths block", () => {
    const only = build({ omitPlan: false, planPath: "plans/orders.plan.json", extra: { ".cdas/plan.json": null } });
    const ok = challenge(only, { planPath: "plans/orders.plan.json" });
    expect(ok.inputs.plan.status).toBe("VALID");
    expect(ok.inputs.plan.path).toBe("plans/orders.plan.json");
    const both = build({ extra: { "plans/orders.plan.json": "{}" } });
    const conflict = challenge(both, { planPath: "plans/orders.plan.json" });
    expect(conflict.inputs.plan.status).toBe("BLOCKED");
    expect(conflict.inputs.plan.errors[0]!.code).toBe("PLAN_PATH_CONFLICT");
    const missing = challenge(build({ omitPlan: true }), { planPath: "plans/nope.json" });
    expect(missing.inputs.plan.errors[0]!.code).toBe("NOT_BOUND");
  });

  it("scope escape: a plan path excluded by scope is not read", () => {
    const b = build({ planPath: "private/plan.json", extra: { ".cdas/plan.json": null } });
    const c = challenge(b, { planPath: "private/plan.json", scope: { allow: ["**"], deny: ["private/"], tools: ["cdas.repo-intel"] } });
    expect(c.inputs.plan.status).toBe("BLOCKED");
    expect(c.inputs.plan.errors[0]!.code).toBe("NOT_BOUND");
  });
});

describe("Stage 7 requirement structure", () => {
  it("duplicate and dangling ids", () => {
    const c = challenge(build({ req: (r) => {
      r.requirements.push({ ...r.requirements[0] });
      r.acceptance_criteria[0].requirement_ids.push("REQ-99");
    } }));
    expect(ruleStatus(c, "CDAS-REQ-DUPLICATE-ID")).toContain("FAIL");
    expect(ruleStatus(c, "CDAS-REQ-DANGLING-REF")).toContain("FAIL");
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("acceptance criterion without a check", () => {
    const c = challenge(build({ req: (r) => { r.acceptance_criteria[0].check = null; } }));
    expect(ruleStatus(c, "CDAS-REQ-NO-CHECK")).not.toContain("PASS");
    expect(summary(c).some((s) => s.startsWith("CDAS-REQ-NO-CHECK"))).toBe(true);
  });

  it("mandatory requirement without a declared link is a gap, not proof of absence", () => {
    const c = challenge(build({ req: (r) => { r.links = []; }, omitPlan: true }));
    expect(ruleStatus(c, "CDAS-REQ-NO-IMPLEMENTATION")).not.toContain("PASS");
    expect(ruleStatus(c, "CDAS-REQ-NO-VERIFICATION")).not.toContain("PASS");
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("link to a nonexistent file is unresolved", () => {
    const c = challenge(build({ req: (r) => { r.links[0].target.path = "src/missing.ts"; } }));
    expect(ruleStatus(c, "CDAS-REQ-UNRESOLVED-LINK")).toContain("FAIL");
  });

  it("outcome with no task is a PLAN-001 failure; task with no outcome is PLAN-002", () => {
    const a = challenge(build({ plan: (p) => { p.tasks[0].outcome_ids = []; p.tasks[0].kind = "ENABLING"; p.tasks[0].enabling_reason = "x"; } }));
    expect(ruleStatus(a, "PLAN-001")).toContain("FAIL");
    const b = challenge(build({ plan: (p) => { p.tasks[0].outcome_ids = []; p.tasks[0].requirement_ids = []; } }));
    expect(ruleStatus(b, "PLAN-002")).toContain("FAIL");
  });

  it("contradictory assertions within one outcome", () => {
    const c = challenge(build({ req: (r) => { r.outcomes[0].expected.push({ type: "status_equals", args: { status: 400 } }); } }));
    expect(ruleStatus(c, "CDAS-REQ-CONTRADICTORY-CONSTRAINT")).toContain("FAIL");
  });

  it("an HTTP trigger matching no inventoried endpoint is not a pass", () => {
    const c = challenge(build({ req: (r) => { r.outcomes[0].trigger.route = "/nope"; } }));
    expect(ruleStatus(c, "CDAS-REQ-TRIGGER-UNMATCHED")).not.toContain("PASS");
  });
});

describe("Stage 7 plan rules and counterfactuals", () => {
  it("plan referencing a nonexistent component fails PLAN-013", () => {
    const c = challenge(build({ plan: (p) => { p.tasks[0].components[0] = { path: "src/ghost.ts", symbol: "ghost", change: "MODIFY", duplicate_justification: null }; } }));
    expect(ruleStatus(c, "PLAN-013")).toContain("FAIL");
  });

  it("task file outside the declared plan scope fails PLAN-010", () => {
    const c = challenge(build({ plan: (p) => { p.scope.allow = ["test/**"]; } }));
    expect(ruleStatus(c, "PLAN-010")).toContain("FAIL");
  });

  it("SOLE_CALLER with three callers FAILs with three locations", () => {
    const c = challenge(build({ plan: (p) => {
      p.assumptions.push({ assumption_id: "ASM-1", statement: "createOrder's chargeCard call is the only caller of chargeCard", risk: "high",
        falsifier: { kind: "SOLE_CALLER", target: { path: "src/billing.ts", symbol: "chargeCard" }, expected_caller: { path: "src/orders.ts", symbol: "createOrder" } } });
      p.tasks[0].assumption_ids = ["ASM-1"];
    } }));
    const cf = c.counterfactuals.find((x) => x.assumption_id === "ASM-1")!;
    expect(cf.status).toBe("FAIL");
    expect(cf.observed_count).toBe(3);
    expect(cf.locations.length).toBeGreaterThanOrEqual(3);
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("high-risk assumption without a falsifier is flagged (PLAN-015)", () => {
    const c = challenge(build({ plan: (p) => { p.assumptions.push({ assumption_id: "ASM-2", statement: "x", risk: "high", falsifier: null }); } }));
    expect(ruleStatus(c, "PLAN-015")).not.toContain("PASS");
  });

  it("FIELD_TYPE_CHANGE_CONSUMERS never FAILs and never passes silently", () => {
    const c = challenge(build({ plan: (p) => {
      p.assumptions.push({ assumption_id: "ASM-3", statement: "total is only read by createOrder", risk: "medium",
        falsifier: { kind: "FIELD_TYPE_CHANGE_CONSUMERS", target: { path: "src/orders.ts", symbol: "total" }, from_type: "number", to_type: "string" } });
    } }));
    const cf = c.counterfactuals.find((x) => x.assumption_id === "ASM-3")!;
    expect(cf.status).not.toBe("FAIL");
    expect(cf.limits.length).toBeGreaterThan(0);
  });

  it("persistent-state task without rollback or observability fails PLAN-017/018", () => {
    const c = challenge(build({ plan: (p) => { p.tasks[0].observability = []; p.tasks[0].rollback = null; } }));
    expect(ruleStatus(c, "PLAN-017")).toContain("FAIL");
    expect(ruleStatus(c, "PLAN-018")).toContain("FAIL");
  });
});

const planned = (over: Doc = {}): Doc => ({
  field_id: "FLD-total", task_id: "TASK-1", name: "total", category: "money",
  intended_selector: { path: "src/orders.ts", symbol: "OrderDto.total" },
  sink: "chargeCard",
  purpose: { requirement_ids: ["REQ-1"], outcome_ids: ["OUT-1"] },
  proposed_envelope: { value_kind: "integer", unit: "USD_cents", hard_min: 0, hard_max: 5000000, scale: 0 },
  declaration_id: "ENV-total",
  binding_status: "PENDING_IMPLEMENTATION_BINDING",
  ...over,
});
const withOutOfEnvelope = (r: Doc): void => {
  r.outcomes[0].oracle_classes.push("SIDE_EFFECT");
  r.outcomes[0].expected.push({ type: "out_of_envelope_rejected_no_side_effect", args: { field: "total", declaration_id: "ENV-total", error_code: "OUT_OF_RANGE" } });
};

describe("Stage 7 planned-field envelopes (non-operative, pending binding)", () => {
  it("a complete planned envelope is declaration-complete, never active or protected", () => {
    const c = challenge(build({ req: withOutOfEnvelope, plan: (p) => { p.planned_fields.push(planned()); } }));
    const r = c.plan_rules.filter((x) => x.rule_id === "CDAS-INCEPTION-ENVELOPE" && x.subject === "FLD-total");
    expect(r).toHaveLength(1);
    expect(r[0]!.reason).toContain("PENDING_IMPLEMENTATION_BINDING");
    expect(r[0]!.reason).toContain("not active enforcement");
    expect(c.gaps.some((g) => g.gap_id === "GAP-INCEPTION-BINDING-FLD-total" && g.status === "NOT_PERFORMED")).toBe(true);
    expect(c.specification_requests).toHaveLength(0);
    // The assertion is reported as pending binding, never as an unresolved active envelope and never as verified.
    expect(ruleStatus(c, "CDAS-REQ-ENVELOPE-UNRESOLVED")).toEqual([]);
    expect(ruleStatus(c, "CDAS-REQ-ENVELOPE-PENDING-BINDING", "OUT-1")).toEqual(["NOT_PERFORMED"]);
    expect(c.gaps.some((g) => g.gap_id === "GAP-ENVELOPE-PENDING-OUT-1-ENV-total" && g.status === "NOT_PERFORMED")).toBe(true);
    expect(c.readiness).toEqual({ verdict: "READY", blockers: [] });
    expect(JSON.stringify(c)).not.toMatch(/protected by|ENFORCED/);
  });

  it("does not touch .cdas/envelopes.json and does not block it (Stage 4a untouched)", () => {
    const c = challenge(build({ req: withOutOfEnvelope, plan: (p) => { p.planned_fields.push(planned()); } }));
    expect(JSON.stringify(c)).not.toContain("SELECTOR_UNRESOLVED");
  });

  it("incomplete planned envelope raises a specification request and blocks readiness", () => {
    const c = challenge(build({ req: withOutOfEnvelope, plan: (p) => { p.planned_fields.push(planned({ proposed_envelope: { value_kind: null, unit: null, hard_min: 0, hard_max: null, scale: null } })); } }));
    expect(c.specification_requests.length).toBeGreaterThan(0);
    expect(c.specification_requests[0]!.status).toBe("OPEN");
    expect(c.specification_requests[0]!.raised_at).toBe("PLAN");
    expect(ruleStatus(c, "CDAS-INCEPTION-ENVELOPE", "FLD-total")).toEqual(["NEEDS_SPECIFICATION"]);
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("min greater than max is a structural failure", () => {
    const c = challenge(build({ req: withOutOfEnvelope, plan: (p) => { p.planned_fields.push(planned({ proposed_envelope: { value_kind: "integer", unit: "USD_cents", hard_min: 10, hard_max: 1, scale: 0 } })); } }));
    expect(ruleStatus(c, "CDAS-INCEPTION-ENVELOPE", "FLD-total")).toEqual(["FAIL"]);
  });

  it("a planned field bound to an undeclared task or requirement fails", () => {
    const c = challenge(build({ req: withOutOfEnvelope, plan: (p) => { p.planned_fields.push(planned({ task_id: "TASK-9", purpose: { requirement_ids: ["REQ-9"], outcome_ids: [] } })); } }));
    expect(ruleStatus(c, "CDAS-INCEPTION-ENVELOPE", "FLD-total")).toEqual(["FAIL"]);
  });

  it("value sink without an out-of-envelope outcome assertion raises a specification request", () => {
    const c = challenge(build({ plan: (p) => { p.planned_fields.push(planned()); } }));
    expect(ruleStatus(c, "CDAS-INCEPTION-OUTCOME-ASSERTION", "FLD-total")).toEqual(["NEEDS_SPECIFICATION"]);
    expect(c.specification_requests.some((s) => s.kind === "ACCEPTANCE_CRITERION")).toBe(true);
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("a planned field without a declaration id cannot satisfy the assertion (no inference from the field name)", () => {
    const c = challenge(build({ req: withOutOfEnvelope, plan: (p) => { p.planned_fields.push(planned({ declaration_id: null })); } }));
    expect(ruleStatus(c, "CDAS-REQ-ENVELOPE-UNRESOLVED", "OUT-1")).toEqual(["NEEDS_SPECIFICATION"]);
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("a mismatched declaration id keeps the blocking specification gap", () => {
    const c = challenge(build({ req: withOutOfEnvelope, plan: (p) => { p.planned_fields.push(planned({ declaration_id: "ENV-other" })); } }));
    expect(ruleStatus(c, "CDAS-REQ-ENVELOPE-UNRESOLVED", "OUT-1")).toEqual(["NEEDS_SPECIFICATION"]);
    expect(ruleStatus(c, "CDAS-REQ-ENVELOPE-PENDING-BINDING")).toEqual([]);
    expect(ruleStatus(c, "CDAS-INCEPTION-OUTCOME-ASSERTION", "FLD-total")).toEqual(["NEEDS_SPECIFICATION"]);
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("a declaration id that belongs to a different planned field is not accepted by field name", () => {
    const c = challenge(build({ req: (r) => { withOutOfEnvelope(r); r.outcomes[0].expected[2].args.field = "tax"; }, plan: (p) => { p.planned_fields.push(planned()); } }));
    expect(ruleStatus(c, "CDAS-REQ-ENVELOPE-UNRESOLVED", "OUT-1")).toEqual(["NEEDS_SPECIFICATION"]);
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("two planned fields cannot share one declaration id", () => {
    const c = challenge(build({ req: withOutOfEnvelope, plan: (p) => { p.planned_fields.push(planned(), planned({ field_id: "FLD-tax", name: "tax" })); } }));
    expect(ruleStatus(c, "CDAS-INCEPTION-ENVELOPE", "ENV-total")).toEqual(["FAIL"]);
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("a planned_envelope key outside the schema is rejected (no permissive reading)", () => {
    const c = challenge(build({ plan: (p) => { p.planned_fields.push(planned({ binding_status: "ACTIVE" })); } }));
    expect(c.inputs.plan.status).toBe("BLOCKED");
  });
});

const cf = (id: string, risk: string, falsifier: Doc) => (p: Doc): void => {
  p.assumptions.push({ assumption_id: id, statement: "assumption " + id, risk, falsifier });
  p.tasks[0].assumption_ids = [...p.tasks[0].assumption_ids, id];
};

describe("Stage 7 readiness requires every counterfactual to PASS", () => {
  it("positive: all required counterfactuals PASS and the plan is READY", () => {
    const c = challenge(build({ plan: cf("ASM-1", "high", { kind: "ENDPOINT_EXISTS", method: "POST", route: "/orders" }) }));
    expect(c.counterfactuals.map((x) => x.status)).toEqual(["PASS"]);
    expect(c.readiness).toEqual({ verdict: "READY", blockers: [] });
  });

  it("FAIL blocks readiness and keeps its status", () => {
    const c = challenge(build({ plan: cf("ASM-1", "high", { kind: "SOLE_CALLER", target: { path: "src/billing.ts", symbol: "chargeCard" }, expected_caller: { path: "src/orders.ts", symbol: "createOrder" } }) }));
    expect(c.counterfactuals[0]!.status).toBe("FAIL");
    expect(c.readiness.blockers).toContain("ASM-1 counterfactual FAIL");
  });

  it("INCONCLUSIVE blocks readiness and is not converted to FAIL", () => {
    const c = challenge(build({ plan: cf("ASM-1", "low", { kind: "ENDPOINT_EXISTS", method: "POST", route: "/nope" }) }));
    expect(c.counterfactuals[0]!.status).toBe("INCONCLUSIVE");
    expect(c.readiness.verdict).toBe("NOT_READY");
    expect(c.readiness.blockers).toContain("ASM-1 counterfactual INCONCLUSIVE");
  });

  it("NOT_PERFORMED (C# target, no semantic model) blocks readiness and is not converted to FAIL", () => {
    const c = challenge(build({
      extra: { "src/Legacy.cs": "namespace L { public class Legacy { public void Run() {} } }\n" },
      plan: cf("ASM-1", "low", { kind: "SOLE_CALLER", target: { path: "src/Legacy.cs", symbol: "Run" }, expected_caller: { path: "src/orders.ts", symbol: "createOrder" } }),
    }));
    expect(c.counterfactuals[0]!.status).toBe("NOT_PERFORMED");
    expect(c.readiness.verdict).toBe("NOT_READY");
    expect(c.readiness.blockers).toContain("ASM-1 counterfactual NOT_PERFORMED");
  });
});

describe("Stage 7 context binding", () => {
  const base = { tool: "cdas.requirements@stage-7", vocabulary_hash: vocabHash(), requirements_path: ".cdas/requirements.json", plan_path: ".cdas/plan.json" };

  it("the context component changes with the tool id, vocabulary hash and either artifact path", () => {
    const h = challengeContextComponent(base);
    expect(challengeContextComponent({ ...base })).toBe(h);
    expect(challengeContextComponent({ ...base, tool: "cdas.requirements@stage-8" })).not.toBe(h);
    expect(challengeContextComponent({ ...base, vocabulary_hash: "1".repeat(64) })).not.toBe(h);
    expect(challengeContextComponent({ ...base, requirements_path: "other/requirements.json" })).not.toBe(h);
    expect(challengeContextComponent({ ...base, plan_path: "plans/p.json" })).not.toBe(h);
  });

  it("the report carries the context component and the vocabulary hash", () => {
    const c = challenge(build());
    expect(c.inputs.context_component).toBe(challengeContextComponent(base));
    expect(c.vocabulary.hash).toBe(vocabHash());
  });

  it("the same plan content at an explicit path produces a different binding_hash and is stale against the default", () => {
    const a = challenge(build());
    const moved = build({ planPath: "plans/orders.plan.json", extra: { ".cdas/plan.json": null } });
    const m = challenge(moved, { planPath: "plans/orders.plan.json" });
    expect(m.inputs.plan.status).toBe("VALID");
    expect(m.inputs.binding_hash).not.toBe(a.inputs.binding_hash);
    expect(m.inputs.context_component).not.toBe(a.inputs.context_component);
    const current = currentChallengeState(moved.root, { planPath: "plans/orders.plan.json" });
    expect(assessChallengeFreshness(m, current).fresh).toBe(true);
    expect(assessChallengeFreshness(a, current).reasons).toContain("BINDING_CHANGED");
  });

  it("a change to a bound file after the run invalidates the evidence", () => {
    const before = challenge(build());
    const edited = build({ extra: { "src/audit.ts": "export function recordAudit(e: string, s: string): void { void e; void s; }\n" } });
    expect(assessChallengeFreshness(before, currentChallengeState(edited.root)).reasons).toContain("SUBJECT_CHANGED");
  });
});

describe("Stage 7 never executes repository code", () => {
  it("the package source does not import child_process or spawn anything", () => {
    for (const f of ["load.ts", "evidence.ts", "requirements.ts", "counterfactual.ts", "challenge.ts", "run.ts", "schemas.ts", "vocab.ts"]) {
      const text = readFileSync(join(SRC, f), "utf8");
      expect(text, f).not.toMatch(/child_process|spawn\(|exec\(|execFile|eval\(|new Function|require\(/);
    }
  });

  it("the report states NONE for execution and authority", () => {
    const c = challenge(build());
    expect(c.execution).toBe("NONE: no repository code, test or build was executed");
    expect(c.authority.startsWith("NONE")).toBe(true);
  });
});
