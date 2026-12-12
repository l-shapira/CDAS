import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { hashJson } from "@cdas/core";
import { fixtureRepo } from "../../store/test/helpers.js";
import { runPlanChallenge, type PlanChallenge, type PlanChallengeOptions } from "../src/index.js";

export { fixtureRepo };

const FIXTURES7 = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "fixtures", "stage7");

export function fixtureFiles(name: string): Record<string, string> {
  const root = join(FIXTURES7, name);
  const out: Record<string, string> = {};
  const walk = (d: string): void => {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else out[relative(root, p).split(sep).join("/")] = readFileSync(p, "utf8");
    }
  };
  walk(root);
  return out;
}

/* eslint-disable @typescript-eslint/no-explicit-any */
export type Doc = Record<string, any>;

export function baseRequirements(): Doc {
  return {
    schema: "cdas.requirements_file.v1",
    requirements_version: 1,
    requirements: [
      { id: "REQ-1", title: "Create order", kind: "FUNCTIONAL", statement: "A customer can create an order that is charged and audited.", mandatory: true, criticality: "critical", depends_on: [] },
    ],
    use_cases: [{ id: "UC-1", title: "Customer places order", actor: "customer", trigger: "POST /orders", requirement_ids: ["REQ-1"] }],
    acceptance_criteria: [
      { id: "AC-1", statement: "A valid order returns 201 and is persisted once.", requirement_ids: ["REQ-1"], use_case_ids: ["UC-1"], check: { kind: "outcome", outcome_id: "OUT-1" } },
    ],
    outcomes: [
      {
        schema: "cdas.expected_outcome.v1", outcome_id: "OUT-1", requirement_ids: ["REQ-1"], actor: "customer",
        trigger: { kind: "http", method: "POST", route: "/orders" }, oracle_classes: ["RESPONSE", "STATE"],
        expected: [{ type: "status_equals", args: { status: 201 } }, { type: "persisted_count", args: { entity: "order", count: 1 } }],
        mandatory: true, criticality: "critical",
      },
    ],
    links: [
      { link_id: "LNK-1", requirement_id: "REQ-1", kind: "implements", target: { path: "src/orders.ts", symbol: "createOrder" } },
      { link_id: "LNK-2", requirement_id: "REQ-1", kind: "verified_by", target: { path: "test/orders.test.ts", symbol: null } },
    ],
  };
}

/** The canonical content digest of a requirements document as Stage 7 computes it (hash of the validated value). */
export const requirementsDigest = (r: Doc): string => hashJson(r);

export function basePlan(reqDigest: string): Doc {
  return {
    schema: "cdas.plan.v1",
    plan_id: "PLAN-orders",
    plan_version: 1,
    requirements_digest: reqDigest,
    scope: { allow: ["src/**", "test/**"] },
    architecture: null,
    tasks: [
      {
        task_id: "TASK-1", title: "Create order", kind: "OUTCOME", outcome_ids: ["OUT-1"], requirement_ids: ["REQ-1"], enabling_reason: null,
        components: [{ path: "src/orders.ts", symbol: "createOrder", change: "MODIFY", duplicate_justification: null }],
        dependencies: [],
        trust_boundary: { new_inputs: [], attested_none: true },
        error_paths: ["invalid total is rejected with 400"],
        security_controls: ["input validation"],
        observability: ["audit order.created"],
        affects_persistent_state: true,
        rollback: "revert the change set",
        pattern_use: [], complexity: [], assumption_ids: [],
      },
    ],
    interface_changes: [],
    tests: [{ test_id: "TST-1", task_id: "TASK-1", path: "test/orders.test.ts", covers_outcome_ids: ["OUT-1"], covers_ac_ids: ["AC-1"] }],
    assumptions: [],
    planned_fields: [],
  };
}

export interface Built { root: string; requirements: Doc; plan: Doc }

/**
 * A committed git repo holding the node-app fixture plus the (optionally mutated) requirements and plan. The plan's
 * `requirements_digest` is computed from the requirements AFTER mutation unless `stale` is set.
 */
export function build(opts: {
  req?: (r: Doc) => void; plan?: (p: Doc, r: Doc) => void; stale?: boolean; extra?: Record<string, string | null>;
  omitRequirements?: boolean; omitPlan?: boolean; planPath?: string;
} = {}): Built {
  const requirements = baseRequirements();
  opts.req?.(requirements);
  const plan = basePlan(opts.stale ? "0".repeat(64) : requirementsDigest(requirements));
  opts.plan?.(plan, requirements);
  const files: Record<string, string> = { ...fixtureFiles("node-app") };
  if (!opts.omitRequirements) files[".cdas/requirements.json"] = JSON.stringify(requirements, null, 2);
  if (!opts.omitPlan) files[opts.planPath ?? ".cdas/plan.json"] = JSON.stringify(plan, null, 2);
  for (const [p, c] of Object.entries(opts.extra ?? {})) { if (c === null) delete files[p]; else files[p] = c; }
  return { root: fixtureRepo(files), requirements, plan };
}

export const challenge = (b: Built | string, o: PlanChallengeOptions = {}): PlanChallenge => runPlanChallenge(typeof b === "string" ? b : b.root, o);

export const ruleStatus = (c: PlanChallenge, ruleId: string, subject?: string): string[] =>
  [...c.requirement_checks, ...c.plan_rules].filter((r) => r.rule_id === ruleId && (subject === undefined || r.subject === subject)).map((r) => r.status);

export const summary = (c: PlanChallenge): string[] =>
  [...c.requirement_checks, ...c.plan_rules].filter((r) => r.status !== "PASS" && r.status !== "NOT_APPLICABLE").map((r) => `${r.rule_id}|${r.subject ?? ""}|${r.status}`);
