import { DEFAULT_LIMITS } from "@cdas/core";
import type { SourceBinding } from "@cdas/store";
import {
  createFinding, transition, computeDelta, envelopeCoverage, specRequestFinding, detectConflicts,
  type EvidenceItem, type ExecutionReceipt, type Location, type NewFinding, type ReviewInput, type ValueEnvelope,
} from "../src/index.js";

export const SUBJ = "1".repeat(64);
export const PROVIDER = { tool: "cdas-fixture", version: "1.0.0" };
export const loc = (path: string, line: number | null = null, symbol: string | null = null): Location => ({ path, line, column: null, symbol });

export const ev = (id: string, kind: EvidenceItem["kind"], polarity: EvidenceItem["polarity"] = "supports"): EvidenceItem => ({
  evidence_id: id, kind,
  level: ({ declaration: "E0", static: "E1", dataflow: "E2", test: "E3", runtime: "E4", poc: "E5" } as const)[kind],
  polarity, description: `${kind} evidence ${id}`, artifact: null, location: loc("src/Pay.cs", 10), provider: PROVIDER,
});

export function base(id: string, over: Partial<NewFinding> = {}): NewFinding {
  return {
    finding_id: id, rule_id: "BOUND-0042", category: "runtime-contract", class: "correctness",
    severity: { value: "high", origin: "rule", reason: null }, subject_hash: SUBJ, commit: null,
    locations: [loc("src/PaymentsController.cs", 184, "SubmitPayment")],
    source: { kind: "http-json", name: "POST /payment.amount", location: null },
    sink: { kind: "database-write", name: "PaymentService.Calculate", location: loc("src/Payment/PaymentService.cs", 73) },
    path: null, expected: "amount must be decimal 0..100000", observed: "string reaches arithmetic path",
    delta: null, reproduction: null, evidence: [ev(`${id}-e1`, "static")], providers: [PROVIDER],
    spec_request_id: null, ...over,
  };
}

export const binding: SourceBinding = {
  schema: "cdas.binding.v2",
  repo: { vcs: "git", identity: "https://example.invalid/shop.git" },
  base: { ref: "main", commit: "a".repeat(40), tree: "b".repeat(40) },
  head: { commit: "c".repeat(40), tree: "d".repeat(40) },
  dirty: false,
  files: [{ path: "src/PaymentsController.cs", sha256: "2".repeat(64) }],
  changed_files: ["src/PaymentsController.cs"],
  components: { rule_set: "rs-1", policy: "pol-1", context: "ctx-1", config: "cfg-1" },
  tools: [{ name: "cdas", version: "0.0.0" }],
  env: { os: "fixture" },
  scope: { allow: ["src/"], deny: [], tools: ["read"] },
  limits: { ...DEFAULT_LIMITS },
  subject_hash: SUBJ,
};

export const jewelryEnvelope: ValueEnvelope = {
  schema: "cdas.value_envelope.v1", envelope_id: "ENV-PRICE",
  quantity: { name: "product price", unit: "USD", scale: "major", minor_per_major: null },
  applies_to: [{ field: "Product.Price", sink: null }],
  hard: { min: "0.01", max: "10000" },
  plausible: [{ when: { category: "costume-jewelry" }, min: "1", max: "500" }, { when: { category: "fine-jewelry" }, min: "50", max: "10000" }],
  relative: [], escalation: null, declared_by: "owner@example.invalid", reason: "catalog policy",
};

/** A deterministic review: validated bound defect, dedupe pair, disproven, waived, spec request, conflict. */
export function reviewInput(): ReviewInput {
  const repro = { input: { amount: "ten thousand" }, actual: "HTTP 500", receipt_id: "A-1" };
  const f1 = transition(
    createFinding(base("CDAS-BOUND-0042", { delta: computeDelta({ status: 400 }, { status: 500 }), reproduction: repro }), "suspected", "roslyn observation"),
    "validated", "type-mutation test failed", [ev("CDAS-BOUND-0042-t1", "test")],
  );
  const f2 = createFinding(base("CDAS-BOUND-0043", { rule_id: "SEMGREP-AMT", providers: [{ tool: "semgrep", version: "1.2.3" }] }), "suspected", "semgrep duplicate");
  const f3 = transition(createFinding(base("CDAS-NULL-0001", { rule_id: "NULL-0001", category: "nullability", sink: null, source: null, locations: [loc("src/A.cs", 5)],
    expected: "customer is non-null before dereference", observed: "nullable customer dereferenced" }), "suspected", "nullable deref"),
    "disproven", "guard proven on all paths", [ev("CDAS-NULL-0001-r1", "dataflow", "refutes")]);
  const f4 = { ...createFinding(base("CDAS-LOG-0007", { rule_id: "LOG-0007", category: "logging", severity: { value: "low", origin: "policy", reason: "internal tool" }, sink: null, source: null, locations: [loc("src/Log.cs", 9)],
    expected: "no customer email in logs", observed: "email written at Information level" }), "suspected", "pii in logs"), disposition: "WAIVED" as const };
  const cov = envelopeCoverage([{ field: "Transfer.Amount", sink: "Ledger.Post", locations: [loc("src/Transfer.cs", 42)] }, { field: "Product.Price", sink: "Catalog.Save", locations: [loc("src/Catalog.cs", 12)] }], [jewelryEnvelope], "CODE_INSPECTION");
  const spec = specRequestFinding(cov.requests[0]!, SUBJ, PROVIDER);
  const conflicts = detectConflicts([
    { provider: "roslyn", status: "FAIL", finding_id: "CDAS-BOUND-0042", root_cause_key: f1.root_cause_key },
    { provider: "restler", status: "PASS", finding_id: null, root_cause_key: f1.root_cause_key },
  ]);
  const receipt: ExecutionReceipt = {
    action_id: "A-1", goal: "Verify POST /payment invalid amount behavior", tool: "cdas-mutate", tool_version: "0.0.0",
    parameters: { field: "amount", mutation: "TYPE" }, expected_outcome: "4xx response; no state mutation",
    validation_strategy: ["status assertion", "database state comparison"], result: "FAIL",
    delta: computeDelta({ status: 400 }, { status: 500 }), evidence_refs: ["CDAS-BOUND-0042-t1"], subject_hash: SUBJ,
  };
  return {
    review_id: "R-000001", binding, state: null,
    findings: [spec, f4, f3, f2, f1],
    rule_results: [
      { rule_id: "BOUND-0042", status: "FAIL", reason: "string accepted for decimal amount", finding_ids: ["CDAS-BOUND-0042"], subject_hash: SUBJ },
      { rule_id: "CDAS-PLAUS-000", status: "NEEDS_SPECIFICATION", reason: "Transfer.Amount has no value envelope", finding_ids: [spec.finding_id], subject_hash: SUBJ },
      { rule_id: "SEC-SSRF-01", status: "NOT_PERFORMED", reason: "CodeQL not installed", finding_ids: [], subject_hash: SUBJ },
      { rule_id: "NODE-ONLY-01", status: "NOT_APPLICABLE", reason: "no JavaScript in scope", finding_ids: [], subject_hash: SUBJ },
    ],
    spec_requests: cov.requests, conflicts, receipts: [receipt], tool: { name: "cdas", version: "0.0.0" },
  };
}
