import { hashJson } from "@cdas/core";

/**
 * Stage 7 closed vocabularies (versioned). Nothing here is extensible from repository content: an unknown assertion
 * type, oracle class, criticality, query kind or schema version is rejected or reported as a blocking specification
 * gap, never interpreted heuristically (user decision 2026-10-11).
 */

export const VOCAB_VERSION = 1;

/** Plan-challenge result vocabulary: the findings rule statuses (`@cdas/findings` RULE_STATUSES), reused unchanged. */

/** CR-4 criticality, reused with its semantics: critical = non-waivable, major = waiver only through the authorized mechanism, minor = visible. */
export const CRITICALITY = ["critical", "major", "minor"] as const;
export type Criticality = (typeof CRITICALITY)[number];

export const REQUIREMENT_KINDS = ["FUNCTIONAL", "BUSINESS_RULE", "NFR", "SECURITY", "INTERFACE"] as const;
export const ORACLE_CLASSES = ["RESPONSE", "STATE", "AUDIT", "SIDE_EFFECT"] as const;
export const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] as const;

/**
 * Closed assertion vocabulary (user-approved 2026-10-11). Each type has a schema-defined argument structure (schemas.ts) and the
 * fixed meaning below. Stage 7 validates and binds assertions; it never executes them or claims an observed outcome (Stage 8).
 */
export const ASSERTION_TYPES = [
  "status_equals", "persisted_count", "response_references_persisted", "audit_record_created",
  "duplicate_has_no_additional_effect", "rejected_no_side_effect", "out_of_envelope_rejected_no_side_effect", "field_equals",
] as const;
export type AssertionType = (typeof ASSERTION_TYPES)[number];

export const ASSERTION_MEANING: Record<AssertionType, string> = {
  status_equals: "The response status code equals args.status.",
  persisted_count: "Exactly args.count records of args.entity are persisted after the trigger.",
  response_references_persisted: "The value at args.response_pointer in the response identifies a persisted args.entity record.",
  audit_record_created: "An audit record of event args.event exists for the trigger.",
  duplicate_has_no_additional_effect: "Repeating the trigger with the same args.idempotency_key produces no additional persisted or external effect.",
  rejected_no_side_effect: "The trigger is rejected with error code args.error_code and no persisted or external side effect occurs.",
  out_of_envelope_rejected_no_side_effect: "A value of args.field outside the hard envelope of declaration args.declaration_id is rejected with args.error_code and no side effect occurs.",
  field_equals: "The value at JSON pointer args.pointer in the response equals args.value.",
};

/** The oracle classes an assertion type can be observed through (a contract's oracle_classes must cover its assertions). */
export const ASSERTION_ORACLE: Record<AssertionType, (typeof ORACLE_CLASSES)[number]> = {
  status_equals: "RESPONSE", persisted_count: "STATE", response_references_persisted: "STATE", audit_record_created: "AUDIT",
  duplicate_has_no_additional_effect: "SIDE_EFFECT", rejected_no_side_effect: "SIDE_EFFECT", out_of_envelope_rejected_no_side_effect: "SIDE_EFFECT",
  field_equals: "RESPONSE",
};

/** Closed counterfactual query vocabulary (spec §48.11). */
export const QUERY_KINDS = ["SOLE_CALLER", "NO_OTHER_REFERENCES", "ENDPOINT_EXISTS", "FIELD_TYPE_CHANGE_CONSUMERS"] as const;
export type QueryKind = (typeof QUERY_KINDS)[number];

export const PLAN_RULE_IDS = [
  "PLAN-001", "PLAN-002", "PLAN-003", "PLAN-004", "PLAN-005", "PLAN-006", "PLAN-007", "PLAN-008", "PLAN-009",
  "PLAN-010", "PLAN-011", "PLAN-012", "PLAN-013", "PLAN-014", "PLAN-015", "PLAN-016", "PLAN-017", "PLAN-018",
] as const;
export type PlanRuleId = (typeof PLAN_RULE_IDS)[number];

/** Spec §48.10 wording (verbatim) and the deterministic check CDAS performs for each. */
export const PLAN_RULES: Record<PlanRuleId, { title: string; check: string }> = {
  "PLAN-001": { title: "Every requested outcome maps to one or more plan tasks.", check: "each declared outcome is named by at least one task" },
  "PLAN-002": { title: "Every plan task maps to an outcome or necessary enabling work.", check: "each task names an outcome, or is ENABLING with a stated reason and requirement reference" },
  "PLAN-003": { title: "Dependencies obey architecture direction.", check: "each declared dependency edge is allowed by a declared direction rule (NEEDS_SPECIFICATION when no direction is declared)" },
  "PLAN-004": { title: "Public API changes identify affected consumers.", check: "each interface change lists affected consumers, compared with inventoried consumers of the changed endpoint/symbol" },
  "PLAN-005": { title: "Migration/versioning is addressed for incompatible contracts.", check: "each BREAKING interface change declares a migration or versioning strategy" },
  "PLAN-006": { title: "Required tests exist in the proposed plan.", check: "each mandatory outcome has at least one planned test that covers it" },
  "PLAN-007": { title: "Error-path behavior is included.", check: "each task that handles a trust-boundary input declares an error path" },
  "PLAN-008": { title: "Security controls are included for new trust-boundary inputs.", check: "each new trust-boundary input declares at least one security control" },
  "PLAN-009": { title: "Existing repository patterns are reused or an exception is documented.", check: "each planned pattern use names a cataloged pattern or documents an exception" },
  "PLAN-010": { title: "The plan stays within the declared file/component scope.", check: "every task file lies inside the plan's declared scope and inside the repository scope" },
  "PLAN-011": { title: "The plan does not duplicate an existing capability without justification.", check: "an ADDed symbol whose name already exists in the code index needs a justification" },
  "PLAN-012": { title: "Acceptance criteria are covered.", check: "each acceptance criterion is covered by a planned test or a declared outcome" },
  "PLAN-013": { title: "Referenced components/APIs/configuration actually exist.", check: "each MODIFY/REMOVE/consumer/dependency reference resolves in the bound repository" },
  "PLAN-014": { title: "All explicit assumptions are listed.", check: "an assumptions section is present and every assumption has an id, statement and risk" },
  "PLAN-015": { title: "Each high-risk assumption has a verification method.", check: "each high-risk assumption carries a counterfactual query (falsifier) from the closed vocabulary" },
  "PLAN-016": { title: "Complexity introduced by the plan has an identified outcome/requirement.", check: "each declared complexity unit names an outcome or requirement" },
  "PLAN-017": { title: "Required observability/audit behavior is addressed.", check: "each state-changing task declares observability/audit behavior" },
  "PLAN-018": { title: "Rollback/recovery is addressed when the change can affect persistent state.", check: "each task that affects persistent state declares rollback/recovery" },
};

/** Intrinsic requirement-model checks (rule family CDAS-REQ-*). */
export const REQ_RULES = {
  "CDAS-REQ-DUPLICATE-ID": "an id is declared more than once",
  "CDAS-REQ-DANGLING-REF": "a reference names an id that does not exist",
  "CDAS-REQ-NO-ACCEPTANCE-CRITERION": "a requirement has no acceptance criterion",
  "CDAS-REQ-NO-CHECK": "an acceptance criterion has no executable check reference",
  "CDAS-REQ-USE-CASE-NO-REQUIREMENT": "a use case references no requirement",
  "CDAS-REQ-OUTCOME-NO-ORACLE": "an outcome contract declares no oracle class, or an assertion is not observable through the declared oracle classes",
  "CDAS-REQ-NO-IMPLEMENTATION": "a requirement has no declared or evidenced implementation link (a traceability gap, not proof of absence)",
  "CDAS-REQ-NO-VERIFICATION": "a requirement has no declared or evidenced verification link (a traceability gap, not proof of absence)",
  "CDAS-REQ-UNRESOLVED-LINK": "a declared link target does not resolve in the bound repository",
  "CDAS-REQ-CONTRADICTORY-CONSTRAINT": "two outcome assertions on the same trigger and field declare conflicting values",
  "CDAS-REQ-REFERENCE-CYCLE": "references among requirements form a cycle",
  "CDAS-REQ-ENVELOPE-UNRESOLVED": "an out-of-envelope assertion names an envelope declaration that is not effective",
  "CDAS-REQ-ENVELOPE-PENDING-BINDING": "an out-of-envelope assertion names a declaration that is an explicitly declared planned envelope (non-operative, binding pending; not verified)",
  "CDAS-REQ-TRIGGER-UNMATCHED": "an HTTP outcome trigger matches no inventoried endpoint (inventory is not complete; not proof of absence)",
} as const;
export type ReqRuleId = keyof typeof REQ_RULES;

export const vocabHash = (): string => hashJson({
  version: VOCAB_VERSION, criticality: CRITICALITY, kinds: REQUIREMENT_KINDS, oracles: ORACLE_CLASSES, assertions: ASSERTION_TYPES,
  meaning: ASSERTION_MEANING, assertion_oracle: ASSERTION_ORACLE, queries: QUERY_KINDS, plan_rules: PLAN_RULES, req_rules: REQ_RULES,
});
