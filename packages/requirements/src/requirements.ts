import { hashJson } from "@cdas/core";
import type { Location } from "@cdas/findings";
import type { RepoEvidence } from "./evidence.js";
import {
  COVERAGE_SCHEMA, TRACEABILITY_SCHEMA, type Coverage, type Plan, type RequirementsFile, type RuleOutcome, type Traceability,
} from "./schemas.js";
import { ASSERTION_ORACLE, REQ_RULES, type ReqRuleId } from "./vocab.js";

/**
 * Requirement-model validation (CDAS-REQ-* rules, CRV-008), bidirectional traceability (CRV-006) and coverage with
 * raw counts per dimension (§48.7, §48.9). Every check is a structural or evidence-lookup fact:
 *  - a missing link is a traceability gap, never proof that behavior is absent from the repository;
 *  - a link (declared or evidenced) never establishes that the linked behavior is correct;
 *  - observed outcomes are NOT_PERFORMED until Stage 8.
 */

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const loc = (path: string, symbol: string | null): Location => ({ path, line: null, column: null, symbol });

const NOTE_LINK = "Establishes a relation between declared items; it does not establish that the linked behavior is correct.";

export interface RequirementAnalysis {
  checks: RuleOutcome[];
  traceability: Traceability;
  coverage: Coverage;
  gaps: { gap_id: string; area: string; status: "NOT_PERFORMED"; reason: string }[];
  limits: string[];
}

const nid = {
  req: (id: string) => id, uc: (id: string) => id, ac: (id: string) => id, out: (id: string) => id, task: (id: string) => id,
  code: (p: string, s: string | null) => `code:${p}${s === null ? "" : `#${s}`}`,
  test: (p: string, n: string | null) => `test:${p}${n === null ? "" : `#${n}`}`,
  ep: (id: string) => `endpoint:${id}`,
};

export function analyzeRequirements(file: RequirementsFile, plan: Plan | null, ev: RepoEvidence, reqPath: string): RequirementAnalysis {
  const checks: RuleOutcome[] = [];
  const add = (rule: ReqRuleId, subject: string | null, status: RuleOutcome["status"], reason: string, locations: Location[], blocking: boolean, basis: string): void => {
    checks.push({ rule_id: rule, subject, status, reason: `${REQ_RULES[rule]}: ${reason}`, locations, blocking, evidence_basis: basis });
  };

  const reqs = new Map(file.requirements.map((r) => [r.id, r]));
  const ucs = new Map(file.use_cases.map((u) => [u.id, u]));
  const acs = new Map(file.acceptance_criteria.map((a) => [a.id, a]));
  const outs = new Map(file.outcomes.map((o) => [o.outcome_id, o]));
  const mandatoryReq = (id: string): boolean => reqs.get(id)?.mandatory === true;
  const dangling: Traceability["dangling"] = [];

  /* ---- duplicate ids (per namespace) ---- */
  const dup = (kind: string, ids: string[]): void => {
    const seen = new Set<string>();
    for (const id of [...ids].sort(cmp)) {
      if (seen.has(id)) add("CDAS-REQ-DUPLICATE-ID", id, "FAIL", `${kind} id '${id}' is declared more than once; CDAS will not choose between the declarations`, [loc(reqPath, id)], true, "STRUCTURE");
      seen.add(id);
    }
  };
  dup("requirement", file.requirements.map((r) => r.id));
  dup("use case", file.use_cases.map((u) => u.id));
  dup("acceptance criterion", file.acceptance_criteria.map((a) => a.id));
  dup("outcome", file.outcomes.map((o) => o.outcome_id));
  dup("link", file.links.map((l) => l.link_id));

  /* ---- dangling references ---- */
  const ref = (from: string, kind: string, id: string, map: Map<string, unknown>): void => {
    if (map.has(id)) return;
    dangling.push({ from, reference: id, reason: `${kind} '${id}' is not declared` });
    add("CDAS-REQ-DANGLING-REF", from, "FAIL", `${from} references ${kind} '${id}', which is not declared`, [loc(reqPath, from)], true, "STRUCTURE");
  };
  for (const r of file.requirements) for (const d of r.depends_on) ref(r.id, "requirement", d, reqs);
  for (const u of file.use_cases) for (const r of u.requirement_ids) ref(u.id, "requirement", r, reqs);
  for (const a of file.acceptance_criteria) {
    for (const r of a.requirement_ids) ref(a.id, "requirement", r, reqs);
    for (const u of a.use_case_ids) ref(a.id, "use case", u, ucs);
    if (a.check?.kind === "outcome") ref(a.id, "outcome", a.check.outcome_id, outs);
  }
  for (const o of file.outcomes) for (const r of o.requirement_ids) ref(o.outcome_id, "requirement", r, reqs);
  for (const l of file.links) ref(l.link_id, "requirement", l.requirement_id, reqs);

  /* ---- reference cycles among requirements ---- */
  const color = new Map<string, 0 | 1 | 2>();
  const stack: string[] = [];
  const cycles = new Set<string>();
  const dfs = (id: string): void => {
    color.set(id, 1);
    stack.push(id);
    for (const d of [...(reqs.get(id)?.depends_on ?? [])].sort(cmp)) {
      if (!reqs.has(d)) continue;
      const c = color.get(d) ?? 0;
      if (c === 1) {
        const cyc = stack.slice(stack.indexOf(d));
        const min = cyc.indexOf([...cyc].sort(cmp)[0]!);
        cycles.add([...cyc.slice(min), ...cyc.slice(0, min)].join(" -> "));
      } else if (c === 0) dfs(d);
    }
    stack.pop();
    color.set(id, 2);
  };
  for (const id of [...reqs.keys()].sort(cmp)) if ((color.get(id) ?? 0) === 0) dfs(id);
  for (const c of [...cycles].sort(cmp)) add("CDAS-REQ-REFERENCE-CYCLE", c.split(" -> ")[0]!, "FAIL", `requirements depend on each other in a cycle: ${c} -> ${c.split(" -> ")[0]}`, [loc(reqPath, c.split(" -> ")[0]!)], true, "STRUCTURE");

  /* ---- structural completeness (a missing declaration is NEEDS_SPECIFICATION, not a FAIL of behavior) ---- */
  const acByReq = new Map<string, string[]>();
  for (const a of file.acceptance_criteria) for (const r of a.requirement_ids) (acByReq.get(r) ?? acByReq.set(r, []).get(r)!).push(a.id);
  for (const r of file.requirements) {
    if (!(acByReq.get(r.id)?.length))
      add("CDAS-REQ-NO-ACCEPTANCE-CRITERION", r.id, "NEEDS_SPECIFICATION", `requirement ${r.id} has no acceptance criterion`, [loc(reqPath, r.id)], r.mandatory, "STRUCTURE");
  }
  for (const a of file.acceptance_criteria) {
    if (a.check === null) {
      const mand = a.requirement_ids.some(mandatoryReq);
      add("CDAS-REQ-NO-CHECK", a.id, "NEEDS_SPECIFICATION", `acceptance criterion ${a.id} names no executable check (outcome contract or test)`, [loc(reqPath, a.id)], mand, "STRUCTURE");
    }
  }
  for (const u of file.use_cases) {
    if (u.requirement_ids.length === 0)
      add("CDAS-REQ-USE-CASE-NO-REQUIREMENT", u.id, "FAIL", `use case ${u.id} references no requirement`, [loc(reqPath, u.id)], false, "STRUCTURE");
  }

  /* ---- outcome contracts ---- */
  const triggerKey = (t: RequirementsFile["outcomes"][number]["trigger"]): string =>
    t.kind === "http" ? `http ${t.method} ${t.route}` : t.kind === "message" ? `message ${t.source}` : `call ${t.path}#${t.symbol}`;
  const envIds = new Set(ev.envelopes.effective.map((d) => d.declaration_id));
  const plannedDecl = new Map((plan?.planned_fields ?? []).flatMap((f) => (f.declaration_id ? [[f.declaration_id, f] as const] : [])));
  const pending: RequirementAnalysis["gaps"] = [];
  const triggerEndpoints = new Map<string, string[]>();
  for (const o of file.outcomes) {
    const mand = o.mandatory;
    for (const [i, a] of o.expected.entries()) {
      const need = ASSERTION_ORACLE[a.type];
      if (!o.oracle_classes.includes(need))
        add("CDAS-REQ-OUTCOME-NO-ORACLE", o.outcome_id, "FAIL", `assertion #${i} (${a.type}) is observable through oracle class ${need}, which outcome ${o.outcome_id} does not declare`, [loc(reqPath, o.outcome_id)], mand, "STRUCTURE");
      if (a.type === "out_of_envelope_rejected_no_side_effect" && !envIds.has(a.args.declaration_id)) {
        const declared = plannedDecl.get(a.args.declaration_id);
        if (declared !== undefined && declared.name === a.args.field) {
          // The declaration is explicitly declared as a planned (non-operative) envelope: pending binding, not unresolved.
          add("CDAS-REQ-ENVELOPE-PENDING-BINDING", o.outcome_id, "NOT_PERFORMED", `assertion #${i} names declaration '${a.args.declaration_id}', which is an explicitly declared planned envelope (${declared.field_id}) with binding_status PENDING_IMPLEMENTATION_BINDING; it is not an active declaration in ${ev.envelopes.path}, so out-of-envelope rejection is not verified and the field is not protected`, [loc(reqPath, o.outcome_id)], false, "PLAN_PLANNED_FIELD");
          pending.push({ gap_id: `GAP-ENVELOPE-PENDING-${o.outcome_id}-${a.args.declaration_id}`, area: "34.9 inception", status: "NOT_PERFORMED", reason: `Outcome ${o.outcome_id} assertion #${i} refers to planned declaration '${a.args.declaration_id}' (${declared.field_id}); enforcement and out-of-envelope rejection are not verified until the declaration is active in ${ev.envelopes.path}.` });
        } else if (declared !== undefined) {
          add("CDAS-REQ-ENVELOPE-UNRESOLVED", o.outcome_id, "NEEDS_SPECIFICATION", `assertion #${i} names declaration '${a.args.declaration_id}' for field '${a.args.field}', but that planned declaration belongs to planned field '${declared.name}' (${declared.field_id}); CDAS does not infer declaration identity from a field name`, [loc(reqPath, o.outcome_id)], mand, "PLAN_PLANNED_FIELD");
        } else {
          add("CDAS-REQ-ENVELOPE-UNRESOLVED", o.outcome_id, "NEEDS_SPECIFICATION", `assertion #${i} names envelope declaration '${a.args.declaration_id}', which is neither an effective declaration in ${ev.envelopes.path} (file status ${ev.envelopes.status}) nor an explicitly declared planned envelope`, [loc(reqPath, o.outcome_id)], mand, "ENVELOPE_LOAD");
        }
      }
    }
    /* contradictions inside one contract: all of an outcome's assertions must hold together */
    const seen = new Map<string, string>();
    for (const [i, a] of o.expected.entries()) {
      let key: string | null = null, val = "";
      if (a.type === "status_equals") { key = "status"; val = String(a.args.status); }
      else if (a.type === "field_equals") { key = `field ${a.args.pointer}`; val = JSON.stringify(a.args.value); }
      else if (a.type === "persisted_count") { key = `persisted ${a.args.entity}`; val = String(a.args.count); }
      if (key === null) continue;
      const prev = seen.get(key);
      if (prev !== undefined && prev !== val)
        add("CDAS-REQ-CONTRADICTORY-CONSTRAINT", o.outcome_id, "FAIL", `assertion #${i} requires ${key} = ${val} while an earlier assertion in the same contract requires ${prev}`, [loc(reqPath, o.outcome_id)], true, "STRUCTURE");
      else seen.set(key, val);
    }
    if (o.trigger.kind === "http") {
      const t = o.trigger;
      const norm = `/${t.route.split("/").filter(Boolean).map((s) => (s.startsWith(":") || /^\{[^}]*\}$/.test(s) ? "{}" : s)).join("/")}`;
      const hits = ev.endpoints.filter((e) => e.origin === "production" && e.method === t.method && e.template === norm).map((e) => e.id);
      triggerEndpoints.set(o.outcome_id, hits);
      if (hits.length === 0)
        add("CDAS-REQ-TRIGGER-UNMATCHED", o.outcome_id, "INCONCLUSIVE", `trigger ${t.method} ${t.route} matches none of ${ev.endpoints.filter((e) => e.origin === "production").length} inventoried production endpoints; discovery is not complete (C# is syntax-only) and the plan may add it, so this is not evidence that the endpoint is absent`, [loc(reqPath, o.outcome_id)], false, "INVENTORY");
    }
  }

  /* ---- link targets ---- */
  type Resolved = { basis: "CODE_INDEX_SYMBOL" | "FILE_BOUND_SYMBOL_NOT_ANALYZED" | "FILE_BOUND" | "INVENTORY_TEST_FILE" | "DECLARED_ONLY"; evidenced: boolean; bound: boolean };
  const symbolsOf = new Map<string, Set<string>>();
  for (const s of ev.index.symbols) (symbolsOf.get(s.path) ?? symbolsOf.set(s.path, new Set()).get(s.path)!).add(s.name);
  const resolve = (path: string, symbol: string | null, wantTest: boolean): Resolved => {
    if (!ev.bound.has(path)) return { basis: "DECLARED_ONLY", evidenced: false, bound: false };
    if (wantTest) {
      return ev.tests.has(path)
        ? { basis: "INVENTORY_TEST_FILE", evidenced: true, bound: true }
        : { basis: "FILE_BOUND", evidenced: false, bound: true };
    }
    const lang = ev.language(path);
    if (lang === "script" && ev.scriptPaths.has(path) && symbol !== null)
      return symbolsOf.get(path)?.has(symbol) ? { basis: "CODE_INDEX_SYMBOL", evidenced: true, bound: true } : { basis: "DECLARED_ONLY", evidenced: false, bound: true };
    if ((lang === "csharp" || lang === "cpp") && symbol !== null) return { basis: "FILE_BOUND_SYMBOL_NOT_ANALYZED", evidenced: false, bound: true };
    return { basis: "FILE_BOUND", evidenced: false, bound: true };
  };

  const nodes = new Map<string, Traceability["nodes"][number]>();
  const node = (n: Traceability["nodes"][number]): void => { if (!nodes.has(n.node_id)) nodes.set(n.node_id, n); };
  const edges: Traceability["edges"] = [];
  const edge = (from: string, to: string, type: Traceability["edges"][number]["type"], provenance: "DECLARED" | "EVIDENCED", basis: Traceability["edges"][number]["basis"]): void => {
    if (!nodes.has(from) || !nodes.has(to)) return;
    edges.push({ from, to, type, provenance, basis, note: NOTE_LINK });
  };

  for (const r of file.requirements) node({ node_id: nid.req(r.id), type: "requirement", label: r.title, location: loc(reqPath, r.id) });
  for (const u of file.use_cases) node({ node_id: nid.uc(u.id), type: "use_case", label: u.title, location: loc(reqPath, u.id) });
  for (const a of file.acceptance_criteria) node({ node_id: nid.ac(a.id), type: "acceptance_criterion", label: a.statement.slice(0, 120), location: loc(reqPath, a.id) });
  for (const o of file.outcomes) node({ node_id: nid.out(o.outcome_id), type: "outcome", label: `${o.actor}: ${triggerKey(o.trigger)}`, location: loc(reqPath, o.outcome_id) });

  const implemented = new Map<string, { declared: number; evidenced: number }>();
  const verified = new Map<string, { declared: number; evidenced: number }>();
  const bump = (m: Map<string, { declared: number; evidenced: number }>, id: string, evidenced: boolean): void => {
    const e = m.get(id) ?? m.set(id, { declared: 0, evidenced: 0 }).get(id)!;
    e.declared++;
    if (evidenced) e.evidenced++;
  };
  const linkedCodePaths = new Set<string>();
  const linkedTestPaths = new Set<string>();

  for (const l of file.links) {
    const test = l.kind === "verified_by";
    const r = resolve(l.target.path, l.target.symbol, test);
    const mand = mandatoryReq(l.requirement_id);
    if (!r.bound) {
      dangling.push({ from: l.link_id, reference: l.target.path, reason: `link target ${l.target.path} is not a bound file in scope` });
      add("CDAS-REQ-UNRESOLVED-LINK", l.link_id, "FAIL", `${l.kind} link ${l.link_id} targets ${l.target.path}, which is not a bound file in scope (missing, excluded by scope or outside the repository)`, [loc(l.target.path, l.target.symbol)], mand, "FILE_MANIFEST");
      continue;
    }
    if (test) linkedTestPaths.add(l.target.path); else linkedCodePaths.add(l.target.path);
    const id = test ? nid.test(l.target.path, l.target.symbol) : nid.code(l.target.path, l.target.symbol);
    node({ node_id: id, type: test ? "test" : "code", label: `${l.target.path}${l.target.symbol ? `#${l.target.symbol}` : ""}`, location: loc(l.target.path, l.target.symbol) });
    if (test && !ev.tests.has(l.target.path))
      add("CDAS-REQ-UNRESOLVED-LINK", l.link_id, "INCONCLUSIVE", `verified_by link ${l.link_id} targets ${l.target.path}, which exists but is not classified as a test file by the Stage 4a inventory`, [loc(l.target.path, l.target.symbol)], mand, "INVENTORY");
    else if (!test && l.target.symbol !== null && ev.language(l.target.path) === "script" && ev.scriptPaths.has(l.target.path) && r.basis === "DECLARED_ONLY") {
      dangling.push({ from: l.link_id, reference: `${l.target.path}#${l.target.symbol}`, reason: "symbol not in the syntax-level symbol table" });
      add("CDAS-REQ-UNRESOLVED-LINK", l.link_id, "INCONCLUSIVE", `implements link ${l.link_id} names symbol '${l.target.symbol}' in ${l.target.path}, which is not in the Stage 4b syntax-level symbol table (top-level function/class/method/variable forms); this is not proof that the symbol is absent`, [loc(l.target.path, l.target.symbol)], mand, "CODE_INDEX");
    }
    edge(nid.req(l.requirement_id), id, test ? "verified_by" : "implemented_by", r.evidenced ? "EVIDENCED" : "DECLARED", r.basis);
    if (reqs.has(l.requirement_id)) bump(test ? verified : implemented, l.requirement_id, r.evidenced);
  }

  /* hierarchy edges */
  for (const u of file.use_cases) for (const r of u.requirement_ids) edge(nid.req(r), nid.uc(u.id), "decomposes", "DECLARED", "DECLARED_ONLY");
  for (const r of file.requirements) for (const d of r.depends_on) edge(nid.req(r.id), nid.req(d), "depends_on", "DECLARED", "DECLARED_ONLY");
  for (const a of file.acceptance_criteria) {
    for (const r of a.requirement_ids) edge(nid.req(r), nid.ac(a.id), "refines", "DECLARED", "DECLARED_ONLY");
    for (const u of a.use_case_ids) edge(nid.uc(u), nid.ac(a.id), "refines", "DECLARED", "DECLARED_ONLY");
    if (a.check?.kind === "outcome") edge(nid.ac(a.id), nid.out(a.check.outcome_id), "checked_by", "DECLARED", "OUTCOME_CONTRACT");
    else if (a.check?.kind === "test") {
      const r = resolve(a.check.path, a.check.name, true);
      if (!r.bound) {
        dangling.push({ from: a.id, reference: a.check.path, reason: `check target ${a.check.path} is not a bound file in scope` });
        add("CDAS-REQ-UNRESOLVED-LINK", a.id, "FAIL", `acceptance criterion ${a.id} names test ${a.check.path}, which is not a bound file in scope`, [loc(a.check.path, a.check.name)], a.requirement_ids.some(mandatoryReq), "FILE_MANIFEST");
      } else {
        linkedTestPaths.add(a.check.path);
        const id = nid.test(a.check.path, a.check.name);
        node({ node_id: id, type: "test", label: `${a.check.path}${a.check.name ? `#${a.check.name}` : ""}`, location: loc(a.check.path, a.check.name) });
        edge(nid.ac(a.id), id, "checked_by", r.evidenced ? "EVIDENCED" : "DECLARED", r.basis);
        for (const q of a.requirement_ids) if (reqs.has(q)) bump(verified, q, r.evidenced);
        if (!ev.tests.has(a.check.path))
          add("CDAS-REQ-UNRESOLVED-LINK", a.id, "INCONCLUSIVE", `acceptance criterion ${a.id} names ${a.check.path}, which exists but is not classified as a test file by the Stage 4a inventory`, [loc(a.check.path, a.check.name)], a.requirement_ids.some(mandatoryReq), "INVENTORY");
      }
    }
  }
  const outcomeByReq = new Map<string, string[]>();
  for (const o of file.outcomes) {
    for (const r of o.requirement_ids) {
      edge(nid.req(r), nid.out(o.outcome_id), "asserted_by", "DECLARED", "OUTCOME_CONTRACT");
      (outcomeByReq.get(r) ?? outcomeByReq.set(r, []).get(r)!).push(o.outcome_id);
    }
    for (const eid of triggerEndpoints.get(o.outcome_id) ?? []) {
      node({ node_id: nid.ep(eid), type: "endpoint", label: eid, location: null });
      edge(nid.out(o.outcome_id), nid.ep(eid), "triggers", "EVIDENCED", "INVENTORY_ENDPOINT");
    }
  }

  /* planned tasks (plan phase) */
  const plannedByReq = new Map<string, Set<string>>();
  const plannedTests = new Map<string, Set<string>>();
  if (plan !== null) {
    for (const t of plan.tasks) {
      node({ node_id: nid.task(t.task_id), type: "task", label: t.title, location: null });
      const rs = new Set<string>(t.requirement_ids);
      for (const oid of t.outcome_ids) for (const r of outs.get(oid)?.requirement_ids ?? []) rs.add(r);
      for (const r of [...rs].sort(cmp)) {
        if (!reqs.has(r)) continue;
        (plannedByReq.get(r) ?? plannedByReq.set(r, new Set()).get(r)!).add(t.task_id);
        edge(nid.req(r), nid.task(t.task_id), "planned_by", "DECLARED", "PLAN_TASK");
      }
    }
    for (const pt of plan.tests) {
      const rs = new Set<string>();
      for (const oid of pt.covers_outcome_ids) for (const r of outs.get(oid)?.requirement_ids ?? []) rs.add(r);
      for (const aid of pt.covers_ac_ids) for (const r of acs.get(aid)?.requirement_ids ?? []) rs.add(r);
      for (const r of rs) (plannedTests.get(r) ?? plannedTests.set(r, new Set()).get(r)!).add(pt.test_id);
    }
  }

  /* implementation / verification gaps: declared link, evidenced link, outcome contract or planned task counts as a source */
  for (const r of file.requirements) {
    const impl = implemented.get(r.id), planned = plannedByReq.get(r.id);
    if (!impl && !planned)
      add("CDAS-REQ-NO-IMPLEMENTATION", r.id, "NEEDS_SPECIFICATION", `requirement ${r.id} has no implements link and no planned task; consulted: ${file.links.length} declared links, ${plan === null ? "no plan" : `${plan.tasks.length} plan tasks`}. This is a traceability gap and does not establish that the behavior is absent from the repository`, [loc(reqPath, r.id)], r.mandatory, "TRACEABILITY");
    const ver = verified.get(r.id), oc = outcomeByReq.get(r.id), pt = plannedTests.get(r.id);
    if (!ver && !oc?.length && !pt?.size)
      add("CDAS-REQ-NO-VERIFICATION", r.id, "NEEDS_SPECIFICATION", `requirement ${r.id} has no verified_by link, no test check on an acceptance criterion, no outcome contract and no planned test; this is a traceability gap and does not establish that the behavior is untested`, [loc(reqPath, r.id)], r.mandatory, "TRACEABILITY");
  }

  /* reverse direction: production endpoints and tests with no requirement-side link */
  const triggered = new Set([...triggerEndpoints.values()].flat());
  const unlinkedEndpoints = ev.endpoints
    .filter((e) => e.origin === "production")
    .filter((e) => !triggered.has(e.id) && !linkedCodePaths.has(e.registration_path) && !(e.handler_path !== null && linkedCodePaths.has(e.handler_path)))
    .map((e) => e.id).sort(cmp);
  const allTests = [...ev.tests].sort(cmp);
  const unlinkedTests = allTests.filter((p) => !linkedTestPaths.has(p));

  const count = (ids: string[], pred: (id: string) => boolean): { total: number; covered: number; not_covered: string[] } => {
    const sorted = [...ids].sort(cmp);
    const not = sorted.filter((i) => !pred(i));
    return { total: sorted.length, covered: sorted.length - not.length, not_covered: not };
  };
  const reqIds = file.requirements.map((r) => r.id);
  const ucByReq = new Set(file.use_cases.flatMap((u) => u.requirement_ids));
  const outcomePlanned = new Set(plan?.tasks.flatMap((t) => t.outcome_ids) ?? []);

  const coverageBody = {
    schema: COVERAGE_SCHEMA as typeof COVERAGE_SCHEMA,
    dimensions: {
      requirements_with_use_case: count(reqIds, (r) => ucByReq.has(r)),
      requirements_with_acceptance_criterion: count(reqIds, (r) => (acByReq.get(r)?.length ?? 0) > 0),
      acceptance_criteria_with_check: count(file.acceptance_criteria.map((a) => a.id), (a) => acs.get(a)?.check !== null),
      requirements_with_outcome_contract: count(reqIds, (r) => (outcomeByReq.get(r)?.length ?? 0) > 0),
      requirements_with_declared_implementation: count(reqIds, (r) => (implemented.get(r)?.declared ?? 0) > 0),
      requirements_with_evidenced_implementation: count(reqIds, (r) => (implemented.get(r)?.evidenced ?? 0) > 0),
      requirements_with_planned_task: count(reqIds, (r) => (plannedByReq.get(r)?.size ?? 0) > 0),
      requirements_with_declared_verification: count(reqIds, (r) => (verified.get(r)?.declared ?? 0) > 0),
      requirements_with_evidenced_verification: count(reqIds, (r) => (verified.get(r)?.evidenced ?? 0) > 0),
      outcomes_planned: count(file.outcomes.map((o) => o.outcome_id), (o) => outcomePlanned.has(o)),
      outcomes_observed: count(file.outcomes.map((o) => o.outcome_id), () => false),
    },
    reverse: {
      endpoints: { total: ev.endpoints.filter((e) => e.origin === "production").length, linked: ev.endpoints.filter((e) => e.origin === "production").length - unlinkedEndpoints.length, unlinked: unlinkedEndpoints },
      tests: { total: allTests.length, linked: allTests.length - unlinkedTests.length, unlinked: unlinkedTests },
    },
    observed_outcomes: { status: "NOT_PERFORMED" as const, reason: "Stage 7 does not execute anything; observed outcomes are produced by the Stage 8 sandbox runner" },
    scalar: { value: null, basis: "no aggregate score is computed: the raw counts per dimension are the report (CR-4)" },
  };
  const coverage: Coverage = { ...coverageBody, digest: hashJson(coverageBody) };

  const sortedNodes = [...nodes.values()].sort((a, b) => cmp(a.node_id, b.node_id));
  const sortedEdges = edges.sort((a, b) => cmp(a.from, b.from) || cmp(a.to, b.to) || cmp(a.type, b.type));
  const limits = [
    "A missing link is a traceability gap, not proof that behavior is absent from the repository.",
    "A declared or evidenced link does not establish that the linked behavior is correct; behavioral verification is Stage 8.",
    "Symbol links are existence-checked against the Stage 4b syntax-level symbol table for JS/TS only; C# (syntax-only, no semantic model) and C++ (no call resolution) links are bound to the file and marked FILE_BOUND_SYMBOL_NOT_ANALYZED.",
    "Endpoint matching uses the Stage 4a inventory, which is not complete (runtime coverage is 0; C# discovery is syntax-only).",
    "Reverse orphans list production endpoints and test files with no requirement-side link; code symbols are not enumerated.",
  ];
  const trBody = {
    schema: TRACEABILITY_SCHEMA as typeof TRACEABILITY_SCHEMA,
    nodes: sortedNodes, edges: sortedEdges,
    dangling: dangling.sort((a, b) => cmp(a.from, b.from) || cmp(a.reference, b.reference)),
    orphans: {
      requirements_without_implementation: coverageBody.dimensions.requirements_with_declared_implementation.not_covered.filter((r) => !plannedByReq.has(r)),
      requirements_without_verification: reqIds.filter((r) => !verified.has(r) && !(outcomeByReq.get(r)?.length) && !plannedTests.has(r)).sort(cmp),
      code_without_requirement: unlinkedEndpoints.map((id) => {
        const e = ev.endpoints.find((x) => x.id === id)!;
        return { kind: "endpoint" as const, id, location: { path: e.registration_path, line: e.registration_line, column: null, symbol: null } };
      }),
      tests_without_requirement: unlinkedTests,
    },
    limits,
  };
  const traceability: Traceability = { ...trBody, digest: hashJson(trBody) };

  checks.sort((a, b) => cmp(a.rule_id, b.rule_id) || cmp(a.subject ?? "", b.subject ?? "") || cmp(a.reason, b.reason));
  return { checks, traceability, coverage, limits, gaps: pending.sort((a, b) => cmp(a.gap_id, b.gap_id)) };
}
