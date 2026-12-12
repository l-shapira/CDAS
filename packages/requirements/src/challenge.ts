import { hashJson } from "@cdas/core";
import { SPEC_REQUEST_SCHEMA, type Location, type RuleStatus, type SpecRequest } from "@cdas/findings";
import { matchesGlob, type ScopeSpec } from "@cdas/store";
import { classifyFile } from "@cdas/repo-intel";
import { counterfactual } from "./counterfactual.js";
import type { RepoEvidence } from "./evidence.js";
import type { CounterfactualResult, Plan, RequirementsFile, RuleOutcome } from "./schemas.js";
import { PLAN_RULES, type PlanRuleId } from "./vocab.js";

/**
 * Plan Challenge Gate PLAN-001..018 (spec §48.10), counterfactual assumption checks (§48.11) and the §34.9 inception
 * rule. Each check is a structural or evidence-lookup fact over the supplied plan, the requirements file and the
 * deterministic repository evidence. Items that cannot be resolved mechanically are NEEDS_SPECIFICATION or INCONCLUSIVE
 * (§54 supersedes "AI plan critique"); adequacy of a declared control is never judged, only presence and linkage.
 */

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const planLoc = (planPath: string, id: string | null): Location => ({ path: planPath, line: null, column: null, symbol: id });
const fileLoc = (path: string, symbol: string | null): Location => ({ path, line: null, column: null, symbol });

export interface ChallengeInput {
  plan: Plan;
  planPath: string;
  requirements: RequirementsFile;
  evidence: RepoEvidence;
  /** The repository scope the subject was bound under (deny globs apply to planned paths too). */
  scope: ScopeSpec;
}

export interface ChallengeResult {
  plan_rules: RuleOutcome[];
  counterfactuals: CounterfactualResult[];
  specification_requests: SpecRequest[];
  gaps: { gap_id: string; area: string; status: "NOT_PERFORMED" | "INCONCLUSIVE" | "NEEDS_SPECIFICATION"; reason: string }[];
  limits: string[];
}

export function challengePlan(i: ChallengeInput): ChallengeResult {
  const { plan, requirements: reqs, evidence: ev } = i;
  const out: RuleOutcome[] = [];
  const specs: SpecRequest[] = [];
  const gaps: ChallengeResult["gaps"] = [];

  const push = (rule: string, subject: string | null, status: RuleStatus, reason: string, locations: Location[], blocking: boolean, basis: string): void => {
    const title = (PLAN_RULES as Record<string, { title: string }>)[rule]?.title;
    out.push({
      rule_id: rule, subject, status, reason: title ? `${title} ${reason}` : reason, locations,
      blocking: status === "PASS" || status === "NOT_APPLICABLE" ? false : blocking, evidence_basis: basis,
    });
  };
  const notApplicable = (rule: PlanRuleId, why: string): void => push(rule, null, "NOT_APPLICABLE", `Not applicable: ${why}`, [], false, "STRUCTURE");

  const outcomes = new Map(reqs.outcomes.map((o) => [o.outcome_id, o]));
  const reqIds = new Map(reqs.requirements.map((r) => [r.id, r]));
  const acs = new Map(reqs.acceptance_criteria.map((a) => [a.id, a]));
  const tasks = new Map(plan.tasks.map((t) => [t.task_id, t]));
  const tasksByOutcome = new Map<string, string[]>();
  for (const t of plan.tasks) for (const o of t.outcome_ids) (tasksByOutcome.get(o) ?? tasksByOutcome.set(o, []).get(o)!).push(t.task_id);
  const addedPaths = new Set(plan.tasks.flatMap((t) => t.components.filter((c) => c.change === "ADD").map((c) => c.path)));
  const taskLoc = (id: string): Location[] => [planLoc(i.planPath, id)];

  /* PLAN-001 */
  if (reqs.outcomes.length === 0)
    push("PLAN-001", null, "NEEDS_SPECIFICATION", "No outcome contract is declared, so no outcome can be mapped to a task.", [planLoc(i.planPath, null)], true, "STRUCTURE");
  for (const o of [...reqs.outcomes].sort((a, b) => cmp(a.outcome_id, b.outcome_id))) {
    const ts = (tasksByOutcome.get(o.outcome_id) ?? []).sort(cmp);
    if (ts.length > 0) push("PLAN-001", o.outcome_id, "PASS", `Outcome ${o.outcome_id} is addressed by task(s) ${ts.join(", ")}.`, [], false, "STRUCTURE");
    else push("PLAN-001", o.outcome_id, "FAIL", `Outcome ${o.outcome_id} is named by no plan task.`, [planLoc(i.planPath, null)], o.mandatory, "STRUCTURE");
  }

  /* PLAN-002 */
  for (const t of [...plan.tasks].sort((a, b) => cmp(a.task_id, b.task_id))) {
    const missingOut = t.outcome_ids.filter((o) => !outcomes.has(o));
    const missingReq = t.requirement_ids.filter((r) => !reqIds.has(r));
    if (missingOut.length || missingReq.length)
      push("PLAN-002", t.task_id, "FAIL", `Task ${t.task_id} references undeclared ${[...missingOut, ...missingReq].join(", ")}.`, taskLoc(t.task_id), true, "STRUCTURE");
    else if (t.kind === "OUTCOME") {
      if (t.outcome_ids.length === 0) push("PLAN-002", t.task_id, "FAIL", `Task ${t.task_id} is kind OUTCOME but names no outcome.`, taskLoc(t.task_id), true, "STRUCTURE");
      else push("PLAN-002", t.task_id, "PASS", `Task ${t.task_id} maps to outcome(s) ${[...t.outcome_ids].sort(cmp).join(", ")}.`, [], false, "STRUCTURE");
    } else if (t.enabling_reason === null || t.requirement_ids.length === 0)
      push("PLAN-002", t.task_id, "FAIL", `Task ${t.task_id} is ENABLING but does not state an enabling_reason and a requirement it enables.`, taskLoc(t.task_id), true, "STRUCTURE");
    else push("PLAN-002", t.task_id, "PASS", `Task ${t.task_id} is enabling work for ${[...t.requirement_ids].sort(cmp).join(", ")}.`, [], false, "STRUCTURE");
  }

  /* PLAN-003 */
  const deps = plan.tasks.flatMap((t) => t.dependencies.map((d) => ({ task: t.task_id, ...d })));
  if (deps.length === 0) notApplicable("PLAN-003", "no task declares a new dependency edge");
  else if (plan.architecture === null)
    push("PLAN-003", null, "NEEDS_SPECIFICATION", `${deps.length} dependency edge(s) are declared but the plan declares no architecture direction (architecture is null); CDAS does not infer one.`, [planLoc(i.planPath, null)], true, "STRUCTURE");
  else {
    for (const d of deps.sort((a, b) => cmp(`${a.task}|${a.from}|${a.to}`, `${b.task}|${b.from}|${b.to}`))) {
      const hit = plan.architecture.forbidden_dependencies.find((r) => matchesGlob(d.from, r.from) && matchesGlob(d.to, r.to));
      if (hit) push("PLAN-003", d.task, "FAIL", `Dependency ${d.from} -> ${d.to} matches forbidden direction ${hit.from} -> ${hit.to} (${hit.reason}).`, [fileLoc(d.from, null)], true, "STRUCTURE");
      else push("PLAN-003", d.task, "PASS", `Dependency ${d.from} -> ${d.to} matches none of ${plan.architecture.forbidden_dependencies.length} forbidden direction rule(s).`, [], false, "STRUCTURE");
    }
  }

  /* PLAN-004 / PLAN-005 */
  const changes = [...plan.interface_changes].sort((a, b) => cmp(a.change_id, b.change_id));
  if (changes.length === 0) { notApplicable("PLAN-004", "no interface change is declared"); notApplicable("PLAN-005", "no interface change is declared"); }
  for (const c of changes) {
    const declared = new Set(c.affected_consumers.map((x) => x.path));
    let evidenced: string[] = [];
    let basis = "";
    let unresolvedTarget: string | null = null;
    let unclassified: string[] = [];
    if (c.target.kind === "endpoint") {
      const method = c.target.method;
      const t = c.target.route.split("/").filter(Boolean).map((s) => (s.startsWith(":") || /^\{[^}]*\}$/.test(s) ? "{}" : s)).join("/");
      const eps = ev.endpoints.filter((e) => e.origin === "production" && e.method === method && e.template === `/${t}`);
      evidenced = [...new Set(eps.flatMap((e) => [...e.client_ref_paths, ...e.test_ref_paths]))].sort(cmp);
      basis = `inventory client/test references of ${eps.length} matching endpoint(s)`;
      unclassified = eps.filter((e) => e.status !== "CLASSIFIED").map((e) => e.id).sort(cmp);
      if (eps.length === 0) unresolvedTarget = `endpoint ${method} ${c.target.route} matches no inventoried production endpoint, so no consumer evidence exists to assess (the inventory is not complete)`;
    } else {
      const sym = ev.index.symbols.find((s) => s.path === (c.target as { path: string }).path && s.name === (c.target as { symbol: string }).symbol);
      evidenced = sym ? [...new Set(ev.index.calls.filter((e) => e.to === sym.symbol_id && e.status === "CONFIRMED").map((e) => e.from_path))].sort(cmp) : [];
      basis = sym ? "confirmed call edges in the code index" : "symbol not in the code index (no consumer evidence available)";
      if (!sym) unresolvedTarget = `symbol ${(c.target as { path: string }).path}#${(c.target as { symbol: string }).symbol} is not in the code index, so no consumer evidence exists to assess (not proof that it has no consumers)`;
    }
    const missing = evidenced.filter((p) => !declared.has(p));
    if (unresolvedTarget !== null)
      push("PLAN-004", c.change_id, "INCONCLUSIVE", `Change ${c.change_id} cannot be assessed: target unresolved, ${unresolvedTarget}. Declared consumers (${declared.size}) were not compared with repository evidence.`, taskLoc(c.task_id), true, "INVENTORY+CODE_INDEX");
    else if (missing.length > 0)
      push("PLAN-004", c.change_id, "FAIL", `Change ${c.change_id} omits consumer(s) the repository evidence shows: ${missing.join(", ")} (${basis}).`, missing.map((p) => fileLoc(p, null)), true, "INVENTORY+CODE_INDEX");
    else if (unclassified.length > 0)
      push("PLAN-004", c.change_id, "INCONCLUSIVE", `Change ${c.change_id} cannot be assessed: target unresolved, ${unclassified.length} matching endpoint inventory entr${unclassified.length === 1 ? "y is" : "ies are"} not CLASSIFIED (${unclassified.join(", ")}), so their consumer references are not established; no undeclared consumer was evidenced, which is not evidence that none exists. Declared consumers (${declared.size}) were not fully compared with repository evidence.`, taskLoc(c.task_id), true, "INVENTORY+CODE_INDEX");
    else push("PLAN-004", c.change_id, "PASS", `Change ${c.change_id} lists ${declared.size} consumer(s); ${evidenced.length} evidenced consumer(s) found (${basis}) are all listed. Consumers outside the repository are not visible.`, [], false, "INVENTORY+CODE_INDEX");
    if (c.compatibility === "BREAKING") {
      if (c.migration === null && c.versioning === null)
        push("PLAN-005", c.change_id, "FAIL", `Change ${c.change_id} is BREAKING but declares neither a migration nor a versioning strategy.`, taskLoc(c.task_id), true, "STRUCTURE");
      else push("PLAN-005", c.change_id, "PASS", `Change ${c.change_id} is BREAKING and declares ${c.migration !== null ? "a migration" : ""}${c.migration !== null && c.versioning !== null ? " and " : ""}${c.versioning !== null ? "a versioning strategy" : ""}.`, [], false, "STRUCTURE");
    }
  }
  if (changes.length > 0 && !changes.some((c) => c.compatibility === "BREAKING")) notApplicable("PLAN-005", "no declared interface change is BREAKING (compatibility is declared, not inferred)");

  /* PLAN-006 / PLAN-012 */
  const coveredOutcomes = new Set(plan.tests.flatMap((t) => t.covers_outcome_ids));
  const coveredAcs = new Set(plan.tests.flatMap((t) => t.covers_ac_ids));
  for (const o of [...reqs.outcomes].sort((a, b) => cmp(a.outcome_id, b.outcome_id))) {
    if (coveredOutcomes.has(o.outcome_id)) push("PLAN-006", o.outcome_id, "PASS", `Outcome ${o.outcome_id} is covered by a planned test.`, [], false, "STRUCTURE");
    else push("PLAN-006", o.outcome_id, "FAIL", `No planned test covers outcome ${o.outcome_id}.`, [planLoc(i.planPath, null)], o.mandatory, "STRUCTURE");
  }
  if (reqs.outcomes.length === 0) push("PLAN-006", null, "NEEDS_SPECIFICATION", "No outcome contract is declared, so required tests cannot be determined.", [planLoc(i.planPath, null)], true, "STRUCTURE");
  for (const t of [...plan.tests].sort((a, b) => cmp(a.test_id, b.test_id))) {
    if (!tasks.has(t.task_id)) push("PLAN-006", t.test_id, "FAIL", `Planned test ${t.test_id} references undeclared task ${t.task_id}.`, [planLoc(i.planPath, t.test_id)], true, "STRUCTURE");
    if (classifyFile(t.path).test_evidence === null && !ev.tests.has(t.path))
      push("PLAN-006", t.test_id, "FAIL", `Planned test ${t.test_id} at ${t.path} is not recognized as a test file by the CDAS path classification, so it cannot count as a test.`, [fileLoc(t.path, null)], true, "INVENTORY");
    for (const o of t.covers_outcome_ids) if (!outcomes.has(o)) push("PLAN-006", t.test_id, "FAIL", `Planned test ${t.test_id} covers undeclared outcome ${o}.`, [planLoc(i.planPath, t.test_id)], true, "STRUCTURE");
    for (const a of t.covers_ac_ids) if (!acs.has(a)) push("PLAN-012", t.test_id, "FAIL", `Planned test ${t.test_id} covers undeclared acceptance criterion ${a}.`, [planLoc(i.planPath, t.test_id)], true, "STRUCTURE");
  }
  if (reqs.acceptance_criteria.length === 0) push("PLAN-012", null, "NEEDS_SPECIFICATION", "No acceptance criterion is declared.", [planLoc(i.planPath, null)], true, "STRUCTURE");
  for (const a of [...reqs.acceptance_criteria].sort((x, y) => cmp(x.id, y.id))) {
    const mand = a.requirement_ids.some((r) => reqIds.get(r)?.mandatory === true);
    const viaOutcome = a.check?.kind === "outcome" && coveredOutcomes.has(a.check.outcome_id);
    const viaTest = a.check?.kind === "test" && ev.tests.has(a.check.path);
    if (coveredAcs.has(a.id) || viaOutcome || viaTest)
      push("PLAN-012", a.id, "PASS", `Acceptance criterion ${a.id} is covered by ${coveredAcs.has(a.id) ? "a planned test" : viaOutcome ? "a planned test of its outcome contract" : "an existing test file named by its check"}.`, [], false, "STRUCTURE");
    else push("PLAN-012", a.id, "FAIL", `Acceptance criterion ${a.id} is covered by no planned test, no planned test of its outcome contract and no existing test named by its check.`, [planLoc(i.planPath, null)], mand, "STRUCTURE");
  }

  /* PLAN-007 / PLAN-008: presence/linkage only; adequacy is not judged */
  const boundaryPaths = new Set([
    ...ev.endpoints.flatMap((e) => (e.origin === "production" ? [e.registration_path, ...(e.handler_path ? [e.handler_path] : [])] : [])),
    ...ev.consumers.filter((c) => c.origin === "production").map((c) => c.path),
  ]);
  let any78 = false;
  for (const t of [...plan.tasks].sort((a, b) => cmp(a.task_id, b.task_id))) {
    const touches = t.components.filter((c) => boundaryPaths.has(c.path)).map((c) => c.path);
    if (t.trust_boundary.new_inputs.length > 0) {
      any78 = true;
      push("PLAN-007", t.task_id, t.error_paths.length > 0 ? "PASS" : "FAIL", t.error_paths.length > 0 ? `Task ${t.task_id} declares ${t.error_paths.length} error path(s) for its ${t.trust_boundary.new_inputs.length} new trust-boundary input(s).` : `Task ${t.task_id} declares ${t.trust_boundary.new_inputs.length} new trust-boundary input(s) and no error path.`, taskLoc(t.task_id), true, "STRUCTURE");
      push("PLAN-008", t.task_id, t.security_controls.length > 0 ? "PASS" : "FAIL", t.security_controls.length > 0 ? `Task ${t.task_id} declares ${t.security_controls.length} security control(s) for its new trust-boundary input(s) (presence only; adequacy is not judged).` : `Task ${t.task_id} declares new trust-boundary input(s) and no security control.`, taskLoc(t.task_id), true, "STRUCTURE");
    } else if (touches.length > 0) {
      any78 = true;
      const st: RuleStatus = t.trust_boundary.attested_none ? "PASS" : "NEEDS_SPECIFICATION";
      const why = t.trust_boundary.attested_none
        ? `Task ${t.task_id} touches endpoint/consumer-registering file(s) ${touches.join(", ")} and declares (attests) no new trust-boundary input; the attestation is a declaration and is not verified.`
        : `Task ${t.task_id} touches endpoint/consumer-registering file(s) ${touches.join(", ")} and declares no new trust-boundary input and no attestation that none is introduced; CDAS cannot determine this.`;
      push("PLAN-007", t.task_id, st, why, taskLoc(t.task_id), true, "INVENTORY+DECLARATION");
      push("PLAN-008", t.task_id, st, why, taskLoc(t.task_id), true, "INVENTORY+DECLARATION");
    }
  }
  if (!any78) { notApplicable("PLAN-007", "no task declares a new trust-boundary input or touches an inventoried endpoint/consumer file"); notApplicable("PLAN-008", "no task declares a new trust-boundary input or touches an inventoried endpoint/consumer file"); }

  /* PLAN-009 */
  const uses = plan.tasks.flatMap((t) => t.pattern_use.map((p) => ({ task: t.task_id, ...p })));
  if (uses.length === 0) notApplicable("PLAN-009", "no task declares pattern use (CDAS cannot detect an undeclared deviation from the cataloged patterns)");
  for (const u of uses.sort((a, b) => cmp(`${a.task}|${a.pattern_id}`, `${b.task}|${b.pattern_id}`))) {
    if (ev.patterns.has(u.pattern_id)) push("PLAN-009", u.task, "PASS", `Task ${u.task} reuses cataloged pattern ${u.pattern_id}.`, [], false, "PATTERN_CATALOG");
    else if (u.exception !== null) push("PLAN-009", u.task, "PASS", `Task ${u.task} documents an exception for pattern ${u.pattern_id} (not in the catalog of ${ev.patterns.size} pattern(s)).`, [], false, "DECLARATION");
    else push("PLAN-009", u.task, "FAIL", `Task ${u.task} names pattern ${u.pattern_id}, which is not in the pattern catalog, and documents no exception.`, taskLoc(u.task), true, "PATTERN_CATALOG");
  }

  /* PLAN-010 */
  for (const t of [...plan.tasks].sort((a, b) => cmp(a.task_id, b.task_id))) {
    const bad: { text: string; loc: Location }[] = [];
    for (const c of t.components) {
      const inPlan = plan.scope.allow.some((g) => matchesGlob(c.path, g));
      const denied = i.scope.deny.some((g) => matchesGlob(c.path, g)) || !i.scope.allow.some((g) => matchesGlob(c.path, g));
      if (!inPlan) bad.push({ text: `${c.path} (outside the plan's declared scope)`, loc: fileLoc(c.path, c.symbol) });
      else if (denied) bad.push({ text: `${c.path} (excluded by the repository scope)`, loc: fileLoc(c.path, c.symbol) });
    }
    if (bad.length) push("PLAN-010", t.task_id, "FAIL", `Task ${t.task_id} touches ${bad.map((b) => b.text).join("; ")}.`, bad.map((b) => b.loc), true, "SCOPE");
    else push("PLAN-010", t.task_id, "PASS", `All ${t.components.length} component path(s) of task ${t.task_id} lie inside the plan scope and the repository scope.`, [], false, "SCOPE");
  }

  /* PLAN-011 */
  const added = plan.tasks.flatMap((t) => t.components.filter((c) => c.change === "ADD").map((c) => ({ task: t.task_id, c })));
  if (added.length === 0) notApplicable("PLAN-011", "no component is ADDed");
  const namesByIndex = new Map<string, string[]>();
  for (const s of ev.index.symbols) (namesByIndex.get(s.name) ?? namesByIndex.set(s.name, []).get(s.name)!).push(s.path);
  for (const { task, c } of added.sort((a, b) => cmp(`${a.task}|${a.c.path}|${a.c.symbol}`, `${b.task}|${b.c.path}|${b.c.symbol}`))) {
    const label = `${c.path}${c.symbol ? `#${c.symbol}` : ""}`;
    if (ev.bound.has(c.path) && (c.symbol === null || ev.index.symbols.some((s) => s.path === c.path && s.name === c.symbol)))
      push("PLAN-011", task, "FAIL", `Task ${task} ADDs ${label}, which already exists in the bound repository.`, [fileLoc(c.path, c.symbol)], true, "CODE_INDEX");
    else if (c.symbol !== null && (namesByIndex.get(c.symbol)?.length ?? 0) > 0) {
      const where = (namesByIndex.get(c.symbol) ?? []).sort(cmp);
      if (c.duplicate_justification !== null) push("PLAN-011", task, "PASS", `Task ${task} ADDs ${label}; a symbol of the same name exists in ${where.join(", ")} and the plan justifies it.`, [], false, "CODE_INDEX");
      else push("PLAN-011", task, "INCONCLUSIVE", `Task ${task} ADDs ${label}; a symbol of the same name exists in ${where.join(", ")} (candidate duplicate by name only; CDAS does not conclude duplication from a name) and the plan gives no justification.`, where.map((p) => fileLoc(p, c.symbol)), true, "CODE_INDEX");
    } else push("PLAN-011", task, "PASS", `Task ${task} ADDs ${label}; no symbol of that name exists in the code index.`, [], false, "CODE_INDEX");
  }

  /* PLAN-013 */
  const refs: { task: string; path: string; symbol: string | null; why: string }[] = [];
  for (const t of plan.tasks) for (const c of t.components) if (c.change !== "ADD") refs.push({ task: t.task_id, path: c.path, symbol: c.symbol, why: `${c.change} component` });
  for (const c of plan.interface_changes) {
    if (c.target.kind === "symbol") refs.push({ task: c.task_id, path: c.target.path, symbol: c.target.symbol, why: `interface change ${c.change_id} target` });
    for (const k of c.affected_consumers) refs.push({ task: c.task_id, path: k.path, symbol: k.symbol, why: `consumer of ${c.change_id}` });
  }
  for (const t of plan.tasks) for (const d of t.dependencies) for (const p of [d.from, d.to]) refs.push({ task: t.task_id, path: p, symbol: null, why: "dependency edge endpoint" });
  const seenRef = new Set<string>();
  const symbolsOf = new Map<string, Set<string>>();
  for (const s of ev.index.symbols) (symbolsOf.get(s.path) ?? symbolsOf.set(s.path, new Set()).get(s.path)!).add(s.name);
  for (const r of refs.sort((a, b) => cmp(`${a.task}|${a.path}|${a.symbol}|${a.why}`, `${b.task}|${b.path}|${b.symbol}|${b.why}`))) {
    const k = `${r.task}|${r.path}|${r.symbol}|${r.why}`;
    if (seenRef.has(k)) continue;
    seenRef.add(k);
    const label = `${r.path}${r.symbol ? `#${r.symbol}` : ""}`;
    if (!ev.bound.has(r.path) && !addedPaths.has(r.path))
      push("PLAN-013", r.task, "FAIL", `${r.why} ${label} does not exist in the bound repository and is not ADDed by the plan.`, [fileLoc(r.path, r.symbol)], true, "FILE_MANIFEST");
    else if (r.symbol !== null && ev.bound.has(r.path) && ev.language(r.path) === "script" && ev.scriptPaths.has(r.path) && !symbolsOf.get(r.path)?.has(r.symbol))
      push("PLAN-013", r.task, "INCONCLUSIVE", `${r.why} ${label}: the file exists but the symbol is not in the Stage 4b syntax-level symbol table (not proof that it is absent).`, [fileLoc(r.path, r.symbol)], true, "CODE_INDEX");
    else if (r.symbol !== null && ev.bound.has(r.path) && (ev.language(r.path) === "csharp" || ev.language(r.path) === "cpp"))
      push("PLAN-013", r.task, "INCONCLUSIVE", `${r.why} ${label}: the file exists; symbol existence is NOT_PERFORMED for ${ev.language(r.path) === "csharp" ? "C# (no semantic model)" : "C++ (no symbol table)"}.`, [fileLoc(r.path, r.symbol)], false, "FILE_MANIFEST");
    else push("PLAN-013", r.task, "PASS", `${r.why} ${label} resolves${ev.bound.has(r.path) ? " in the bound repository" : " to a component the plan ADDs"}.`, [], false, "FILE_MANIFEST");
  }
  for (const c of plan.interface_changes) {
    if (c.target.kind !== "endpoint") continue;
    const method = c.target.method;
    const t = `/${c.target.route.split("/").filter(Boolean).map((s) => (s.startsWith(":") || /^\{[^}]*\}$/.test(s) ? "{}" : s)).join("/")}`;
    const hit = ev.endpoints.some((e) => e.origin === "production" && e.method === method && e.template === t);
    if (hit) push("PLAN-013", c.change_id, "PASS", `Interface change ${c.change_id} endpoint ${method} ${c.target.route} is inventoried.`, [], false, "INVENTORY");
    else push("PLAN-013", c.change_id, "INCONCLUSIVE", `Interface change ${c.change_id} endpoint ${method} ${c.target.route} matches no inventoried production endpoint; inventory is not complete, so this is not proof that it does not exist.`, taskLoc(c.task_id), true, "INVENTORY");
  }

  /* PLAN-014 */
  const asmIds = new Map<string, number>();
  for (const a of plan.assumptions) asmIds.set(a.assumption_id, (asmIds.get(a.assumption_id) ?? 0) + 1);
  for (const [id, n] of [...asmIds].sort((a, b) => cmp(a[0], b[0]))) if (n > 1) push("PLAN-014", id, "FAIL", `Assumption id ${id} is declared ${n} times.`, [planLoc(i.planPath, id)], true, "STRUCTURE");
  for (const t of [...plan.tasks].sort((a, b) => cmp(a.task_id, b.task_id)))
    for (const a of t.assumption_ids) if (!asmIds.has(a)) push("PLAN-014", t.task_id, "FAIL", `Task ${t.task_id} relies on assumption ${a}, which is not listed.`, taskLoc(t.task_id), true, "STRUCTURE");
  if (plan.assumptions.length === 0)
    push("PLAN-014", null, "INCONCLUSIVE", "The plan lists no assumption. CDAS cannot detect unlisted assumptions, so completeness is not established.", [planLoc(i.planPath, null)], false, "STRUCTURE");
  else push("PLAN-014", null, "PASS", `${plan.assumptions.length} assumption(s) are listed with id, statement and risk. CDAS cannot detect unlisted assumptions; completeness is not established.`, [], false, "STRUCTURE");

  /* PLAN-015 + counterfactuals */
  const cfs: CounterfactualResult[] = [];
  for (const a of [...plan.assumptions].sort((x, y) => cmp(x.assumption_id, y.assumption_id))) {
    if (a.falsifier === null) {
      if (a.risk === "high") push("PLAN-015", a.assumption_id, "FAIL", `High-risk assumption ${a.assumption_id} has no verification method (falsifier query).`, [planLoc(i.planPath, a.assumption_id)], true, "STRUCTURE");
      continue;
    }
    const r = counterfactual(a.assumption_id, a.falsifier, ev);
    cfs.push(r);
    if (a.risk === "high") push("PLAN-015", a.assumption_id, "PASS", `High-risk assumption ${a.assumption_id} has a verification method (${a.falsifier.kind}); its result is ${r.status}.`, [], false, "STRUCTURE");
  }
  if (!plan.assumptions.some((a) => a.risk === "high")) notApplicable("PLAN-015", "no high-risk assumption is declared");

  /* PLAN-016 */
  const cx = plan.tasks.flatMap((t) => t.complexity.map((c) => ({ task: t.task_id, ...c })));
  if (cx.length === 0) notApplicable("PLAN-016", "no complexity unit is declared (CDAS cannot detect undeclared complexity)");
  for (const c of cx.sort((a, b) => cmp(`${a.task}|${a.unit}`, `${b.task}|${b.unit}`))) {
    const dangling = [...c.outcome_ids.filter((o) => !outcomes.has(o)), ...c.requirement_ids.filter((r) => !reqIds.has(r))];
    if (c.outcome_ids.length + c.requirement_ids.length === 0) push("PLAN-016", c.task, "FAIL", `Complexity unit '${c.unit}' of ${c.task} names no outcome or requirement.`, taskLoc(c.task), true, "STRUCTURE");
    else if (dangling.length) push("PLAN-016", c.task, "FAIL", `Complexity unit '${c.unit}' of ${c.task} references undeclared ${dangling.join(", ")}.`, taskLoc(c.task), true, "STRUCTURE");
    else push("PLAN-016", c.task, "PASS", `Complexity unit '${c.unit}' of ${c.task} is tied to ${[...c.outcome_ids, ...c.requirement_ids].sort(cmp).join(", ")}.`, [], false, "STRUCTURE");
  }

  /* PLAN-017 / PLAN-018 */
  const stateful = plan.tasks.filter((t) => t.affects_persistent_state).sort((a, b) => cmp(a.task_id, b.task_id));
  if (stateful.length === 0) { notApplicable("PLAN-017", "no task declares that it affects persistent state"); notApplicable("PLAN-018", "no task declares that it affects persistent state"); }
  for (const t of stateful) {
    push("PLAN-017", t.task_id, t.observability.length > 0 ? "PASS" : "FAIL", t.observability.length > 0 ? `Task ${t.task_id} declares ${t.observability.length} observability/audit item(s) (presence only).` : `Task ${t.task_id} affects persistent state and declares no observability or audit behavior.`, taskLoc(t.task_id), true, "STRUCTURE");
    push("PLAN-018", t.task_id, t.rollback !== null ? "PASS" : "FAIL", t.rollback !== null ? `Task ${t.task_id} declares rollback/recovery (presence only).` : `Task ${t.task_id} affects persistent state and declares no rollback/recovery.`, taskLoc(t.task_id), true, "STRUCTURE");
  }

  /* §34.9 at inception */
  const requestId = (kind: string, field: string, why: string): string => `SR-${hashJson({ kind, plan: plan.plan_id, field, why }).slice(0, 16)}`;
  const addSpec = (kind: SpecRequest["kind"], why: string, f: Plan["planned_fields"][number], question: string, required: string[]): string => {
    const id = requestId(kind, f.field_id, why);
    specs.push({
      schema: SPEC_REQUEST_SCHEMA, request_id: id, kind, status: "OPEN", raised_at: "PLAN",
      subject: { field: f.name, sink: f.sink, locations: [planLoc(i.planPath, f.field_id), fileLoc(f.intended_selector.path, f.intended_selector.symbol)] },
      question, required, answer: null,
    });
    return id;
  };
  const sortedFields = [...plan.planned_fields].sort((a, b) => cmp(a.field_id, b.field_id));
  const declCount = new Map<string, number>();
  for (const f of plan.planned_fields) if (f.declaration_id != null) declCount.set(f.declaration_id, (declCount.get(f.declaration_id) ?? 0) + 1);
  for (const [d, n] of [...declCount].sort((a, b) => cmp(a[0], b[0])))
    if (n > 1) push("CDAS-INCEPTION-ENVELOPE", d, "FAIL", `Planned declaration id '${d}' is used by ${n} planned fields; CDAS will not choose between them.`, [planLoc(i.planPath, null)], true, "STRUCTURE");
  const needsOutcome = new Set<string>();
  for (const f of sortedFields) {
    const pe = f.proposed_envelope;
    const t = tasks.get(f.task_id);
    const note = "binding_status PENDING_IMPLEMENTATION_BINDING; the planned envelope is a non-operative contract, not active enforcement, and the field is not reported as protected";
    const dangling = [
      ...(t === undefined ? [f.task_id] : []),
      ...f.purpose.requirement_ids.filter((r) => !reqIds.has(r)),
      ...f.purpose.outcome_ids.filter((o) => !outcomes.has(o)),
    ];
    const unlinked = t === undefined ? [] : f.purpose.outcome_ids.filter((o) => outcomes.has(o) && !t.outcome_ids.includes(o));
    const missing: string[] = [];
    if (pe.value_kind === null) missing.push("proposed_envelope.value_kind");
    if (pe.unit === null) missing.push("proposed_envelope.unit");
    if (pe.hard_min === null) missing.push("proposed_envelope.hard_min");
    if (pe.hard_max === null) missing.push("proposed_envelope.hard_max");
    if (f.sink === null) missing.push("sink");
    if (f.purpose.requirement_ids.length + f.purpose.outcome_ids.length === 0) missing.push("purpose (requirement_ids or outcome_ids)");
    const active = ev.envelopes.effective.find((d) => d.selector !== null && d.selector.path === f.intended_selector.path && d.selector.symbol === f.intended_selector.symbol) ?? null;
    const loc = [planLoc(i.planPath, f.field_id)];
    if (dangling.length > 0)
      push("CDAS-INCEPTION-ENVELOPE", f.field_id, "FAIL", `Planned field '${f.name}' (${f.field_id}) references undeclared ${dangling.join(", ")}.`, loc, true, "STRUCTURE");
    else if (unlinked.length > 0)
      push("CDAS-INCEPTION-ENVELOPE", f.field_id, "FAIL", `Planned field '${f.name}' (${f.field_id}) names outcome(s) ${unlinked.join(", ")} that task ${f.task_id} does not declare.`, loc, true, "STRUCTURE");
    else if (pe.hard_min !== null && pe.hard_max !== null && pe.hard_min > pe.hard_max)
      push("CDAS-INCEPTION-ENVELOPE", f.field_id, "FAIL", `Planned field '${f.name}' (${f.field_id}) proposes hard_min ${pe.hard_min} greater than hard_max ${pe.hard_max}.`, loc, true, "STRUCTURE");
    else if (missing.length > 0) {
      const id = addSpec("VALUE_ENVELOPE", `PLANNED_INCOMPLETE:${missing.join(",")}`, f,
        `Planned ${f.category} field '${f.name}' (${f.field_id}, task ${f.task_id}) has an incomplete planned envelope: missing ${missing.join(", ")}. CDAS will not assume a range, unit, scale or sink.`,
        missing);
      push("CDAS-INCEPTION-ENVELOPE", f.field_id, "NEEDS_SPECIFICATION", `Planned ${f.category} field '${f.name}' has an incomplete planned envelope (missing ${missing.join(", ")}); specification request ${id} raised. ${note}.`, loc, true, "STRUCTURE");
    } else if (active !== null && pe.unit !== null && active.unit !== pe.unit) {
      const id = addSpec("VALUE_ENVELOPE", "PLANNED_ACTIVE_UNIT_MISMATCH", f, `Planned field '${f.name}' (${f.field_id}) proposes unit '${pe.unit}' but active envelope '${active.declaration_id}' on the same selector declares '${active.unit}'. The plan-to-implementation binding must be reassessed; CDAS will not pick one.`, ["the intended unit", "a consistent planned and active declaration"]);
      push("CDAS-INCEPTION-ENVELOPE", f.field_id, "FAIL", `Planned field '${f.name}' proposes unit '${pe.unit}' but active envelope ${active.declaration_id} declares '${active.unit}'; specification request ${id} raised.`, loc, true, "ENVELOPE_LOAD");
    } else
      push("CDAS-INCEPTION-ENVELOPE", f.field_id, "PASS", `Planned ${f.category} field '${f.name}' has a structurally complete planned envelope bound to task ${f.task_id} (declaration completeness only; no bound is evaluated; ${note}).`, [], false, "STRUCTURE");
    gaps.push({
      gap_id: `GAP-INCEPTION-BINDING-${f.field_id}`, area: "34.9 inception", status: "NOT_PERFORMED",
      reason: active !== null
        ? `Planned field ${f.field_id}: active envelope ${active.declaration_id} exists on the intended selector, but plan-to-implementation binding has not been verified (PENDING_IMPLEMENTATION_BINDING). Enforcement analysis runs only against the active declaration.`
        : `Planned field ${f.field_id}: implementation binding is pending. Promotion requires the field to exist, the selector to be verified against the code, and a declaration to be added to ${ev.envelopes.path}; if the implemented field or sink differs from the plan, the binding must be reassessed.`,
    });
    if (f.sink !== null) needsOutcome.add(f.field_id);
  }
  for (const f of [...plan.planned_fields].sort((a, b) => cmp(a.field_id, b.field_id))) {
    if (!needsOutcome.has(f.field_id)) continue;
    const t = tasks.get(f.task_id);
    const has = (t?.outcome_ids ?? []).some((oid) => outcomes.get(oid)?.expected.some((a) => a.type === "out_of_envelope_rejected_no_side_effect" && a.args.field === f.name && (f.declaration_id == null || a.args.declaration_id === f.declaration_id)));
    if (has) push("CDAS-INCEPTION-OUTCOME-ASSERTION", f.field_id, "PASS", `An outcome contract of task ${f.task_id} asserts out_of_envelope_rejected_no_side_effect for '${f.name}'.`, [], false, "OUTCOME_CONTRACT");
    else {
      const id = addSpec("ACCEPTANCE_CRITERION", "OUTCOME_ASSERTION_MISSING", f, `Planned ${f.category} field '${f.name}' reaches value-moving sink '${f.sink}', but no outcome contract of task ${f.task_id} asserts out_of_envelope_rejected_no_side_effect for it.`, ["an outcome contract with the out_of_envelope_rejected_no_side_effect assertion for this field"]);
      push("CDAS-INCEPTION-OUTCOME-ASSERTION", f.field_id, "NEEDS_SPECIFICATION", `No outcome contract of task ${f.task_id} asserts out-of-envelope rejection with no side effect for '${f.name}'; specification request ${id} raised.`, [planLoc(i.planPath, f.field_id)], true, "OUTCOME_CONTRACT");
    }
  }
  if (plan.planned_fields.length === 0)
    push("CDAS-INCEPTION-ENVELOPE", null, "INCONCLUSIVE", "The plan declares no planned monetary/quantity field. CDAS cannot detect undeclared value fields in a plan; the Stage 4a inventory covers code that already exists.", [planLoc(i.planPath, null)], false, "STRUCTURE");

  out.sort((a, b) => cmp(a.rule_id, b.rule_id) || cmp(a.subject ?? "", b.subject ?? "") || cmp(a.reason, b.reason));
  specs.sort((a, b) => cmp(a.request_id, b.request_id));
  const limits = [
    "Plan rules check presence, linkage and mechanical consistency; the adequacy of a declared control, test or rollback is not judged.",
    "Items CDAS cannot resolve mechanically are NEEDS_SPECIFICATION or INCONCLUSIVE; there is no model critique stage (spec section 54).",
    "Undeclared assumptions, trust-boundary inputs, complexity and value fields cannot be detected from a plan; only declared items are checked.",
    "Counterfactual queries use name-based resolution over the Stage 4a/4b indexes (no type information; no C# semantic model; no C++ call resolution).",
    "Configuration references are not part of the plan schema; PLAN-013 covers components, symbols, endpoints, consumers and dependency edges.",
  ];
  return { plan_rules: out, counterfactuals: cfs, specification_requests: specs, gaps: gaps.sort((a, b) => cmp(a.gap_id, b.gap_id)), limits };
}
