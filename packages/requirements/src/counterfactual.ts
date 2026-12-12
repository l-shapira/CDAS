import type { Location } from "@cdas/findings";
import { normalizeTemplate } from "@cdas/repo-intel";
import type { RepoEvidence } from "./evidence.js";
import type { CounterfactualResult, Query } from "./schemas.js";

/**
 * Counterfactual assumption checks (spec §48.11): a closed query vocabulary answered only from the existing
 * deterministic indexes (Stage 4a inventory, Stage 4b code index). Resolution is by identifier name plus relative
 * imports; there is no type information, no C# semantic model and no C++ call resolution. Anything that cannot be
 * resolved is INCONCLUSIVE or NOT_PERFORMED with the reason, never a guess and never a PASS.
 */

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const at = (path: string, line: number | null, symbol: string | null = null): Location => ({ path, line, column: null, symbol });

type Body = Omit<CounterfactualResult, "assumption_id" | "query">;

const NO_GRAPH = (lang: string): string =>
  lang === "csharp" ? "C# has no call graph: Stage 5 is syntax-only (no semantic model, no compilation)"
    : lang === "cpp" ? "C++ has no call/reference resolution (Stage 5B: no preprocessing, name lookup or interprocedural analysis)"
      : "the target is not a JS/TS module covered by the Stage 4b code index";

const LIMITS_GRAPH = [
  "Resolution is by identifier name plus relative imports that resolve to bound files; calls through property access, dynamic dispatch, bare package imports and tsconfig path aliases are not resolved.",
  "Callers outside the bound repository are not visible.",
];

export function evaluateQuery(q: Query, ev: RepoEvidence): Body {
  switch (q.kind) {
    case "SOLE_CALLER": return soleCaller(q, ev);
    case "NO_OTHER_REFERENCES": return noOtherReferences(q, ev);
    case "ENDPOINT_EXISTS": return endpointExists(q, ev);
    case "FIELD_TYPE_CHANGE_CONSUMERS": return fieldTypeChange(q, ev);
  }
}

function missingTarget(path: string, expected: string): Body {
  return {
    status: "FAIL", expected, observed: `${path} is not a bound file in scope`, observed_count: null, locations: [at(path, null)],
    reasons: ["the target does not exist in the bound subject (missing, excluded by scope or outside the repository)"], limits: [],
  };
}

function soleCaller(q: Extract<Query, { kind: "SOLE_CALLER" }>, ev: RepoEvidence): Body {
  const { path, symbol } = q.target;
  const expected = `${q.expected_caller.path}${q.expected_caller.symbol ? `#${q.expected_caller.symbol}` : ""} is the sole caller of ${path}#${symbol}`;
  if (!ev.bound.has(path)) return missingTarget(path, expected);
  const lang = ev.language(path);
  if (lang !== "script" || !ev.scriptPaths.has(path))
    return { status: "NOT_PERFORMED", expected, observed: "not evaluated", observed_count: null, locations: [], reasons: [NO_GRAPH(lang)], limits: LIMITS_GRAPH };
  const sym = ev.index.symbols.find((s) => s.path === path && s.name === symbol);
  if (!sym) return { status: "INCONCLUSIVE", expected, observed: `symbol '${symbol}' is not in the syntax-level symbol table of ${path}`, observed_count: null, locations: [at(path, null, symbol)], reasons: ["the symbol is not a top-level function/class/method/variable form the code index recognizes; this is not proof that it is absent"], limits: LIMITS_GRAPH };
  if (sym.kind !== "function")
    return { status: "INCONCLUSIVE", expected, observed: `${symbol} is a ${sym.kind}`, observed_count: null, locations: [at(path, sym.line_start, symbol)], reasons: ["call resolution covers only identifier calls to function declarations; calls to classes, methods and variables are not resolved"], limits: LIMITS_GRAPH };
  const confirmed = ev.index.calls.filter((c) => c.to === sym.symbol_id && c.status === "CONFIRMED");
  const locs = confirmed.map((c) => at(c.from_path, c.line, c.from === null ? null : c.from.slice(c.from.indexOf("#") + 1))).sort((a, b) => cmp(`${a.path}:${a.line}`, `${b.path}:${b.line}`));
  const isExpectedCall = (c: { from_path: string; from: string | null }): boolean => c.from_path === q.expected_caller.path && (q.expected_caller.symbol === null || c.from === `${q.expected_caller.path}#${q.expected_caller.symbol}`);
  const callers = [...new Set(confirmed.map((c) => c.from ?? `${c.from_path} (module top level)`))].sort(cmp);
  const observed = `${confirmed.length} confirmed call site(s) from ${callers.length} caller(s): ${callers.join(", ") || "none"}`;
  const extra = confirmed.filter((c) => !isExpectedCall(c));
  if (extra.length > 0)
    return { status: "FAIL", expected, observed, observed_count: confirmed.length, locations: locs, reasons: [`${extra.length} confirmed call site(s) are not from the expected caller`], limits: LIMITS_GRAPH };
  // Candidate callers the index cannot confirm. Each category is scoped to the target symbol (never to the module as a whole):
  //  - same-name unresolved identifier calls (pre-existing rule);
  //  - unresolved identifier calls whose LOCAL name is an import binding that may resolve to `target#symbol` through re-exports
  //    the Stage 4b index does not follow (`export { x as y } from`, `export * from`, `export * as ns from`, chains), taken
  //    from the shared re-export resolution that NO_OTHER_REFERENCES uses (`ev.reexportsOf`); calls from the expected caller
  //    itself are not other callers;
  //  - dynamic/property-access calls in a module that imports the target or holds a namespace-like binding that may expose it;
  //  - modules other than the expected caller that re-export the symbol (their consumers may be unresolvable, e.g. via a path alias).
  const unresolved = ev.index.calls.filter((c) => c.status === "UNRESOLVED" && c.callee === symbol);
  const importers = new Set(ev.index.imports.filter((i) => i.to_path === path).map((i) => i.from_path));
  const rx = ev.reexportsOf(path, symbol);
  const aliasCalls = ev.index.calls.filter((c) => c.status === "UNRESOLVED" && c.callee !== symbol && !isExpectedCall(c)
    && rx.viaReexport.some((b) => !b.namespace && b.path === c.from_path && b.local === c.callee));
  const aliasDyn = [...new Set(rx.viaReexport.filter((b) => b.namespace).map((b) => b.path))].filter((p) => (ev.index.unresolved_dynamic_calls[p] ?? 0) > 0);
  const dyn = [...new Set([...importers, ...aliasDyn])].filter((p) => (ev.index.unresolved_dynamic_calls[p] ?? 0) > 0).sort(cmp);
  const reexporters = rx.reexporters.filter((p) => p !== q.expected_caller.path);
  const reasons: string[] = [];
  const extraLocs: Location[] = [];
  if (confirmed.length === 0) {
    const own = ev.index.calls.filter((c) => c.status === "UNRESOLVED" && isExpectedCall(c)
      && (c.callee === symbol || rx.viaReexport.some((b) => !b.namespace && b.path === c.from_path && b.local === c.callee)));
    reasons.push(`the expected caller is not confirmed to call the target: no confirmed call edge was found${own.length ? ` (${own.length} unresolved call(s) from the expected caller may denote it through an alias the index does not follow)` : ""}; this does not establish that no caller exists`);
  }
  if (unresolved.length) reasons.push(`${unresolved.length} unresolved call(s) to an identifier named '${symbol}' could be calls to the target`);
  if (aliasCalls.length) {
    reasons.push(`${aliasCalls.length} unresolved call(s) through a binding that resolves to '${symbol}' of ${path} by re-export (aliased or renamed) could be calls to the target: ${[...new Set(aliasCalls.map((c) => c.callee))].sort(cmp).join(", ")}`);
    extraLocs.push(...aliasCalls.map((c) => at(c.from_path, c.line, c.from === null ? null : c.from.slice(c.from.indexOf("#") + 1))));
  }
  if (dyn.length) {
    reasons.push(`modules importing ${path} or reaching it through re-exports contain unresolved dynamic/property-access calls: ${dyn.join(", ")}`);
    extraLocs.push(...aliasDyn.map((p) => at(p, null)));
  }
  if (reexporters.length) {
    reasons.push(`module(s) other than the expected caller re-export '${symbol}' from ${path}, possibly under another name: ${reexporters.join(", ")}`);
    extraLocs.push(...reexporters.map((p) => at(p, null)));
  }
  if (reasons.length) {
    const seen = new Set<string>();
    const all = [...locs, ...extraLocs].filter((l) => { const k = `${l.path}:${l.line ?? ""}`; if (seen.has(k)) return false; seen.add(k); return true; })
      .sort((a, b) => cmp(`${a.path}:${a.line ?? 0}`, `${b.path}:${b.line ?? 0}`));
    const candidates = unresolved.length + aliasCalls.length + dyn.length + reexporters.length;
    // `observed_count` stays the number of CONFIRMED call sites (the established SOLE_CALLER contract); the text states that
    // the unconfirmed candidates are not counted and that zero confirmed is not zero possible callers.
    const note = candidates > 0 ? `; ${unresolved.length} unresolved same-name call(s), ${aliasCalls.length} unresolved call(s) through re-export aliases, ${dyn.length} module(s) with unresolved dynamic calls and ${reexporters.length} re-exporting module(s) are unconfirmed candidates and are not counted` : "";
    return { status: "INCONCLUSIVE", expected, observed: `${observed}${note}`, observed_count: confirmed.length, locations: all, reasons, limits: LIMITS_GRAPH };
  }
  return { status: "PASS", expected, observed, observed_count: confirmed.length, locations: locs, reasons: ["only the expected caller was found in the code index; no unresolved candidate calls to the same name or through re-export aliases, no dynamic calls in importing modules and no re-exporting module"], limits: LIMITS_GRAPH };
}

function noOtherReferences(q: Extract<Query, { kind: "NO_OTHER_REFERENCES" }>, ev: RepoEvidence): Body {
  const { path, symbol } = q.target;
  const allowed = new Set([path, ...q.allowed_paths]);
  const expected = `no references to ${path}${symbol ? `#${symbol}` : ""} outside ${[...allowed].sort(cmp).join(", ")}`;
  if (!ev.bound.has(path)) return missingTarget(path, expected);
  const lang = ev.language(path);
  if (lang !== "script" || !ev.scriptPaths.has(path))
    return { status: "NOT_PERFORMED", expected, observed: "not evaluated", observed_count: null, locations: [], reasons: [NO_GRAPH(lang)], limits: LIMITS_GRAPH };
  const imports = ev.index.imports.filter((i) => i.to_path === path && !allowed.has(i.from_path));
  const importLocs = imports.map((i) => at(i.from_path, null)).sort((a, b) => cmp(a.path, b.path));
  const reasons: string[] = [];
  let status: CounterfactualResult["status"];
  let locations: Location[];
  let count: number;
  let observed: string;
  if (symbol !== null) {
    const sym = ev.index.symbols.find((s) => s.path === path && s.name === symbol);
    if (!sym) return { status: "INCONCLUSIVE", expected, observed: `symbol '${symbol}' is not in the syntax-level symbol table of ${path}`, observed_count: null, locations: [at(path, null, symbol)], reasons: ["not proof that the symbol is absent"], limits: LIMITS_GRAPH };
    const calls = ev.index.calls.filter((c) => c.to === sym.symbol_id && c.status === "CONFIRMED" && !allowed.has(c.from_path));
    if (calls.length > 0) {
      locations = calls.map((c) => at(c.from_path, c.line, c.from)).sort((a, b) => cmp(`${a.path}:${a.line}`, `${b.path}:${b.line}`));
      return { status: "FAIL", expected, observed: `${calls.length} confirmed call site(s) outside the allowed paths`, observed_count: calls.length, locations, reasons: ["confirmed call edges to the symbol exist outside the allowed paths"], limits: LIMITS_GRAPH };
    }
    status = imports.length > 0 ? "INCONCLUSIVE" : "PASS";
    // Unresolved identifier calls outside the allowed paths whose callee name equals the symbol could be calls to the target
    // (same name rule as SOLE_CALLER), and so can unresolved dynamic/property-access calls in importing modules. Calls through
    // re-exports are not tracked by the code index (UNRESOLVED, recorded under the caller's LOCAL name); they are accounted for
    // separately through `reexportsOf`, which follows the exported name through renames.
    const unresolvedCalls = ev.index.calls.filter((c) => c.status === "UNRESOLVED" && c.callee === symbol && !allowed.has(c.from_path));
    const unresolvedLocs = unresolvedCalls.map((c) => at(c.from_path, c.line, c.from === null ? null : c.from.slice(c.from.indexOf("#") + 1))).sort((a, b) => cmp(`${a.path}:${a.line}`, `${b.path}:${b.line}`));
    const dynImporters = [...new Set(imports.map((i) => i.from_path))].filter((p) => (ev.index.unresolved_dynamic_calls[p] ?? 0) > 0).sort(cmp);
    const rx = ev.reexportsOf(path, symbol);
    const reexporters = rx.reexporters.filter((p) => !allowed.has(p));
    const viaReexport = rx.viaReexport.filter((x) => !allowed.has(x.path));
    // observed_count is the number of DISTINCT candidate-reference locations listed in `locations` (one entry per path:line):
    // importing modules + unresolved same-name call sites + re-exporting modules + modules with a binding that resolves through a
    // re-export. A module can fall in several categories but is listed once per location; the text itemizes each category.
    const importMods = [...new Set(imports.map((i) => i.from_path))].sort(cmp);
    const viaMods = [...new Set(viaReexport.map((x) => x.path))].sort(cmp);
    const seenLoc = new Set<string>();
    locations = [
      ...importMods.map((p) => at(p, null)), ...unresolvedLocs, ...reexporters.map((p) => at(p, null)), ...viaMods.map((p) => at(p, null)),
    ].filter((l) => { const k = `${l.path}:${l.line ?? ""}`; if (seenLoc.has(k)) return false; seenLoc.add(k); return true; })
      .sort((a, b) => cmp(`${a.path}:${a.line ?? 0}`, `${b.path}:${b.line ?? 0}`));
    count = locations.length;
    observed = `0 confirmed call sites outside the allowed paths; ${locations.length} distinct candidate reference location(s) outside the allowed paths (a module can fall in several categories): ${importMods.length} importing module(s) of ${path} (${dynImporters.length} with unresolved dynamic calls), ${unresolvedCalls.length} unresolved call(s) to an identifier named '${symbol}', ${reexporters.length} re-exporting module(s), ${viaMods.length} module(s) with a binding resolving to the symbol through re-exports`;
    if (imports.length) reasons.push("a module outside the allowed paths imports the target module and may reference the symbol (namespace import, re-export or property access are not resolved)");
    if (unresolvedCalls.length) reasons.push(`${unresolvedCalls.length} unresolved call(s) to an identifier named '${symbol}' outside the allowed paths could be calls to the target`);
    if (dynImporters.length) reasons.push(`modules outside the allowed paths importing ${path} contain unresolved dynamic/property-access calls: ${dynImporters.join(", ")}`);
    if (reexporters.length) reasons.push(`module(s) outside the allowed paths re-export '${symbol}' from ${path}, possibly under another name: ${reexporters.join(", ")}`);
    if (viaReexport.length) reasons.push(`module(s) outside the allowed paths import a binding that resolves, through re-exports the code index does not follow, to '${symbol}' of ${path}: ${[...new Set(viaReexport.map((x) => x.path))].join(", ")}`);
    if (unresolvedCalls.length || dynImporters.length || reexporters.length || viaReexport.length) status = "INCONCLUSIVE";
  } else {
    status = imports.length > 0 ? "FAIL" : "PASS";
    locations = importLocs; count = imports.length;
    observed = `${imports.length} module(s) outside the allowed paths import ${path}`;
    if (imports.length) reasons.push("import edges that resolve to the target exist outside the allowed paths");
  }
  if (status === "PASS") {
    const unresolvedImports = ev.index.imports.filter((i) => i.kind === "unresolved").length;
    if (unresolvedImports > 0) reasons.push(`${unresolvedImports} import(s) did not resolve and could point at the target`);
    if (reasons.length) status = "INCONCLUSIVE";
    else reasons.push("no import edge or confirmed call to the target outside the allowed paths in the code index");
  }
  return { status, expected, observed, observed_count: count, locations, reasons, limits: LIMITS_GRAPH };
}

function endpointExists(q: Extract<Query, { kind: "ENDPOINT_EXISTS" }>, ev: RepoEvidence): Body {
  const expected = `an endpoint ${q.method} ${q.route} exists`;
  const t = normalizeTemplate(q.route);
  const hits = ev.endpoints.filter((e) => e.origin === "production" && e.method === q.method && e.template === t);
  const classified = hits.filter((e) => e.status === "CLASSIFIED");
  const locations = hits.map((e) => at(e.registration_path, e.registration_line)).sort((a, b) => cmp(`${a.path}:${a.line}`, `${b.path}:${b.line}`));
  const limits = ["Endpoint discovery is not complete: Node/JS/TS by registration patterns, C# syntax-only, C++ patterns by catalog; runtime coverage is 0 until Stage 8/9."];
  if (classified.length > 0) return { status: "PASS", expected, observed: `${classified.length} classified production endpoint(s): ${classified.map((e) => e.id).join(", ")}`, observed_count: classified.length, locations, reasons: ["a classified production endpoint with the same method and normalized route template is inventoried"], limits };
  if (hits.length > 0) return { status: "INCONCLUSIVE", expected, observed: `${hits.length} inventoried endpoint(s) match but none is CLASSIFIED`, observed_count: hits.length, locations, reasons: ["the matching registration is INCONCLUSIVE in the inventory"], limits };
  const prod = ev.endpoints.filter((e) => e.origin === "production").length;
  return { status: "INCONCLUSIVE", expected, observed: `no match among ${prod} inventoried production endpoint(s)`, observed_count: 0, locations: [], reasons: ["not found in the inventory; the inventory is not complete, so this is not evidence that the endpoint does not exist"], limits };
}

function fieldTypeChange(q: Extract<Query, { kind: "FIELD_TYPE_CHANGE_CONSUMERS" }>, ev: RepoEvidence): Body {
  const { path, symbol } = q.target;
  const expected = `changing ${path}#${symbol} from ${q.from_type} to ${q.to_type} has no in-repository consumer`;
  if (!ev.bound.has(path)) return missingTarget(path, expected);
  const lang = ev.language(path);
  if (lang !== "script" || !ev.scriptPaths.has(path))
    return { status: "NOT_PERFORMED", expected, observed: "not evaluated", observed_count: null, locations: [], reasons: [NO_GRAPH(lang)], limits: LIMITS_GRAPH };
  // A target symbol that is not in the syntax-level symbol table cannot be assessed: zero consumers of an unknown symbol
  // is not evidence of zero consumers of the field (same handling as SOLE_CALLER and NO_OTHER_REFERENCES).
  if (!ev.index.symbols.some((s) => s.path === path && s.name === symbol))
    return { status: "INCONCLUSIVE", expected, observed: `symbol '${symbol}' is not in the syntax-level symbol table of ${path}`, observed_count: null, locations: [at(path, null, symbol)], reasons: ["the field is not a form the code index recognizes, so its consumers cannot be assessed; this is not proof that the symbol is absent or has no consumers"], limits: LIMITS_GRAPH };
  const importers = [...new Set(ev.index.imports.filter((i) => i.to_path === path && i.from_path !== path).map((i) => i.from_path))].sort(cmp);
  const tests = importers.filter((p) => ev.tests.has(p));
  const sel = ev.envelopes.effective.filter((d) => d.selector !== null && d.selector.path === path && d.selector.symbol === symbol);
  const contracts = ev.contracts.map((c) => c.path).sort(cmp);
  const locations: Location[] = [
    ...importers.map((p) => at(p, null)),
    ...contracts.map((p) => at(p, null)),
    ...sel.map((d) => at(ev.envelopes.path, null, d.declaration_id)),
  ];
  const count = importers.length + contracts.length + sel.length;
  const observed = `${importers.length} importing module(s) (${tests.length} test), ${contracts.length} API contract file(s), ${sel.length} envelope declaration(s) selecting the field`;
  const limits = [
    ...LIMITS_GRAPH,
    "Importing a module is not proof that a consumer uses this field, and a contract file is not proof that it describes it: these are candidates.",
    "Serializers, stored representations, message schemas and client SDKs are not indexed.",
  ];
  if (count === 0)
    return { status: "PASS", expected, observed, observed_count: 0, locations: [], reasons: ["no importing module, API contract or envelope declaration was found in the bound repository"], limits };
  return { status: "INCONCLUSIVE", expected, observed, observed_count: count, locations, reasons: ["in-repository consumers or contracts that may depend on the field exist; CDAS cannot establish field-level compatibility statically (confirmation needs an executed check, Stage 8)"], limits };
}

export function counterfactual(assumptionId: string, q: Query, ev: RepoEvidence): CounterfactualResult {
  return { assumption_id: assumptionId, query: q, ...evaluateQuery(q, ev) };
}
