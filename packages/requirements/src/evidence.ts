import { buildCodeIndex, classifyFile, normalizeTemplate, type CodeIndex, type Inventory, type InventoryCapture } from "@cdas/repo-intel";

/**
 * The repository facts Stage 7 cross-checks against. They are produced by the existing deterministic Stage 4a/4b/5/6
 * analyses (inventory, code index, envelope load, pattern catalog) and consumed read-only: nothing is re-derived from
 * prose and no repository code is executed. `RepoEvidence` is a plain data interface so every check is unit-testable.
 */

export interface EndpointEvidence {
  id: string;
  method: string | null;
  /** Route template with parameter syntax normalized (`/a/:id` and `/a/{id}` compare equal); null when dynamic. */
  template: string | null;
  registration_path: string;
  registration_line: number | null;
  handler_path: string | null;
  origin: "production" | "test";
  status: "CLASSIFIED" | "INCONCLUSIVE";
  language: "node" | "csharp" | "cpp" | "python";
  /** Paths of non-test client references (literal URL matches) and of test references, from the Stage 4a inventory. */
  client_ref_paths: string[];
  test_ref_paths: string[];
}

export interface EnvelopeDeclarationEvidence {
  declaration_id: string;
  unit: string;
  category: string;
  selector: { path: string; symbol: string } | null;
}

export interface RepoEvidence {
  bound: ReadonlySet<string>;
  endpoints: readonly EndpointEvidence[];
  consumers: readonly { id: string; path: string; line: number | null; origin: "production" | "test" }[];
  tests: ReadonlySet<string>;
  contracts: readonly { path: string; kind: string }[];
  index: Pick<CodeIndex, "symbols" | "calls" | "imports" | "unresolved_dynamic_calls" | "parse_errors">;
  /** Bound JS/TS modules that the code index covers. */
  scriptPaths: ReadonlySet<string>;
  /** Language of a bound path from the Stage 4a file classification. */
  language(path: string): "script" | "csharp" | "cpp" | "other";
  /**
   * Re-export resolution for `symbol` exported by the bound module `target`. The Stage 4b code index does not track
   * `export { x } from`, `export * from` or `export * as ns from`, so a call through such a module is UNRESOLVED and
   * recorded under the caller's LOCAL name. These lists are derived from the module graph and follow the exported name
   * through renames (`export { symbol as alias }`, chains, star and namespace re-exports):
   *  - `reexporters`: bound modules that (transitively) re-export `symbol` of `target`, possibly under another name
   *    (the re-export is itself a reference);
   *  - `viaReexport`: import bindings (`path`, `local`, `imported`) that may resolve to `symbol` of `target` through such
   *    a module (`imported` is "*" for namespace and CommonJS bindings, "default" for default imports). `namespace` is true
   *    when the binding may be an object exposing the symbol (a namespace/CommonJS import, or a binding of an
   *    `export * as ns` re-export), so a property access on it may be a call to the symbol.
   * A default export of `target` is treated as possibly being `symbol` (its binding name is not tracked).
   */
  reexportsOf(target: string, symbol: string): { reexporters: readonly string[]; viaReexport: readonly { path: string; local: string; imported: string; namespace: boolean }[] };
  patterns: ReadonlySet<string>;
  envelopes: {
    path: string;
    status: "ABSENT" | "VALID" | "BLOCKED";
    effective: readonly EnvelopeDeclarationEvidence[];
    /** Ids of declarations present in a VALID file but excluded from `effective` (policy conflicts). */
    conflicted: ReadonlySet<string>;
    error_codes: readonly string[];
    selector_blocked: boolean;
  };
}

export function languageOf(path: string): "script" | "csharp" | "cpp" | "other" {
  const l = classifyFile(path).language;
  if (l === "typescript" || l === "javascript") return "script";
  if (l === "csharp" || l === "csharp-razor") return "csharp";
  if (l === "cpp" || l === "c" || l === "c-or-cpp-header") return "cpp";
  return "other";
}

export function evidenceFrom(inv: Inventory, cap: InventoryCapture, patternIds: readonly string[]): RepoEvidence {
  const index = buildCodeIndex(cap.graph);
  const bound = new Set(cap.files.map((f) => f.path));
  const env = cap.envelopes;
  const effectiveIds = new Set(env.effective.map((d) => d.declaration_id));
  return {
    bound,
    endpoints: inv.endpoints.map((e) => ({
      id: e.endpoint_id, method: e.method === null ? null : e.method.toUpperCase(),
      template: e.route_path !== null ? normalizeTemplate(e.route_path) : e.path !== null ? normalizeTemplate(e.path) : null,
      registration_path: e.registration.path, registration_line: e.registration.line,
      handler_path: e.handler.location?.path ?? null, origin: e.origin, status: e.status, language: e.language,
      client_ref_paths: [...new Set(e.client_refs.map((r) => r.path))].sort(),
      test_ref_paths: [...new Set(e.test_refs.map((r) => r.path))].sort(),
    })).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    consumers: inv.consumers.map((c) => ({ id: c.consumer_id, path: c.registration.path, line: c.registration.line, origin: c.origin })),
    tests: new Set(inv.inventory.tests.map((t) => t.path)),
    contracts: inv.inventory.contracts.map((c) => ({ path: c.path, kind: c.kind })),
    index,
    scriptPaths: new Set(cap.graph.modules.map((m) => m.path)),
    language: languageOf,
    reexportsOf: (target, symbol) => reexportsOf(cap.graph, target, symbol),
    patterns: new Set(patternIds),
    envelopes: {
      path: env.path,
      status: env.status,
      effective: env.effective.map((d) => ({
        declaration_id: d.declaration_id, unit: d.envelope.quantity.unit, category: d.category,
        selector: d.selector.kind === "symbol" ? { path: d.selector.path, symbol: d.selector.symbol } : null,
      })),
      conflicted: new Set(env.declarations.filter((d) => !effectiveIds.has(d.declaration_id)).map((d) => d.declaration_id)),
      error_codes: [...new Set(env.errors.map((e) => e.code))].sort(),
      selector_blocked: env.status === "BLOCKED" && env.errors.some((e) => e.code.startsWith("SELECTOR_")),
    },
  };
}

/* ---------- re-export resolution (requirements-side; the Stage 4b index does not track re-exports) ---------- */

/** How a module's export may reach the target symbol: as the symbol itself (`direct`) or inside an object exposing it. */
type Reach = "direct" | "namespace" | null;
interface ReexportEdge { exported: string | null; source: string; original: string | null }
type Loose = { moduleSpecifier?: { text?: string }; exportClause?: { name?: { text: string }; elements?: { name: { text: string }; propertyName?: { text: string } }[] } };

/** `export ... from "spec"` declarations of one module. Shape-checked structurally; no TypeScript API import. */
function reexportEdges(graph: InventoryCapture["graph"], path: string): ReexportEdge[] {
  const m = graph.byPath.get(path);
  if (m === undefined) return [];
  const out: ReexportEdge[] = [];
  for (const st of m.sf.statements as unknown as Loose[]) {
    if (!("exportClause" in st) || typeof st.moduleSpecifier?.text !== "string") continue;
    const t = graph.resolve(m, st.moduleSpecifier.text);
    if (!t) continue;
    const c = st.exportClause;
    if (c === undefined) out.push({ exported: null, source: t.path, original: null }); // export * from
    else if (c.elements) for (const e of c.elements) out.push({ exported: e.name.text, source: t.path, original: (e.propertyName ?? e.name).text });
    else if (c.name) out.push({ exported: c.name.text, source: t.path, original: null }); // export * as ns from
  }
  return out;
}

/**
 * May module `path`'s export `name` (any export when null) be `symbol` of `target`? The exported name is carried through each
 * rename: a named edge continues with the ORIGINAL name; `export *` continues with the same name (never `default`); a namespace
 * re-export exposes everything its source exports. At the edge that reaches `target` the original name must be `symbol`
 * (or `default`, whose binding name is not tracked), or unconstrained (star / namespace / null).
 */
function mayBe(graph: InventoryCapture["graph"], path: string, name: string | null, target: string, symbol: string, seen: Set<string>): Reach {
  const key = `${path}|${name ?? "*"}`;
  if (seen.has(key)) return null;
  seen.add(key);
  for (const e of reexportEdges(graph, path)) {
    let next: string | null;
    const ns = e.exported !== null && e.original === null;
    if (e.exported === null) {                       // export * from
      if (name === "default") continue;            // `export *` never re-exports default
      next = name;
    } else if (e.original === null) {                // export * as ns from: ns exposes every export of the source
      if (name !== null && name !== e.exported) continue;
      next = null;
    } else {                                         // export { original as exported } from
      if (name !== null && name !== e.exported) continue;
      next = e.original;
    }
    if (e.source === target) {
      if (next === null || next === symbol || next === "default") return ns ? "namespace" : "direct";
      continue;
    }
    const deeper = mayBe(graph, e.source, next, target, symbol, seen);
    if (deeper !== null) return ns ? "namespace" : deeper;
  }
  return null;
}

function reexportsOf(graph: InventoryCapture["graph"], target: string, symbol: string): { reexporters: string[]; viaReexport: { path: string; local: string; imported: string; namespace: boolean }[] } {
  const reexporters = graph.modules.filter((m) => m.path !== target && mayBe(graph, m.path, null, target, symbol, new Set()) !== null).map((m) => m.path).sort();
  const viaReexport: { path: string; local: string; imported: string; namespace: boolean }[] = [];
  for (const m of graph.modules) {
    for (const [local, b] of m.imports) {
      const t = graph.resolve(m, b.module);
      if (!t || t.path === target) continue;
      const reach = mayBe(graph, t.path, b.name === "*" ? null : b.name, target, symbol, new Set());
      if (reach !== null) viaReexport.push({ path: m.path, local, imported: b.name, namespace: b.name === "*" || reach === "namespace" });
    }
  }
  viaReexport.sort((x, y) => (x.path < y.path ? -1 : x.path > y.path ? 1 : x.local < y.local ? -1 : x.local > y.local ? 1 : 0));
  return { reexporters, viaReexport };
}
