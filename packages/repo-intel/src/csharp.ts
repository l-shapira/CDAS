import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { hashJson, sha256Hex, logSwallowed, checkedSpawnSync } from "@cdas/core";
import type { Location } from "@cdas/findings";
import { forbiddenTypeAtom } from "./directives.js";
import type { ClassifiedFile } from "./files.js";
import type { Analysis, Candidate, Endpoint } from "./schemas.js";
import { byCodeUnit } from "./source.js";

/**
 * Stage 5 C# facts (doc §15–18, Stage 5 contract, user decision 2026-10-10: syntax-only now).
 *
 * Source text is handed over stdin to a CDAS-owned helper (`tools/cdas-roslyn`) that PARSES with Roslyn and nothing
 * else: no project load, restore, build, MSBuild evaluation, analyzer, source generator, reference resolution, file or
 * network access. No reviewed-repository code runs, so this is admissible before the Stage 8 sandbox. The consequence is
 * that every fact is a syntactic observation: whatever needs symbol binding (receiver types, inherited conventions from
 * referenced assemblies, constant values from other assemblies, overload resolution) stays visible as a gap and is never
 * guessed. Unavailable helper or toolchain → NOT_PERFORMED with the reason, never an empty result.
 */

export const CSHARP_FACTS_SCHEMA = "cdas.csharp_facts.v1";
export const CSHARP_HELPER_ID = "cdas.roslyn-syntax@1";

const Reasons = z.array(z.string());
export const CsharpFactsSchema = z.object({
  schema: z.literal(CSHARP_FACTS_SCHEMA),
  roslyn_version: z.string(),
  language_version: z.string(),
  files: z.array(z.object({ path: z.string(), status: z.enum(["PARSED", "PARSE_ERRORS"]), parse_error_count: z.number().int(), first_error_line: z.number().int().nullable(), conditional_compilation: z.boolean() })),
  endpoints: z.array(z.object({
    kind: z.enum(["http", "websocket", "websocket-message", "graphql", "rpc"]),
    framework: z.string(), mechanism: z.string(), method: z.string().nullable(), path: z.string().nullable(), route_path: z.string().nullable(),
    file: z.string(), line: z.number().int(), column: z.number().int(), symbol: z.string(),
    handler: z.object({ kind: z.enum(["inline", "function", "unresolved", "none"]), name: z.string().nullable(), line: z.number().int().nullable() }),
    middlewares: Reasons, mount_chain: Reasons, status: z.enum(["CLASSIFIED", "INCONCLUSIVE"]), reasons: Reasons,
  })),
  gaps: z.array(z.object({ kind: z.string(), file: z.string(), line: z.number().int(), column: z.number().int(), detail: z.string() })),
  declarations: z.array(z.object({
    file: z.string(), line: z.number().int(), column: z.number().int(), symbol: z.string(), leaf: z.string(),
    declared_type: z.string().nullable(), context: z.string(), member_kind: z.string(),
  })),
  interop: z.array(z.object({
    kind: z.string(), file: z.string(), line: z.number().int(), column: z.number().int(), symbol: z.string().nullable(),
    detail: z.string(), library: z.string().nullable(), entry_point: z.string().nullable(),
  })),
  rules: z.array(z.object({
    rule_id: z.string(), status: z.enum(["FAIL", "NOT_PERFORMED", "STATICALLY_CONFIRMED", "UNRESOLVED", "OUTSIDE_CAPABILITY"]), file: z.string(), line: z.number().int(), column: z.number().int(),
    symbol: z.string().nullable(), message: z.string(), evidence: z.string(),
  })),
  /** Stage 9c buffer-boundary sites: stackalloc sizes, Marshal.Copy, Slice/AsSpan/AsMemory bounds (constant_bounds: all numeric constants). */
  boundary: z.array(z.object({ kind: z.enum(["stackalloc", "marshal-copy", "slice", "as-span"]), file: z.string(), line: z.number().int(), column: z.number().int(), detail: z.string(), constant_bounds: z.boolean() })),
});
export type CsharpFacts = z.infer<typeof CsharpFactsSchema>;

/* ---------- helper discovery and execution ---------- */

const HELPER_DLL = "CdasRoslyn.dll";
const ROSLYN_DLLS = ["Microsoft.CodeAnalysis.dll", "Microsoft.CodeAnalysis.CSharp.dll"] as const;
const MAX_INPUT_BYTES = 64 * 1024 * 1024;
const MAX_OUTPUT_BYTES = 256 * 1024 * 1024;
const TIMEOUT_MS = 180_000;

/** Directory of the built helper: `CDAS_ROSLYN_HELPER_DIR`, else `<cdas root>/tools/cdas-roslyn/bin`. */
export function helperDir(env: NodeJS.ProcessEnv = process.env): string {
  const set = env.CDAS_ROSLYN_HELPER_DIR;
  if (set !== undefined && set !== "") return set;
  return join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "tools", "cdas-roslyn", "bin");
}

export interface HelperIdentity {
  helper: string;
  dir: string;
  dll_sha256: string;
  roslyn: Record<string, string>;
  /** SHA-256 of every file in the helper directory (assemblies, deps.json, runtimeconfig.json, ...), keyed by relative path. */
  files: Record<string, string>;
  /** Hash of everything above: bind it into evidence. */
  hash: string;
}

export type HelperState = { ok: true; identity: HelperIdentity } | { ok: false; reason: string };

const REQUIRED_MANIFESTS = ["CdasRoslyn.runtimeconfig.json", "CdasRoslyn.deps.json"] as const;
const MAX_HELPER_FILES = 512;

/**
 * Identity of the helper that will run, or the reason it cannot. Never cached: every call re-hashes the whole helper
 * directory, so a replaced file (with any timestamp) cannot leave a stale identity. The identity covers the helper
 * assembly, Roslyn, and the runtime/dependency manifests the .NET host reads (runtimeconfig.json, deps.json): the host
 * resolves what to load from those, so they are inside the integrity boundary. The .NET runtime itself is outside it
 * (a machine installation, not a CDAS artifact); it is selected by CDAS_DOTNET / PATH.
 */
export function helperState(env: NodeJS.ProcessEnv = process.env): HelperState {
  const dir = helperDir(env);
  const dll = join(dir, HELPER_DLL);
  if (!existsSync(dll)) return { ok: false, reason: `the CDAS Roslyn helper is not built (${dll} not found); run 'npm run build:roslyn'` };
  const files: Record<string, string> = {};
  const walk = (d: string): string | null => {
    let entries: string[];
    try { entries = readdirSync(d).sort(byCodeUnit); } catch (e) { logSwallowed("csharp.walk_failed", e, {}, "INFO");  return `the CDAS Roslyn helper directory cannot be read (${(e as NodeJS.ErrnoException).code ?? "error"})`; }
    for (const name of entries) {
      const p = join(d, name);
      let st;
      try { st = lstatSync(p); } catch (e) { logSwallowed("csharp.walk_failed_2", e, {}, "INFO");  return `the CDAS Roslyn helper file ${p} cannot be inspected`; }
      if (st.isSymbolicLink()) return `the CDAS Roslyn helper directory contains a symbolic link (${p}); refusing to hash through it`;
      if (st.isDirectory()) { const r = walk(p); if (r) return r; continue; }
      if (!st.isFile()) return `the CDAS Roslyn helper directory contains a non-regular file (${p})`;
      if (Object.keys(files).length >= MAX_HELPER_FILES) return `the CDAS Roslyn helper directory has more than ${MAX_HELPER_FILES} files`;
      try { files[relative(dir, p).split(sep).join("/")] = sha256Hex(readFileSync(p)); } catch (e) { logSwallowed("csharp.walk_failed_3", e);  return `the CDAS Roslyn helper file ${p} cannot be read`; }
    }
    return null;
  };
  const err = walk(dir);
  if (err) return { ok: false, reason: err };
  for (const n of [HELPER_DLL, ...ROSLYN_DLLS, ...REQUIRED_MANIFESTS]) {
    if (files[n] === undefined) return { ok: false, reason: `the CDAS Roslyn helper is incomplete (${join(dir, n)} not found)` };
  }
  const roslyn: Record<string, string> = {};
  for (const n of ROSLYN_DLLS) roslyn[n] = files[n]!;
  const body = { helper: CSHARP_HELPER_ID, files };
  return { ok: true, identity: { helper: CSHARP_HELPER_ID, dir, dll_sha256: files[HELPER_DLL]!, roslyn, files, hash: hashJson(body) } };
}

/** Component for `rule_set` binding: the helper identity hash, or a stated absence. */
export const helperComponent = (env: NodeJS.ProcessEnv = process.env): string => {
  const s = helperState(env);
  return s.ok ? s.identity.hash : "unavailable";
};

/** Minimal, explicit child environment (no repository-controlled variables, no inherited tool configuration). */
function childEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const keep = ["PATH", "Path", "SystemRoot", "SYSTEMROOT", "windir", "TEMP", "TMP", "DOTNET_ROOT", "DOTNET_ROOT_X64", "DOTNET_MULTILEVEL_LOOKUP", "LANG", "HOME"];
  // The helper targets net8.0; let it run on a newer installed runtime (the sandbox image has only .NET 10). The env var is not part of the helper identity hash.
  const out: NodeJS.ProcessEnv = {
    DOTNET_NOLOGO: "1",
    DOTNET_CLI_TELEMETRY_OPTOUT: "1",
    DOTNET_gcServer: "0",
    DOTNET_TieredPGO: "0",
    DOTNET_ROLL_FORWARD: "Major",
  };
  for (const k of keep) if (env[k] !== undefined) out[k] = env[k];
  return out;
}

export type ExtractResult =
  | { ok: true; facts: CsharpFacts; identity: HelperIdentity }
  | { ok: false; reason: string };

/**
 * Runs the helper and accepts its output only when it is a complete, internally consistent answer for exactly the
 * supplied sources. Any inconsistency is a failed extraction (callers state C# analyses NOT_PERFORMED), never an empty
 * or partial success.
 */
export function extractCsharp(sources: readonly { path: string; text: string }[], env: NodeJS.ProcessEnv = process.env): ExtractResult {
  const state = helperState(env);
  if (!state.ok) return { ok: false, reason: state.reason };
  if (sources.length === 0) return { ok: false, reason: "no C# sources were supplied to the helper" };
  const supplied = new Set<string>();
  for (const s of sources) {
    if (supplied.has(s.path)) return { ok: false, reason: `duplicate C# source path supplied to the helper: ${s.path}` };
    supplied.add(s.path);
  }
  const input = JSON.stringify({ files: [...sources].sort((a, b) => byCodeUnit(a.path, b.path)).map((s) => ({ path: s.path, text: s.text })) });
  if (Buffer.byteLength(input) > MAX_INPUT_BYTES) return { ok: false, reason: `C# source set is ${Buffer.byteLength(input)} bytes, over the ${MAX_INPUT_BYTES}-byte helper input limit` };
  const dotnet = env.CDAS_DOTNET !== undefined && env.CDAS_DOTNET !== "" ? env.CDAS_DOTNET : "dotnet";
  // cwd is the helper's own directory: the dotnet host reads global.json from the working directory, and the
  // reviewed repository must never be it.
  const r = checkedSpawnSync("csharp.helper", "running the CDAS Roslyn helper", dotnet, [join(state.identity.dir, HELPER_DLL)], {
    input, cwd: state.identity.dir, env: childEnv(env), timeout: TIMEOUT_MS, maxBuffer: MAX_OUTPUT_BYTES,
  });
  if (!r.ok) return { ok: false, reason: `${r.explanation} Install a .NET 8+ runtime or set CDAS_DOTNET if the .NET host is the problem.` };
  let json: unknown;
  try { json = JSON.parse(r.stdout); } catch (e) { logSwallowed("csharp.extract_csharp_failed", e, {}, "INFO");  return { ok: false, reason: "the CDAS Roslyn helper produced output that is not JSON" }; }
  const parsed = CsharpFactsSchema.safeParse(json);
  if (!parsed.success) return { ok: false, reason: `the CDAS Roslyn helper output does not match ${CSHARP_FACTS_SCHEMA}: ${parsed.error.issues[0]?.message ?? "invalid"}` };
  const bad = validateFactsAgainstSources(parsed.data, supplied);
  if (bad !== null) return { ok: false, reason: `the CDAS Roslyn helper output is inconsistent with the supplied sources: ${bad}` };
  // The artifacts that produced the answer must be the ones that were identified before the run.
  const after = helperState(env);
  if (!after.ok || after.identity.hash !== state.identity.hash) return { ok: false, reason: "the CDAS Roslyn helper files changed while it was running; the result is not bound to a single helper identity" };
  return { ok: true, facts: parsed.data, identity: state.identity };
}

/**
 * Exact-set check: the reported files are the supplied files (unique, none omitted, none extra) and every fact in
 * every collection points at a supplied file. Returns the first inconsistency, or null.
 */
export function validateFactsAgainstSources(facts: CsharpFacts, supplied: ReadonlySet<string>): string | null {
  const reported = new Set<string>();
  for (const f of facts.files) {
    if (reported.has(f.path)) return `file ${f.path} is reported more than once`;
    reported.add(f.path);
    if (!supplied.has(f.path)) return `it reported a file that was not supplied: ${f.path}`;
  }
  const omitted = [...supplied].filter((p) => !reported.has(p)).sort(byCodeUnit);
  if (omitted.length) return `${omitted.length} supplied file(s) were not analyzed (first: ${omitted[0]})`;
  const collections: [string, readonly { file: string }[]][] = [
    ["endpoints", facts.endpoints], ["gaps", facts.gaps], ["declarations", facts.declarations], ["interop", facts.interop], ["rules", facts.rules], ["boundary", facts.boundary],
  ];
  for (const [name, items] of collections)
    for (const it of items) if (!supplied.has(it.file)) return `${name} fact references a file that was not supplied: ${it.file}`;
  return null;
}

/* ---------- facts → inventory ---------- */

const loc = (path: string, line: number, column: number, symbol: string | null = null): Location => ({ path, line, column, symbol });

export interface CsharpValueDecl {
  path: string; symbol: string; leaf: string; declared_type: string | null; context: string;
  location: Location; is_test: boolean; test_evidence: string | null;
}

export interface CsharpInventory {
  helper: { id: string; roslyn_version: string; language_version: string; hash: string; mode: "SYNTAX_ONLY" };
  files: { path: string; status: "PARSED" | "PARSE_ERRORS"; parse_errors: number; conditional_compilation: boolean }[];
  interop: { kind: string; location: Location; symbol: string | null; detail: string; library: string | null; entry_point: string | null }[];
  rules: CsharpRuleResult[];
  rule_summary: { rule_id: string; description: string; evaluated: number; fail: number; not_performed: number; test_fail: number; test_not_performed: number }[];
  unresolved: { kind: string; location: Location; detail: string }[];
}

export interface CsharpRuleResult {
  rule_id: string; status: "STATICALLY_CONFIRMED" | "UNRESOLVED" | "OUTSIDE_CAPABILITY" | "FAIL" | "NOT_PERFORMED"; origin: "production" | "test"; origin_evidence: string | null;
  location: Location; symbol: string | null; message: string; evidence: string;
}

export const CSHARP_RULES = [
  { rule_id: "CDAS-CS-CERT-VALIDATION-BYPASS", description: "TLS certificate validation callback that unconditionally accepts every certificate (syntactic patterns only; callbacks needing semantic resolution are NOT_PERFORMED)" },
  { rule_id: "CDAS-CS-MONEY-BINARY-FLOAT", description: "declaration whose name matches the CDAS money lexicon but whose declared type is a binary floating-point type (CDAS type policy csharp/money)" },
  { rule_id: "CDAS-CS-CRASH-ASYNC-VOID", description: "async void method or handler: static pattern prone to unhandled exceptions terminating process; reports exception-handling context; static finding only, runtime crash is not proven (CRASH-001)" },
  { rule_id: "CDAS-CS-CRASH-PROCESS-TERMINATION", description: "explicit process termination via Environment.Exit or FailFast in application code; reports request-path association; static finding only (CRASH-002)" },
  { rule_id: "CDAS-CS-CRASH-UNBOUNDED-STREAM-READ", description: "potentially unbounded stream read (ReadToEnd/Read) without identifiable syntactic size bounds (CRASH-003/007)" },
  { rule_id: "CDAS-CS-CRASH-RECURSION", description: "statically identifiable recursive method call; reports base-case branch context; does not claim unbounded recursion without evidence (CRASH-004)" },
  { rule_id: "CDAS-CS-CRASH-DESERIALIZER", description: "insecure deserializer usage: BinaryFormatter, TypeNameHandling.All/Auto, or DtdProcessing.Parse (CRASH-008; static pattern finding)" },
  { rule_id: "CDAS-CS-FILE-UNBOUNDED-READ", description: "unbounded file read via File.ReadAllText/Bytes without size constraints, static pattern vulnerable to memory exhaustion on oversized input (D5)" },
  { rule_id: "CDAS-CS-CRASH-REGEX-TIMEOUT", description: "Regex invocation or constructor without explicit matchTimeout argument; accounts for global REGEX_DEFAULT_MATCH_TIMEOUT when established (CRASH-009)" },
] as const;


export interface CsharpAdapted {
  endpoints: Endpoint[];
  analyses: Analysis[];
  declarations: CsharpValueDecl[];
  inventory: CsharpInventory;
}

/** Endpoint identity is stable across runs: content + location, never an index. */
function endpointId(e: CsharpFacts["endpoints"][number]): string {
  return `EP-${hashJson({ f: e.framework, k: e.kind, m: e.method, p: e.path, r: e.route_path, at: [e.file, e.line, e.column], s: e.symbol, c: e.mount_chain }).slice(0, 16)}`;
}

export function adaptCsharp(facts: CsharpFacts, identity: HelperIdentity, files: readonly ClassifiedFile[]): CsharpAdapted {
  const testEvidence = new Map(files.filter((f) => f.test_evidence !== null).map((f) => [f.path, f.test_evidence!]));
  const analyses: Analysis[] = [];
  const A = (analysis_id: string, status: Analysis["status"], reason: string, units: string[], deferred_to: string | null = null): void => {
    analyses.push({ analysis_id, status, reason, units: [...new Set(units)].sort(byCodeUnit), deferred_to });
  };
  const csPaths = facts.files.map((f) => f.path);

  const endpoints: Endpoint[] = facts.endpoints.map((e): Endpoint => {
    const ev = testEvidence.get(e.file) ?? null;
    return {
      endpoint_id: endpointId(e), language: "csharp", origin: ev === null ? "production" : "test", origin_evidence: ev,
      framework: e.framework, kind: e.kind, method: e.method, path: e.path, route_path: e.route_path,
      status: e.status, reasons: [...e.reasons],
      registration: loc(e.file, e.line, e.column, e.symbol),
      handler: { kind: e.handler.kind, name: e.handler.name, location: e.handler.line === null ? null : loc(e.file, e.handler.line, 1, e.handler.name) },
      middlewares: [...e.middlewares], mount_chain: [...e.mount_chain],
      documented_by: [], test_refs: [], client_refs: [],
      // statically_analyzed means "found and classified by static parsing", the same meaning as for Node endpoints.
      statically_analyzed: true, runtime: "NOT_PERFORMED", webhook: null,
    };
  }).sort((a, b) => byCodeUnit(`${a.registration.path}:${String(a.registration.line).padStart(8, "0")}:${a.endpoint_id}`, `${b.registration.path}:${String(b.registration.line).padStart(8, "0")}:${b.endpoint_id}`));

  const parseErrors = facts.files.filter((f) => f.status === "PARSE_ERRORS");
  const conditional = facts.files.filter((f) => f.conditional_compilation);
  const gaps = facts.gaps.map((g) => ({ kind: g.kind, location: loc(g.file, g.line, g.column), detail: g.detail }));

  A("csharp.endpoints", "PARTIAL",
    `Roslyn syntax-only (${identity.helper}, Roslyn ${facts.roslyn_version}, language ${facts.language_version}): attribute-routed controllers (incl. inheritance within the analyzed sources), Minimal API registrations with literal templates and MapGroup prefixes, extension-method mounts with one call site, SignalR hubs and hub methods, gRPC services and overridden RPC methods. Receiver and base types are not bound (no semantic model), so ${endpoints.length} listed endpoint(s) are syntactic findings; anything not recognized below stays visible as unresolved coverage. C# endpoint coverage is not complete: no endpoints being listed is not evidence that none exist`,
    csPaths);
  A("csharp.semantic-model", "NOT_PERFORMED",
    "Roslyn semantic model (type binding, referenced-assembly conventions, constant propagation across assemblies, overload resolution) needs project restore and compilation, which execute reviewed-repository MSBuild targets, analyzers and source generators; waits for the Stage 8 sandbox (user decision 2026-10-10)",
    csPaths, "Stage 8");
  if (parseErrors.length) A("csharp.parse-errors", "INCONCLUSIVE", "C# files with syntax errors: Roslyn recovered, but facts from these files may be incomplete or wrong", parseErrors.map((f) => `${f.path}:${f.first_error_line ?? "?"} (${f.parse_error_count} error(s))`));
  if (conditional.length) A("csharp.conditional-compilation", "INCONCLUSIVE", "C# files with #if directives: no preprocessor symbols are defined (none are known without evaluating the build), so code in inactive branches is not analyzed", conditional.map((f) => f.path));
  if (gaps.length) {
    A("csharp.endpoints.unresolved", "INCONCLUSIVE",
      "routing and request-pipeline constructs whose endpoints cannot be enumerated syntactically (conventional route patterns, Razor Pages, Blazor, custom middleware, request branches): coverage of these is unknown",
      gaps.map((g) => `${g.location.path}:${g.location.line} ${g.kind}: ${g.detail}`));
  }
  const inconclusive = endpoints.filter((e) => e.status === "INCONCLUSIVE");
  if (inconclusive.length)
    A("csharp.endpoints.inconclusive", "INCONCLUSIVE", "C# endpoints that could not be fully classified syntactically (non-literal route templates, conventional-only actions, ambiguous or unresolved base types, unresolved route-group prefixes)",
      inconclusive.map((e) => `${e.registration.path}:${e.registration.line} ${e.registration.symbol ?? e.framework}: ${e.reasons.join("; ")}`));
  A("csharp.webhooks", "NOT_PERFORMED",
    "webhook candidate classification and verification-chain indicators (authentication, replay, idempotency) for C# endpoints are not implemented: they need handler-body analysis. C# endpoints under webhook-like paths are listed as ordinary endpoints",
    endpoints.filter((e) => e.origin === "production").map((e) => `${e.registration.path}:${e.registration.line}`));

  const decls: CsharpValueDecl[] = facts.declarations.map((d) => {
    const ev = testEvidence.get(d.file) ?? null;
    return { path: d.file, symbol: d.symbol, leaf: d.leaf, declared_type: d.declared_type, context: d.context, location: loc(d.file, d.line, d.column, d.symbol), is_test: ev !== null, test_evidence: ev };
  });
  A("csharp.values", "PARTIAL",
    `§34.9 candidates from C# declarations (fields, properties, parameters, locals, record members) whose names match the effective lexicon. Declared types are source text: 'var' locals have no declared type (never inferred); no semantic model resolves aliases, using-static, inherited members or generic arguments`,
    csPaths);
  A("csharp.values.sinks", "NOT_PERFORMED",
    "value-moving sink arguments (payment/ledger/database-write calls) in C# need callee resolution through the semantic model; no source→sink path is claimed for C# candidates (path UNDETERMINED)",
    csPaths, "Stage 8");

  const interop = facts.interop.map((i) => ({ kind: i.kind, location: loc(i.file, i.line, i.column, i.symbol), symbol: i.symbol, detail: i.detail, library: i.library, entry_point: i.entry_point }));
  A("csharp.interop", "PARTIAL",
    `P/Invoke (DllImport, LibraryImport), extern methods, unmanaged callbacks, function pointers, unsafe/pointer/fixed/stackalloc constructs, Marshal/NativeLibrary calls and COM attributes found syntactically (${interop.length} site(s)). Aliased or using-static calls, interop reached through referenced assemblies, and the native binaries themselves are not analyzed (C++ semantics: Stage 5B)`,
    csPaths);

  const inv: CsharpInventory = {
    helper: { id: identity.helper, roslyn_version: facts.roslyn_version, language_version: facts.language_version, hash: identity.hash, mode: "SYNTAX_ONLY" },
    files: facts.files.map((f) => ({ path: f.path, status: f.status, parse_errors: f.parse_error_count, conditional_compilation: f.conditional_compilation })),
    interop,
    rules: [], rule_summary: [],
    unresolved: gaps,
  };
  return { endpoints, analyses, declarations: decls, inventory: inv };
}

/** The money rule needs lexicon-derived candidates, so it is evaluated after §34.9 candidate generation. */
export function evaluateCsharpRules(
  facts: CsharpFacts, candidates: readonly Candidate[], forbidden: readonly string[], files: readonly ClassifiedFile[],
): { results: CsharpRuleResult[]; summary: CsharpInventory["rule_summary"]; analyses: Analysis[] } {
  // Test-classified sources (the same classification the adapter uses for endpoints and declarations) keep their
  // observations visible with test provenance; they are never production violations and never gate.
  const testEvidence = new Map(files.filter((f) => f.test_evidence !== null).map((f) => [f.path, f.test_evidence!]));
  const results: CsharpRuleResult[] = facts.rules.map((r) => {
    const ev = testEvidence.get(r.file) ?? null;
    return {
      rule_id: r.rule_id, status: r.status, origin: ev === null ? "production" : "test", origin_evidence: ev,
      location: loc(r.file, r.line, r.column, r.symbol), symbol: r.symbol, message: r.message, evidence: r.evidence,
    };
  });
  const moneyCandidates = candidates.filter((c) => c.kind === "declaration" && /\.cs$/i.test(c.location.path) && c.applicability === "APPLICABLE" && c.families.includes("money"));
  for (const c of moneyCandidates) {
    if (c.declared_type === null) {
      results.push({ rule_id: "CDAS-CS-MONEY-BINARY-FLOAT", status: "NOT_PERFORMED", origin: "production", origin_evidence: null, location: c.location, symbol: c.symbol, message: `'${c.symbol}' has no declared type in source (implicitly typed): its type is not inferred without a semantic model`, evidence: c.context });
      continue;
    }
    const atom = forbiddenTypeAtom(c.declared_type, forbidden);
    if (atom !== null) results.push({ rule_id: "CDAS-CS-MONEY-BINARY-FLOAT", status: "FAIL", origin: "production", origin_evidence: null, location: c.location, symbol: c.symbol, message: `money-named declaration '${c.symbol}' is declared '${c.declared_type}' (${atom}: binary floating point cannot represent decimal currency amounts exactly)`, evidence: `${c.context}; ${c.applicability_reason}` });
  }
  results.sort((a, b) => byCodeUnit(`${a.rule_id}|${a.location.path}|${String(a.location.line).padStart(8, "0")}|${a.symbol ?? ""}|${a.message}`, `${b.rule_id}|${b.location.path}|${String(b.location.line).padStart(8, "0")}|${b.symbol ?? ""}|${b.message}`));
  const summary = CSHARP_RULES.map((def) => {
    const mine = results.filter((r) => r.rule_id === def.rule_id);
    return {
      rule_id: def.rule_id, description: def.description,
      evaluated: def.rule_id === "CDAS-CS-MONEY-BINARY-FLOAT" ? moneyCandidates.length : facts.rules.filter((r) => r.rule_id === def.rule_id).length,
      fail: mine.filter((r) => r.origin === "production" && (r.status === "FAIL" || r.status === "STATICALLY_CONFIRMED")).length,
      not_performed: mine.filter((r) => r.origin === "production" && (r.status === "NOT_PERFORMED" || r.status === "UNRESOLVED" || r.status === "OUTSIDE_CAPABILITY")).length,
      test_fail: mine.filter((r) => r.origin === "test" && (r.status === "FAIL" || r.status === "STATICALLY_CONFIRMED")).length,
      test_not_performed: mine.filter((r) => r.origin === "test" && (r.status === "NOT_PERFORMED" || r.status === "UNRESOLVED" || r.status === "OUTSIDE_CAPABILITY")).length,
    };
  });
  const analyses: Analysis[] = [];
  for (const s of summary) {
    const np = results.filter((r) => r.rule_id === s.rule_id && r.origin === "production" && (r.status === "NOT_PERFORMED" || r.status === "UNRESOLVED" || r.status === "OUTSIDE_CAPABILITY"));
    if (np.length) analyses.push({ analysis_id: `csharp.rule.${s.rule_id}`, status: "PARTIAL", reason: `${s.rule_id}: ${np.length} site(s) could not be evaluated syntactically (see rule results); no PASS is claimed for them`, units: np.map((r) => `${r.location.path}:${r.location.line}`).sort(byCodeUnit), deferred_to: "Stage 8" });
  }
  return { results, summary, analyses };
}

/** Analyses stated when the helper cannot run: C# stays explicitly NOT_PERFORMED (never silently empty). */
export function csharpUnavailable(units: string[], reason: string): Analysis[] {
  const u = [...new Set(units)].sort(byCodeUnit);
  const why = `C# syntactic analysis did not run: ${reason}`;
  return [
    { analysis_id: "csharp.endpoints", status: "NOT_PERFORMED", reason: `${why}. C# endpoint coverage is incomplete; no endpoints being listed here is not evidence that none exist`, units: u, deferred_to: null },
    { analysis_id: "csharp.values", status: "NOT_PERFORMED", reason: `${why}. §34.9 C# candidates were not produced`, units: u, deferred_to: null },
    { analysis_id: "csharp.interop", status: "NOT_PERFORMED", reason: `${why}. P/Invoke / DllImport / function-pointer detection did not run`, units: u, deferred_to: null },
  ];
}
