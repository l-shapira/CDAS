import { DEFAULT_INVENTORY_SCOPE, normalizeTemplate, pathMatches, runBoundaryRules, runCppAnalysis, runInventory, type BoundaryFinding, type BoundaryRules, type Endpoint, type Inventory } from "@cdas/repo-intel";
import type { SourceBinding } from "@cdas/store";
import { loadAdversaryConfig, type AdversaryConfig, type DeclaredRequest } from "./config.js";
import type { DockerCli } from "@cdas/runner";
import type { Logger } from "@cdas/core";
import { bindSource, runAdversary, type AdversaryResult, type CaseResult } from "./run.js";
import { allowedOf, type SkippedMutation } from "./mutate.js";
import { TOKEN_NOT_JWT, type MutationFamily, type Verdict } from "./vocab.js";

/**
 * Stage 9c endpoint and webhook coverage gates (doc "Endpoint and webhook coverage"; user rounds 6 / 6c, C1-C13 in
 * docs/handoff/stage-09c-plan.md). A join of the static inventory and one adversary run over the SAME bound files. Deterministic only.
 *
 * Invariant (user): FAIL counts as decisive execution coverage, never as a security pass. INCONCLUSIVE, NOT_PERFORMED, missing cases
 * and unresolved obligations (skip records not starting `NOT_APPLICABLE:`) never count as covered; each one is a named gap.
 * DOCUMENTED is reported only (C9). Test-origin endpoints are listed and never gate (inventory convention).
 *
 * C16 (round 8): the run-wide TRANSPORT / BUFFER records (request id "transport" / "buffer") are global_diagnostics, never endpoint
 * cases and never blockers by themselves. Applicability evidence decides which endpoint owns a transport or buffer check: a Stage 9c
 * static transport finding attributed to the endpoint by handler containment (finding endpoint_ids), a raw body parser on the
 * endpoint's route, a Node buffer finding whose request-data trace reaches the endpoint, or production native (C++) buffer-boundary
 * code in the repository (applies to every production endpoint). An applicable check with no declaration targeting the endpoint's
 * requests is a NOT_PERFORMED gap on that endpoint; execution evidence (PASS/FAIL) decides the rest. Findings (or the parts of a
 * finding) that reach no endpoint are global_diagnostics: never inherited by every endpoint, never proof of safety.
 */
export const ENDPOINT_COVERAGE_SCHEMA = "cdas.endpoint_coverage.v1";

const DECISIVE: ReadonlySet<Verdict> = new Set(["PASS", "FAIL"]);
const AUTHZ_FAMILIES: ReadonlySet<string> = new Set(["IDENTITY", "AUTHORITY", "TOKEN"]);
const NA = "NOT_APPLICABLE:";
/** C1: families that always apply (IDENTITY only when at least two principals are declared). */
const FLOOR: readonly (MutationFamily | "BASELINE")[] = ["BASELINE", "METHOD", "CREDENTIAL", "RESOURCE"];
/** C8: authentication-stage indicators that contradict a not_webhooks exclusion (a raw body parser alone does not). */
const SIGNATURE_INDICATOR = /^(call |signature header )/;
/** C16: run-wide skip records of the TRANSPORT / BUFFER generators (not declared requests). */
const GLOBAL_SKIP_IDS: ReadonlySet<string> = new Set(["transport", "buffer"]);
/** C16: the transport declaration sub-item a static transport rule makes applicable (hsts and redirect have no static rule). */
const TRANSPORT_ITEM: Readonly<Record<string, "outbound" | "session_cookies">> = {
  "CDAS-NODE-TLS-REJECT-UNAUTHORIZED": "outbound", "CDAS-NODE-TLS-ENV-DISABLED": "outbound", "CDAS-NODE-TLS-CHECK-SERVER-IDENTITY": "outbound",
  "CDAS-NODE-TLS-PLAINTEXT-OUTBOUND": "outbound", "CDAS-NODE-COOKIE-INSECURE": "session_cookies",
};
/** C16: a raw (binary) body parser as written in a route's middleware list. */
const RAW_PARSER = /(^|\.)(express|bodyparser)\.raw(\(|$)/i;

export interface CoverageSet { in: boolean; gaps: string[] }
export type SecurityStatus = "FAIL" | "PASS" | "INCOMPLETE" | "NOT_TESTED";
export interface EndpointRow {
  endpoint_id: string;
  origin: Endpoint["origin"];
  language: Endpoint["language"];
  kind: Endpoint["kind"];
  method: string | null;
  path: string | null;
  inventory_status: Endpoint["status"];
  /** Production rows gate; test-origin rows are listed only. */
  gating: boolean;
  matched_requests: string[];
  tested_methods: string[];
  /** Static column (inventory): test files that reference this endpoint. Not runtime evidence. */
  test_refs: string[];
  sets: {
    discovered: CoverageSet; documented: CoverageSet; tested: CoverageSet;
    authorization_tested: CoverageSet; error_path_tested: CoverageSet; adversarially_tested: CoverageSet;
  };
  /** The four security sets hold (DOCUMENTED excluded, C9). */
  complete: boolean;
  /** Separate from coverage: what the attributed cases showed. A FAIL case is a finding, and still decisive coverage. */
  security: { status: SecurityStatus; by_verdict: Record<Verdict, number>; fail_case_ids: string[] };
  notes: string[];
}
export interface DeclaredUnmatched { request_id: string; method: string; path: string; reason: string; candidates: string[] }
export type WebhookStatus = "COVERED" | "GAP" | "NOT_APPLICABLE" | "NEEDS_SPECIFICATION" | "EXCLUSION_REJECTED";
export interface WebhookRow {
  endpoint_id: string | null;
  webhook_id: string | null;
  request_id: string | null;
  source: "CANDIDATE" | "DECLARED" | "BOTH";
  gating: boolean;
  status: WebhookStatus;
  gaps: string[];
  fail_case_ids: string[];
}
export type ExclusionStatus = "ACCEPTED" | "UNUSED" | "REJECTED_UNKNOWN_ENDPOINT" | "REJECTED_STALE" | "REJECTED_CONTRADICTED" | "REJECTED_DECLARED_WEBHOOK";
export interface ExclusionRow { endpoint: string; method: string; path: string; status: ExclusionStatus; detail: string }
/**
 * C16: configuration-level facts that are not endpoint cases. source RUN: a run-wide TRANSPORT / BUFFER skip record (a missing
 * declaration, or a limit CDAS cannot execute: the app's / proxy's TLS, mutual TLS, signed outbound). source STATIC: a production
 * boundary finding that establishes no endpoint applicability. Reported, never blocking, never coverage.
 */
export interface GlobalDiagnostic { family: "TRANSPORT" | "BUFFER"; source: "RUN" | "STATIC"; detail: string }

export interface EndpointCoverage {
  schema: typeof ENDPOINT_COVERAGE_SCHEMA;
  subject: { inventory_subject_hash: string; adversary_subject_hash: string; files_match: boolean; file_count: number };
  adversary: { status: AdversaryResult["status"]; admissible: boolean; cases: number; config_sha256: string | null };
  endpoints: EndpointRow[];
  declared_undiscovered: DeclaredUnmatched[];
  declared_ambiguous: DeclaredUnmatched[];
  /** C9: OpenAPI operations that match no discovered endpoint (inventory documented_only). Reported, never blocking. */
  documentation_discrepancies: Inventory["documented_only"];
  webhooks: WebhookRow[];
  exclusions: ExclusionRow[];
  /** Skip records whose request id is not a declared request (sequence, flow, order ids); non-NOT_APPLICABLE ones block. Excludes the C16 run-wide records. */
  unattributed_skips: SkippedMutation[];
  global_diagnostics: GlobalDiagnostic[];
  /** Cases judged on something that is not a declared request (e.g. an artifact baseline); listed, never counted for an endpoint. */
  unattributed_cases: string[];
  counts: {
    production_endpoints: number; test_endpoints: number;
    discovered: number; documented: number; tested: number; authorization_tested: number; error_path_tested: number; adversarially_tested: number;
    complete: number; security_fail: number; webhooks: number; webhooks_covered: number;
  };
  gate: { complete_endpoint_verification: boolean; complete_webhook_verification: boolean; endpoint_blockers: string[]; webhook_blockers: string[] };
  note: string;
}

const zero = (): Record<Verdict, number> => ({ PASS: 0, FAIL: 0, INCONCLUSIVE: 0, NOT_PERFORMED: 0 });
const isNA = (s: SkippedMutation): boolean => s.reason.startsWith(NA);
const sameFiles = (a: SourceBinding, b: SourceBinding): boolean =>
  a.files.length === b.files.length && a.files.every((f, i) => f.path === b.files[i]!.path && f.sha256 === b.files[i]!.sha256);
const literalSegments = (template: string): number =>
  template.split("/").filter(Boolean).filter((s) => !(s.startsWith(":") || /^\{[^}]*\}$/.test(s) || s === "*")).length;
const methodOf = (e: Endpoint): string | null => e.method?.toUpperCase() ?? null;

/** C6/C11: endpoints a declared request matches, production first; the most literal template wins, a tie is ambiguous. */
function matchRequest(r: DeclaredRequest, endpoints: readonly Endpoint[]): { endpoint: Endpoint | null; candidates: Endpoint[] } {
  const ref = normalizeTemplate(r.path);
  const hits = endpoints.filter((e) => e.kind === "http" && e.path !== null && (methodOf(e) === r.method || methodOf(e) === "ALL") && pathMatches(e.path, ref));
  const prod = hits.filter((e) => e.origin === "production");
  const pool = prod.length > 0 ? prod : hits;
  if (pool.length === 0) return { endpoint: null, candidates: [] };
  const best = Math.max(...pool.map((e) => literalSegments(e.path!)));
  const top = pool.filter((e) => literalSegments(e.path!) === best);
  return { endpoint: top.length === 1 ? top[0]! : null, candidates: top };
}

interface ReqFacts { r: DeclaredRequest; cases: CaseResult[]; skips: SkippedMutation[] }

/**
 * C14: the non-JWT TOKEN record is NOT_APPLICABLE only for the JWT-specific test and only when a decisive CREDENTIAL case of the same
 * request backs it ("CREDENTIAL covers it"); it never satisfies the authorization or adversarial set by itself.
 */
const isTokenNotJwt = (s: SkippedMutation): boolean => s.family === "TOKEN" && s.reason === TOKEN_NOT_JWT;
function tokenNaGaps(f: ReqFacts): string[] {
  if (!f.skips.some(isTokenNotJwt)) return [];
  return f.cases.some((c) => c.family === "CREDENTIAL" && DECISIVE.has(c.verdict)) ? [] : [`TOKEN_NA_UNBACKED:${f.r.id}: no decisive CREDENTIAL case backs the non-JWT record`];
}

function testedGaps(f: ReqFacts): string[] {
  const b = f.cases.filter((c) => c.family === "BASELINE");
  if (b.length === 0) return [`BASELINE_MISSING:${f.r.id}`];
  return b.filter((c) => !DECISIVE.has(c.verdict)).map((c) => `BASELINE_${c.verdict}:${c.case_id}`);
}

function authorizationGaps(f: ReqFacts, cfg: AdversaryConfig): string[] {
  const gaps: string[] = [];
  const auth = f.cases.filter((c) => AUTHZ_FAMILIES.has(c.family));
  for (const c of auth) if (!DECISIVE.has(c.verdict)) gaps.push(`AUTHZ_${c.verdict}:${c.case_id}`);
  const allowed = new Set(allowedOf(f.r));
  for (const p of Object.keys(cfg.principals).sort()) {
    if (allowed.has(p)) continue;
    if (!auth.some((c) => c.family === "IDENTITY" && c.principal === p && c.mutation?.in === "principal" && DECISIVE.has(c.verdict)))
      gaps.push(`IDENTITY_NOT_DECISIVE:${f.r.id}:${p}`);
  }
  const skips = f.skips.filter((s) => AUTHZ_FAMILIES.has(s.family));
  for (const s of skips) if (!isNA(s)) gaps.push(`SKIP:${s.family}:${f.r.id}: ${s.reason}`);
  if (auth.length === 0 && !skips.some((s) => isNA(s) && !isTokenNotJwt(s))) gaps.push(`AUTHZ_NO_CASES:${f.r.id}`);
  gaps.push(...tokenNaGaps(f));
  return gaps;
}

function errorPathGaps(f: ReqFacts): string[] {
  const neg = f.cases.filter((c) => c.test_class === "NEGATIVE");
  if (neg.length === 0) return [`NEGATIVE_NO_CASES:${f.r.id}`];
  return neg.filter((c) => !DECISIVE.has(c.verdict)).map((c) => `NEGATIVE_${c.verdict}:${c.case_id}`);
}

function adversarialGaps(f: ReqFacts, cfg: AdversaryConfig): string[] {
  const gaps: string[] = [];
  const floor = Object.keys(cfg.principals).length >= 2 ? [...FLOOR, "IDENTITY" as const] : FLOOR;
  const families = [...new Set<string>([...floor, ...f.cases.map((c) => c.family), ...f.skips.map((s) => s.family)])].sort();
  for (const fam of families) {
    const cs = f.cases.filter((c) => c.family === fam);
    const sk = f.skips.filter((s) => s.family === fam);
    for (const c of cs) if (!DECISIVE.has(c.verdict)) gaps.push(`${fam}_${c.verdict}:${c.case_id}`);
    for (const s of sk) if (!isNA(s)) gaps.push(`SKIP:${fam}:${f.r.id}: ${s.reason}`);
    if (cs.length === 0 && sk.length === 0) gaps.push(`FAMILY_MISSING:${fam}:${f.r.id}`);
  }
  gaps.push(...tokenNaGaps(f));
  return gaps;
}

const set = (gaps: string[]): CoverageSet => ({ in: gaps.length === 0, gaps });

const at = (f: BoundaryFinding): string => `${f.rule_id} at ${f.location.path}:${f.location.line ?? "?"}`;
const prodFindings = (b: BoundaryRules | null, family: "TRANSPORT" | "BUFFER"): BoundaryFinding[] =>
  (b?.findings ?? []).filter((f) => f.family === family && f.origin_class === "production");

/**
 * C16: the unattributed part of a production transport / non-C++ buffer finding (C++ findings apply to every production endpoint).
 * A finding attributed to no endpoint establishes no endpoint requirement; one attributed to some endpoints and also reached from
 * unattributed contexts gates the listed endpoints and keeps the remainder explicit here.
 */
function staticDiagnostic(f: BoundaryFinding): GlobalDiagnostic[] {
  const open = f.attribution.unattributed;
  const why = open.length > 0 ? `${open.slice(0, 3).join("; ")}${open.length > 3 ? `; +${open.length - 3} more` : ""}` : "no endpoint reached";
  if (f.endpoint_ids.length === 0)
    return [{ family: f.family, source: "STATIC", detail: `${at(f)} (${f.status}): attributed to no endpoint (${f.attribution.basis}: ${why}), so it establishes no endpoint-level requirement: ${f.message}` }];
  if (open.length > 0)
    return [{ family: f.family, source: "STATIC", detail: `${at(f)} (${f.status}): attributed to ${f.endpoint_ids.join(", ")} (${f.attribution.basis}); also reached from unattributed contexts (${why}): other endpoints are not excluded` }];
  return [];
}

/**
 * C16: NOT_PERFORMED gaps of the transport / buffer checks that applicability evidence assigns to `e` and no declaration targets.
 * Declared checks are judged by their own cases and skip records (adversarialGaps); evidence-free checks stay global diagnostics.
 */
function boundaryGaps(e: Endpoint, reqs: readonly DeclaredRequest[], cfg: AdversaryConfig, boundary: BoundaryRules | null, native: readonly BoundaryFinding[]): string[] {
  const mine = (f: BoundaryFinding): boolean => f.endpoint_ids.includes(e.endpoint_id);
  const gaps: string[] = [];
  const ids = new Set(reqs.map((r) => r.id));
  const t = cfg.transport;
  for (const f of prodFindings(boundary, "TRANSPORT").filter(mine)) {
    const item = TRANSPORT_ITEM[f.rule_id];
    if (t === undefined) gaps.push(`TRANSPORT_NOT_PERFORMED:${e.endpoint_id}: ${at(f)} applies, and no transport block is declared`);
    else if (item === "outbound" && !t.outbound.some((o) => ids.has(o.request)))
      gaps.push(`TRANSPORT_NOT_PERFORMED:${e.endpoint_id}: ${at(f)} applies, and no transport.outbound entry names a request of this endpoint`);
    else if (item === "session_cookies" && !t.session_cookies.some((c) => ids.has(c.set_by)))
      gaps.push(`TRANSPORT_NOT_PERFORMED:${e.endpoint_id}: ${at(f)} applies, and no transport.session_cookies entry is set_by a request of this endpoint`);
  }
  const evidence: string[] = [];
  const raw = e.middlewares.filter((m) => RAW_PARSER.test(m));
  if (raw.length > 0) evidence.push(`raw body parser on the route (${raw.join(", ")})`);
  else if (e.webhook?.chain.authentication.indicators.some((i) => i.indicator.startsWith("raw body parser")))
    evidence.push("raw body parser in the webhook chain");
  const traced = prodFindings(boundary, "BUFFER").filter((f) => f.language === "node" && mine(f));
  if (traced.length > 0)
    evidence.push(`request data of this endpoint reaches a buffer boundary (${traced.slice(0, 3).map(at).join("; ")}${traced.length > 3 ? `; +${traced.length - 3} more` : ""})`);
  if (e.origin === "production" && native.length > 0)
    evidence.push(`native buffer-boundary code (${native.slice(0, 3).map(at).join("; ")}${native.length > 3 ? `; +${native.length - 3} more` : ""})`);
  if (evidence.length > 0 && !cfg.binary_formats.some((b) => ids.has(b.request)) && !cfg.json_lengths.some((j) => ids.has(j.request)))
    gaps.push(`BUFFER_NOT_PERFORMED:${e.endpoint_id}: the buffer boundary applies (${evidence.join("; ")}), and no binary_formats or json_lengths entry names a request of this endpoint`);
  return [...new Set(gaps)];
}

/**
 * The pure join. `inventoryBinding` / `adversaryBinding` are the two bindings of the same root (their file manifests must be equal);
 * `config` is the adversary declaration the result was produced from (null when it did not load); `boundary` is the Stage 9c static
 * boundary report of the same subject (C16 applicability evidence; null when it was not produced, which blocks).
 */
export function joinCoverage(
  inventory: Inventory, inventoryBinding: SourceBinding, result: AdversaryResult, adversaryBinding: SourceBinding, config: AdversaryConfig | null,
  boundary: BoundaryRules | null,
): EndpointCoverage {
  const run: string[] = [];
  const filesMatch = sameFiles(inventoryBinding, adversaryBinding) && result.subject_hash === adversaryBinding.subject_hash;
  if (!filesMatch) run.push("SUBJECT_MISMATCH: the inventory and the adversary run are not bound to the same files (a file changed between them); nothing is joined");
  if (result.status !== "PERFORMED") run.push(`ADVERSARY_NOT_PERFORMED: ${result.reasons.join("; ") || "the adversary run did not execute"}`);
  else if (!result.admissible) run.push("ADVERSARY_NOT_ADMISSIBLE: containment was not verified; verdicts are withheld");
  if (config === null && result.config.origin !== "NO_DERIVABLE_TARGETS") run.push(`ADVERSARY_CONFIG_${result.config.status}: ${result.config.problems.join("; ") || "no declaration"}`);
  const sel = result.selection;
  if (sel.request_ids !== null || sel.case_ids !== null || sel.families !== null) run.push("SELECTION_RESTRICTED: the adversary run was restricted to selected requests, cases or families; coverage needs the full run");
  if (result.truncated !== null) run.push(`CASES_TRUNCATED: ${result.truncated.generated} cases generated, ${result.truncated.kept} kept (limits.max_cases); dropped cases are missing coverage`);

  const discovery: string[] = [];
  const ec = inventory.coverage.endpoints;
  const prodEndpoints = inventory.endpoints.filter((e) => e.origin === "production");
  if (prodEndpoints.length === 0) discovery.push("ENDPOINTS_NONE_DISCOVERED: no production endpoints were discovered statically; this is not evidence that the repository has none");
  if (ec.not_performed > 0) discovery.push(`ENDPOINT_DISCOVERY_NOT_PERFORMED: ${ec.not_performed} unit(s) of endpoint discovery were not performed (see inventory analyses)`);
  if (ec.inconclusive > 0) discovery.push(`ENDPOINT_DISCOVERY_INCONCLUSIVE: ${ec.inconclusive} production endpoint(s) or registration site(s) are INCONCLUSIVE`);
  for (const a of inventory.analyses) if ((a.status === "NOT_PERFORMED" || a.status === "INCONCLUSIVE") && /endpoints/.test(a.analysis_id) && a.analysis_id !== "runtime.endpoints")
    discovery.push(`${a.status}:${a.analysis_id}: ${a.reason}`);
  // C16: without the static boundary report of the same files, transport / buffer applicability is not evaluated
  if (boundary === null) discovery.push("BOUNDARY_RULES_NOT_PERFORMED: no Stage 9c static boundary report; transport / buffer applicability per endpoint is not evaluated");
  else if (boundary.binding.subject_hash !== inventoryBinding.subject_hash) discovery.push("BOUNDARY_SUBJECT_MISMATCH: the static boundary report is bound to other files; transport / buffer applicability is not evaluated");
  else for (const a of boundary.analyses) if (a.status === "NOT_PERFORMED" || a.status === "INCONCLUSIVE") discovery.push(`BOUNDARY_${a.status}:${a.analysis_id}: ${a.reason}`);
  const bnd = boundary !== null && boundary.binding.subject_hash === inventoryBinding.subject_hash ? boundary : null;
  const native = prodFindings(bnd, "BUFFER").filter((f) => f.language === "cpp");

  // Usable cases only when the subject matches and the declaration is known (a mismatched run's cases describe other files).
  const cases = filesMatch && config !== null ? result.cases : [];
  const skips = filesMatch && config !== null ? result.skipped_mutations : [];
  const requests = config?.requests ?? [];
  const reqIds = new Set(requests.map((r) => r.id));

  const byEndpoint = new Map<string, DeclaredRequest[]>();
  const declared_undiscovered: DeclaredUnmatched[] = [];
  const declared_ambiguous: DeclaredUnmatched[] = [];
  for (const r of requests) {
    const m = matchRequest(r, inventory.endpoints);
    if (m.endpoint !== null) byEndpoint.set(m.endpoint.endpoint_id, [...(byEndpoint.get(m.endpoint.endpoint_id) ?? []), r]);
    else if (m.candidates.length === 0)
      declared_undiscovered.push({ request_id: r.id, method: r.method, path: r.path, reason: "DECLARED_UNDISCOVERED: no discovered http endpoint matches this method and path", candidates: [] });
    else declared_ambiguous.push({ request_id: r.id, method: r.method, path: r.path, reason: `DECLARED_AMBIGUOUS: ${m.candidates.length} routes match with the same number of literal segments; the request counts for none`, candidates: m.candidates.map((e) => e.endpoint_id).sort() });
  }

  const factsOf = (r: DeclaredRequest): ReqFacts => ({ r, cases: cases.filter((c) => c.judged_request_id === r.id), skips: skips.filter((s) => s.request_id === r.id) });
  const rows: EndpointRow[] = inventory.endpoints.map((e) => {
    const reqs = [...(byEndpoint.get(e.endpoint_id) ?? [])].sort((a, b) => (a.id < b.id ? -1 : 1));
    const facts = reqs.map(factsOf);
    const pre: string[] = [];
    if (e.kind !== "http") pre.push(`UNSUPPORTED_KIND:${e.kind}: the adversary drives HTTP requests only`);
    if (e.status === "INCONCLUSIVE") pre.push(`ENDPOINT_INCONCLUSIVE: ${e.reasons.join("; ")}`);
    if (reqs.length === 0) pre.push("NO_DECLARED_REQUEST: no declared request matches this endpoint");
    if (run.length > 0) pre.push("RUN_NOT_USABLE: see gate blockers");
    const each = (fn: (f: ReqFacts) => string[]): CoverageSet => set([...pre, ...facts.flatMap(fn)]);
    const sets: EndpointRow["sets"] = {
      discovered: set([]),
      documented: set(e.documented_by.length > 0 ? [] : ["NOT_DOCUMENTED: no OpenAPI operation matches (reported only)"]),
      tested: each(testedGaps),
      authorization_tested: config === null ? set([...pre, "NO_DECLARATION"]) : each((f) => authorizationGaps(f, config)),
      error_path_tested: each(errorPathGaps),
      adversarially_tested: config === null ? set([...pre, "NO_DECLARATION"])
        : set([...pre, ...facts.flatMap((f) => adversarialGaps(f, config)), ...(e.kind === "http" ? boundaryGaps(e, reqs, config, bnd, native) : [])]),
    };
    const complete = sets.tested.in && sets.authorization_tested.in && sets.error_path_tested.in && sets.adversarially_tested.in;
    const all = facts.flatMap((f) => f.cases);
    const by_verdict = zero();
    for (const c of all) by_verdict[c.verdict] += 1;
    const fail_case_ids = all.filter((c) => c.verdict === "FAIL").map((c) => c.case_id).sort();
    const security: SecurityStatus = fail_case_ids.length > 0 ? "FAIL" : all.length === 0 ? "NOT_TESTED"
      : complete && all.every((c) => c.verdict === "PASS") ? "PASS" : "INCOMPLETE";
    const tested_methods = [...new Set(reqs.map((r) => r.method))].sort();
    const notes: string[] = [];
    if (methodOf(e) === "ALL" && reqs.length > 0) notes.push(`METHOD_ALL: only ${tested_methods.join(", ")} tested; other methods were not tested`);
    if (e.origin === "test") notes.push("TEST_ORIGIN: registered in a test-classified file; listed, never gates");
    return {
      endpoint_id: e.endpoint_id, origin: e.origin, language: e.language, kind: e.kind, method: e.method, path: e.path, inventory_status: e.status,
      gating: e.origin === "production", matched_requests: reqs.map((r) => r.id), tested_methods,
      test_refs: e.test_refs.map((l) => `${l.path}:${l.line}`), sets, complete, security: { status: security, by_verdict, fail_case_ids }, notes,
    };
  }).sort((a, b) => (a.endpoint_id < b.endpoint_id ? -1 : 1));
  const rowById = new Map(rows.map((r) => [r.endpoint_id, r]));

  const isGlobal = (s: SkippedMutation): boolean => GLOBAL_SKIP_IDS.has(s.request_id) && !reqIds.has(s.request_id) && (s.family === "TRANSPORT" || s.family === "BUFFER");
  const unattributed_skips = skips.filter((s) => !reqIds.has(s.request_id) && !isGlobal(s));
  const global_diagnostics: GlobalDiagnostic[] = [
    ...skips.filter(isGlobal).map((s) => ({ family: s.family as "TRANSPORT" | "BUFFER", source: "RUN" as const, detail: s.reason })),
    ...[...prodFindings(bnd, "TRANSPORT"), ...prodFindings(bnd, "BUFFER").filter((f) => f.language !== "cpp")].flatMap(staticDiagnostic),
  ];
  const unattributed_cases = cases.filter((c) => !reqIds.has(c.judged_request_id)).map((c) => c.case_id).sort();

  /* ---------- webhooks (C8, C10, C12) ---------- */
  const exclusions: ExclusionRow[] = [];
  const accepted = new Set<string>();
  const rejectedEndpoints = new Set<string>();
  const epById = new Map(inventory.endpoints.map((e) => [e.endpoint_id, e]));
  const declaredHooks = config?.webhooks ?? [];
  const hookEndpoint = new Map<string, string>();
  for (const w of declaredHooks) for (const [id, rs] of byEndpoint) if (rs.some((r) => r.id === w.request)) hookEndpoint.set(w.id, id);
  const declaredEndpointIds = new Set(hookEndpoint.values());
  for (const n of config?.not_webhooks ?? []) {
    const e = epById.get(n.endpoint);
    const row = (status: ExclusionStatus, detail: string): void => { exclusions.push({ endpoint: n.endpoint, method: n.method, path: n.path, status, detail }); };
    if (e === undefined) { row("REJECTED_UNKNOWN_ENDPOINT", "no discovered endpoint has this id (the inventory changed, or the id is wrong)"); continue; }
    const m = methodOf(e);
    const methodOk = n.method === "*" ? m === "ALL" : n.method === m;
    const pathOk = e.path !== null && normalizeTemplate(n.path) === normalizeTemplate(e.path);
    if (!methodOk || !pathOk) { rejectedEndpoints.add(e.endpoint_id); row("REJECTED_STALE", `the exclusion says ${n.method} ${n.path}; the endpoint is ${e.method ?? "(no method)"} ${e.path ?? "(no path)"} ('*' matches only a method-ALL endpoint)`); continue; }
    const sig = (e.webhook?.chain.authentication.indicators ?? []).filter((i) => SIGNATURE_INDICATOR.test(i.indicator));
    if (sig.length > 0) { rejectedEndpoints.add(e.endpoint_id); row("REJECTED_CONTRADICTED", `signature evidence contradicts it: ${sig.map((i) => `${i.indicator} at ${i.location.path}:${i.location.line}`).join("; ")}`); continue; }
    if (declaredEndpointIds.has(e.endpoint_id)) { rejectedEndpoints.add(e.endpoint_id); row("REJECTED_DECLARED_WEBHOOK", "the same endpoint is the request of a declared webhook"); continue; }
    if (e.webhook === null) { row("UNUSED", "the endpoint is not a webhook candidate; the exclusion has no effect"); continue; }
    accepted.add(e.endpoint_id);
    row("ACCEPTED", `NOT_APPLICABLE: ${n.reason} (evidence: ${n.evidence})`);
  }

  const webhooks: WebhookRow[] = [];
  const hookByEndpoint = new Map<string, string[]>();
  for (const [h, id] of hookEndpoint) hookByEndpoint.set(id, [...(hookByEndpoint.get(id) ?? []), h]);
  for (const w of declaredHooks) {
    const epId = hookEndpoint.get(w.id) ?? null;
    const e = epId === null ? null : epById.get(epId)!;
    const gaps: string[] = [];
    if (e === null) gaps.push(`WEBHOOK_ENDPOINT_UNMATCHED: request '${w.request}' matches no single discovered endpoint`);
    const cs = cases.filter((c) => c.family === "WEBHOOK" && c.judged_request_id === w.request);
    if (cs.length === 0) gaps.push(`WEBHOOK_NO_CASES:${w.id}`);
    for (const c of cs) if (!DECISIVE.has(c.verdict)) gaps.push(`WEBHOOK_${c.verdict}:${c.case_id}`);
    for (const s of skips.filter((x) => x.family === "WEBHOOK" && x.request_id === w.request)) if (!isNA(s)) gaps.push(`SKIP:WEBHOOK:${w.request}: ${s.reason}`);
    if (e !== null && rejectedEndpoints.has(e.endpoint_id)) gaps.push("EXCLUSION_CONFLICT: a not_webhooks exclusion names this endpoint");
    const row = e === null ? null : rowById.get(e.endpoint_id)!;
    if (row !== null && !row.complete) gaps.push(`ENDPOINT_GATE_NOT_MET:${row.endpoint_id}`);
    if (run.length > 0) gaps.push("RUN_NOT_USABLE: see gate blockers");
    webhooks.push({
      endpoint_id: epId, webhook_id: w.id, request_id: w.request, source: e?.webhook ? "BOTH" : "DECLARED", gating: e === null || e.origin === "production",
      status: gaps.length === 0 ? "COVERED" : "GAP", gaps, fail_case_ids: cs.filter((c) => c.verdict === "FAIL").map((c) => c.case_id).sort(),
    });
  }
  for (const e of inventory.endpoints.filter((x) => x.webhook !== null)) {
    if (hookByEndpoint.has(e.endpoint_id)) continue;
    const base = { endpoint_id: e.endpoint_id, webhook_id: null, request_id: null, source: "CANDIDATE" as const, gating: e.origin === "production", fail_case_ids: [] };
    if (rejectedEndpoints.has(e.endpoint_id)) webhooks.push({ ...base, status: "EXCLUSION_REJECTED", gaps: ["EXCLUSION_REJECTED: see exclusions"] });
    else if (accepted.has(e.endpoint_id)) webhooks.push({ ...base, status: "NOT_APPLICABLE", gaps: [] });
    else webhooks.push({ ...base, status: "NEEDS_SPECIFICATION", gaps: [`NEEDS_SPECIFICATION: webhook candidate (${e.webhook!.reasons.join("; ")}) is neither declared in webhooks[] nor excluded in not_webhooks[]`] });
  }
  webhooks.sort((a, b) => `${a.endpoint_id ?? "~"}:${a.webhook_id ?? ""}` < `${b.endpoint_id ?? "~"}:${b.webhook_id ?? ""}` ? -1 : 1);

  /* ---------- gate ---------- */
  const endpoint_blockers = [...run, ...discovery];
  for (const r of rows.filter((x) => x.gating && !x.complete)) {
    const missing = (["tested", "authorization_tested", "error_path_tested", "adversarially_tested"] as const).filter((k) => !r.sets[k].in);
    endpoint_blockers.push(`ENDPOINT_NOT_COVERED:${r.endpoint_id} ${r.method ?? "?"} ${r.path ?? "?"}: missing ${missing.join(", ")}`);
  }
  for (const d of declared_undiscovered) endpoint_blockers.push(`${d.reason.split(":")[0]}:${d.request_id} ${d.method} ${d.path}`);
  for (const d of declared_ambiguous) endpoint_blockers.push(`DECLARED_AMBIGUOUS:${d.request_id} ${d.method} ${d.path} (${d.candidates.join(", ")})`);
  for (const s of unattributed_skips.filter((x) => !isNA(x))) endpoint_blockers.push(`UNRESOLVED_SKIP:${s.family}:${s.request_id}: ${s.reason}`);

  const webhook_blockers = [...run];
  if (inventory.coverage.webhooks.inconclusive > 0) webhook_blockers.push(`WEBHOOK_DISCOVERY_INCONCLUSIVE: ${inventory.coverage.webhooks.inconclusive} production webhook candidate(s) have an unanalyzed chain stage`);
  for (const x of exclusions.filter((y) => y.status.startsWith("REJECTED"))) webhook_blockers.push(`${x.status}:${x.endpoint} ${x.method} ${x.path}: ${x.detail}`);
  for (const w of webhooks.filter((y) => y.gating && y.status !== "COVERED" && y.status !== "NOT_APPLICABLE"))
    webhook_blockers.push(`WEBHOOK_${w.status}:${w.webhook_id ?? w.endpoint_id}: ${w.gaps.join("; ")}`);

  const gating = rows.filter((r) => r.gating);
  const n = (k: keyof EndpointRow["sets"]): number => gating.filter((r) => r.sets[k].in).length;
  return {
    schema: ENDPOINT_COVERAGE_SCHEMA,
    subject: { inventory_subject_hash: inventoryBinding.subject_hash, adversary_subject_hash: result.subject_hash, files_match: filesMatch, file_count: inventoryBinding.files.length },
    adversary: { status: result.status, admissible: result.admissible, cases: result.cases.length, config_sha256: result.config.file_sha256 },
    endpoints: rows, declared_undiscovered, declared_ambiguous, documentation_discrepancies: inventory.documented_only,
    webhooks, exclusions, unattributed_skips, global_diagnostics, unattributed_cases,
    counts: {
      production_endpoints: gating.length, test_endpoints: rows.length - gating.length,
      discovered: n("discovered"), documented: n("documented"), tested: n("tested"), authorization_tested: n("authorization_tested"),
      error_path_tested: n("error_path_tested"), adversarially_tested: n("adversarially_tested"), complete: gating.filter((r) => r.complete).length,
      security_fail: gating.filter((r) => r.security.status === "FAIL").length,
      webhooks: webhooks.filter((w) => w.gating).length, webhooks_covered: webhooks.filter((w) => w.gating && w.status === "COVERED").length,
    },
    gate: { complete_endpoint_verification: endpoint_blockers.length === 0, complete_webhook_verification: webhook_blockers.length === 0, endpoint_blockers, webhook_blockers },
    note: "Coverage is not security: a FAIL case is decisive coverage AND a finding (see each row's security). INCONCLUSIVE, NOT_PERFORMED, missing cases and "
      + "skip records not starting 'NOT_APPLICABLE:' are gaps. DOCUMENTED is reported only. Test-origin endpoints never gate. global_diagnostics are "
      + "configuration facts, never endpoint cases: a transport / buffer check gates an endpoint only where applicability evidence assigns it.",
  };
}

export interface EndpointCoverageOptions {
  root: string; scratchParent: string; deny?: readonly string[] | undefined; cli?: DockerCli | undefined;
  /** Restricts the adversary run; the coverage join then blocks with SELECTION_RESTRICTED (a partial run never completes verification). */
  request_ids?: readonly string[] | undefined;
  logger?: Logger | undefined;
  dbEnv?: Record<string, string> | undefined;
  dbBeforeCreate?: ((cli: DockerCli) => Promise<string | null>) | undefined;
}

/** One call: inventory and the full adversary run over the same scope, then the join (a file change between them is SUBJECT_MISMATCH). */
export async function runEndpointCoverage(o: EndpointCoverageOptions): Promise<{ coverage: EndpointCoverage; result: AdversaryResult }> {
  const deny = o.deny ?? [];
  const scope = { scope: { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...deny] } };
  const { inventory, binding } = runInventory(o.root, scope);
  // C16 applicability evidence: the Stage 5B C++ analysis feeding the Stage 9c static boundary rules, same scope (static, nothing executed)
  const { analysis: cpp } = await runCppAnalysis(o.root, scope);
  const { report: boundary } = runBoundaryRules(o.root, scope, cpp);
  const result = await runAdversary({ root: o.root, scratchParent: o.scratchParent, deny, cli: o.cli, request_ids: o.request_ids === undefined ? undefined : [...o.request_ids], logger: o.logger, dbEnv: o.dbEnv, dbBeforeCreate: o.dbBeforeCreate });
  const load = loadAdversaryConfig(o.root);
  const advBinding = bindSource(o.root, deny, load.file_sha256);
  const config = load.file_sha256 === result.config.file_sha256 ? load.config : null;
  return { coverage: joinCoverage(inventory, binding, result, advBinding, config, boundary), result };
}

export const BOUNDARY_FAMILY_RUN_SCHEMA = "cdas.boundary_family_run.v1";
/**
 * cdas_test_transport / cdas_test_buffer: the family's slice of the Stage 9c static boundary report (findings, rule summary and the
 * analyses that bound it) next to the runtime family run over the same scope. The static findings are applicability evidence, never
 * runtime verification; `same_files` false means the two halves describe different files and must not be read together.
 */
export interface BoundaryFamilyRun {
  schema: typeof BOUNDARY_FAMILY_RUN_SCHEMA;
  family: "TRANSPORT" | "BUFFER";
  static: Pick<BoundaryRules, "schema" | "cdas" | "binding" | "mode" | "findings" | "rule_summary" | "analyses">;
  result: AdversaryResult;
  same_files: boolean;
  note: string;
}

const FAMILY_ANALYSES: Record<"TRANSPORT" | "BUFFER", RegExp> = { TRANSPORT: /\.(transport|parse|package_json)$/, BUFFER: /\.(buffer|parse)$/ };

export async function runBoundaryFamily(o: EndpointCoverageOptions, family: "TRANSPORT" | "BUFFER"): Promise<BoundaryFamilyRun> {
  const deny = o.deny ?? [];
  const scope = { scope: { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...deny] } };
  // C++ buffer findings are consumed from Stage 5B, so the buffer slice runs the C++ analysis first (static, nothing executed)
  const cpp = family === "BUFFER" ? (await runCppAnalysis(o.root, scope)).analysis : null;
  const { report, binding } = runBoundaryRules(o.root, scope, cpp);
  const result = await runAdversary({ root: o.root, scratchParent: o.scratchParent, deny, cli: o.cli, families: [family], request_ids: o.request_ids === undefined ? undefined : [...o.request_ids], logger: o.logger, dbEnv: o.dbEnv, dbBeforeCreate: o.dbBeforeCreate });
  const advBinding = bindSource(o.root, deny, loadAdversaryConfig(o.root).file_sha256);
  const same_files = sameFiles(binding, advBinding) && result.subject_hash === advBinding.subject_hash;
  return {
    schema: BOUNDARY_FAMILY_RUN_SCHEMA, family,
    static: { schema: report.schema, cdas: report.cdas, binding: report.binding, mode: report.mode,
      findings: report.findings.filter((f) => f.family === family), rule_summary: report.rule_summary.filter((r) => r.family === family),
      analyses: report.analyses.filter((a) => FAMILY_ANALYSES[family].test(a.analysis_id)) },
    result, same_files,
    note: "static findings are syntax-only applicability evidence (STATICALLY_CONFIRMED is never exploitability; no finding is never proof of safety); "
      + "runtime verdicts come only from the executed cases and skip records. Neither half is a gate decision: cdas_endpoint_coverage joins them per endpoint."
      + (same_files ? "" : " SUBJECT_MISMATCH: the static report and the runtime run are not bound to the same files; do not read them together."),
  };
}
