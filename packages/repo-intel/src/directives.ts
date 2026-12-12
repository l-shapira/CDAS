import { z } from "zod";
import { hashJson, logSwallowed } from "@cdas/core";
import { SPEC_REQUEST_SCHEMA, SpecRequestSchema, type SpecRequest } from "@cdas/findings";
import { matchesGlob } from "@cdas/store";
import { TYPE_LANGUAGES, type LoadedPolicy, type TypeLanguage } from "./policy.js";
import { byCodeUnit } from "./source.js";
import { strictParse } from "./strict.js";
import type { Candidate, Inventory, ValueSpecRequest } from "./schemas.js";

/**
 * Stage 4b policy compiler (doc §48.3–48.4; user decisions 2026-10-10, "directives only", source option (b)).
 * Instruction files (AGENTS/CLAUDE/REVIEW/GEMINI.md, `.github` instruction files) are REFERENCE/provenance, never
 * executable policy: even a valid-looking directive embedded in one does not compile. The ONLY approved location for
 * executable directives is `.cdas/policy-directives.json`. The operator vocabulary is closed
 * (`require_envelope`, `forbid_type_for_category`, `reference_rule`); there is no expression evaluation of any kind.
 * Compilation is all-or-nothing: any error leaves `status: BLOCKED` and `directives: []` (nothing is used from a
 * blocked policy). Prose is never interpreted; a versioned lexical detector only *flags* possible normative text.
 */

export const DIRECTIVE_SCHEMA = "cdas.policy_directive.v1";
export const DIRECTIVE_FILE_SCHEMA = "cdas.policy_directives.v1";
export const DIRECTIVE_FILE_PATH = ".cdas/policy-directives.json";
export const SCOPE_REGISTRY_VERSION = 1;
export const OPERATOR_REGISTRY_VERSION = 1;
export const DETECTOR_VERSION = 1;
export const TYPE_POLICY_VERSION = 1;

export const OPERATORS = ["require_envelope", "forbid_type_for_category", "reference_rule"] as const;
export type Operator = (typeof OPERATORS)[number];

/* ---------- CDAS-owned registries (never repository-supplied) ---------- */

export interface RuleRegistry { version: number; rule_ids: readonly string[] }
export interface ExceptionRegistry { version: number; exception_types: readonly string[] }
export interface TypePolicy { version: number; entries: readonly { language: TypeLanguage; category: string; forbidden: readonly string[] }[] }

/** No rule catalog exists yet (Stage 3 rule families deferred; the 74-rule corpus is unlocated): empty by design. */
export const DEFAULT_RULE_REGISTRY: RuleRegistry = { version: 1, rule_ids: [] };
/** CDAS registers no exception semantics: every EXCEPTION directive is unsupported until CDAS policy registers one. */
export const DEFAULT_EXCEPTION_REGISTRY: ExceptionRegistry = { version: 1, exception_types: [] };
/**
 * Category→type policy is per language. Only C# money is registered: binary floating point is forbidden for money
 * (doc §34.9). No other (language, category) pair is assumed from it; unlisted pairs are INCONCLUSIVE.
 */
export const DEFAULT_TYPE_POLICY: TypePolicy = {
  version: TYPE_POLICY_VERSION,
  entries: [{ language: "csharp", category: "money", forbidden: ["double", "float", "Double", "Single", "System.Double", "System.Single"] }],
};

export interface DirectiveAuthority { rules: RuleRegistry; exceptions: ExceptionRegistry; types: TypePolicy }
export const DEFAULT_AUTHORITY: DirectiveAuthority = { rules: DEFAULT_RULE_REGISTRY, exceptions: DEFAULT_EXCEPTION_REGISTRY, types: DEFAULT_TYPE_POLICY };

/* ---------- directive schema ---------- */

const Id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/).max(200);
const Scope = z.strictObject({ paths: z.array(z.string().min(1).max(512)).min(1).max(100) });
const Common = { schema: z.literal(DIRECTIVE_SCHEMA), directive_id: Id, directive_version: z.number().int().positive(), scope: Scope.optional() };

const OperatorParams = z.discriminatedUnion("operator", [
  z.strictObject({ operator: z.literal("require_envelope"), params: z.strictObject({ category: z.string().regex(/^[a-z][a-z_]*$/) }) }),
  z.strictObject({ operator: z.literal("forbid_type_for_category"), params: z.strictObject({ category: z.string().regex(/^[a-z][a-z_]*$/), language: z.enum(TYPE_LANGUAGES) }) }),
  z.strictObject({ operator: z.literal("reference_rule"), params: z.strictObject({ rule_id: Id }) }),
]);

export const DirectiveSchema = z.union([
  z.strictObject({ ...Common, type: z.literal("DETERMINISTIC"), operator: z.string(), params: z.record(z.string(), z.unknown()) }),
  z.strictObject({ ...Common, type: z.literal("EXCEPTION"), exception: z.strictObject({ exception_type: z.string().min(1).max(200), target_directive: Id }) }),
]);
export type RawDirective = z.infer<typeof DirectiveSchema>;
export const DirectiveFileSchema = z.strictObject({ schema: z.literal(DIRECTIVE_FILE_SCHEMA), directives: z.array(z.unknown()).max(500) });

/* ---------- instruction-file registry & scope rules (versioned) ---------- */

export type InstructionKind = "agents" | "claude" | "review" | "gemini" | "copilot-repo" | "copilot-path" | "github-instructions" | "cdas-directives";
const BASENAMES: Record<string, InstructionKind> = { "AGENTS.md": "agents", "CLAUDE.md": "claude", "REVIEW.md": "review", "GEMINI.md": "gemini" };

export function instructionKind(path: string): InstructionKind | null {
  if (path === DIRECTIVE_FILE_PATH) return "cdas-directives";
  if (path === ".github/copilot-instructions.md") return "copilot-repo";
  if (/^\.github\/instructions\/(?:.+\/)?[^/]+\.instructions\.md$/.test(path)) return "copilot-path";
  // Any other `.github/**/*instructions*` file: reference-only, no scope inferred (user decision 2026-10-10).
  if (path.startsWith(".github/") && /instructions/.test(path.slice(path.lastIndexOf("/") + 1)) && /\.(md|markdown|txt)$/i.test(path)) return "github-instructions";
  const base = path.slice(path.lastIndexOf("/") + 1);
  return BASENAMES[base] ?? null;
}

const GLOB_OK = /^[A-Za-z0-9._\-/*?]+$/;
export function globProblem(g: string): string | null {
  if (!GLOB_OK.test(g)) return `unsupported glob construct in '${g}' (only letters, digits, . _ - / * ? are supported; no braces, brackets, negation or extglobs)`;
  if (g.startsWith("/") || g.split("/").includes("..") || g.includes("//")) return `'${g}' must be a root-relative pattern without '..' or empty segments`;
  if (/\*\*\*/.test(g) || /[^/]\*\*|\*\*[^/]/.test(g)) return `'${g}': '**' must be a whole path segment`;
  return null;
}

/** `g` is provably within `s` (conservative: unprovable → false → treated as widening). */
export function globWithin(g: string, s: string): boolean {
  if (s === "**") return true;
  if (g === s) return true;
  if (s.endsWith("/**")) { const prefix = s.slice(0, -2); return g.startsWith(prefix) && g.length > prefix.length; }
  if (!/[*?]/.test(g)) return matchesGlob(g, s);
  return false;
}

export interface SourceScope { source: string; patterns: string[]; error: string | null }

export function sourceScope(path: string, kind: InstructionKind, text: string): SourceScope {
  const reg = `scope-registry-v${SCOPE_REGISTRY_VERSION}`;
  switch (kind) {
    case "copilot-repo": return { source: `${reg}:copilot-repo (repository-wide)`, patterns: ["**"], error: null };
    case "cdas-directives": return { source: `${reg}:cdas-directives (each directive must declare scope)`, patterns: ["**"], error: null };
    case "github-instructions": return { source: `${reg}:github-instructions (reference only; scope not inferred)`, patterns: [], error: "scope is not inferred for this reference-only instruction file" };
    case "agents": case "claude": case "review": case "gemini": {
      const dir = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
      return { source: `${reg}:directory-subtree of '${dir || "."}'`, patterns: [dir === "" ? "**" : `${dir}/**`], error: null };
    }
    case "copilot-path": {
      const m = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(text);
      const fail = (error: string): SourceScope => ({ source: `${reg}:applyTo front matter`, patterns: [], error });
      if (!m) return fail("no front matter: path-specific instructions require 'applyTo'");
      const keys = m[1]!.split(/\r?\n/).filter((l) => /^applyTo\s*:/i.test(l));
      if (keys.length !== 1) return fail(keys.length === 0 ? "front matter has no 'applyTo'" : "front matter has more than one 'applyTo' (ambiguous)");
      if (!/^applyTo:/.test(keys[0]!)) return fail("key must be spelled exactly 'applyTo'");
      let v = keys[0]!.slice("applyTo:".length).trim();
      const q = /^(["'])(.*)\1$/.exec(v);
      if (q) v = q[2]!;
      else if (/["']/.test(v)) return fail("malformed quoting in 'applyTo'");
      const patterns = v.split(",").map((s) => s.trim());
      if (patterns.length === 0 || patterns.some((p) => p === "")) return fail("'applyTo' is empty or has an empty pattern");
      for (const p of patterns) { const pr = globProblem(p); if (pr) return fail(pr); }
      return { source: `${reg}:applyTo front matter`, patterns: [...new Set(patterns)].sort(byCodeUnit), error: null };
    }
  }
}

/* ---------- normative-prose detector (flags only; never interprets) ---------- */

/** Case-sensitive uppercase constructions; longest match wins at a position. Lowercase/paraphrased rules are NOT detected. */
export const DETECTOR_PATTERNS: readonly string[] = ["MUST NOT", "SHALL NOT", "DO NOT", "MUST", "SHALL", "NEVER", "REQUIRED"];
const DETECTOR_RE = /\b(MUST NOT|SHALL NOT|DO NOT|MUST|SHALL|NEVER|REQUIRED)\b/g;

/* ---------- compiled shapes ---------- */

export type DirectiveErrorCode =
  | "MALFORMED_JSON" | "UNKNOWN_BLOCK_SCHEMA" | "DIRECTIVE_INVALID" | "UNKNOWN_OPERATOR"
  | "DUPLICATE_DIRECTIVE_ID" | "CONFLICTING_DIRECTIVE" | "UNKNOWN_RULE_ID" | "UNREGISTERED_CATEGORY"
  | "UNSUPPORTED_EXCEPTION_TYPE" | "EXCEPTION_TARGET_UNRESOLVED" | "AUTHORITY_VIOLATION" | "SCOPE_ERROR" | "SCOPE_REQUIRED"
  | "SCOPE_AMBIGUOUS" | "SCOPE_UNSUPPORTED_GLOB" | "SCOPE_WIDENING" | "UNRESOLVED_TARGET" | "FILE_UNREADABLE" | "FILE_INVALID";

export interface DirectiveError { code: DirectiveErrorCode; path: string; line: number | null; directive_id: string | null; message: string }

export interface CompiledDirective {
  directive_id: string;
  directive_version: number;
  type: "DETERMINISTIC";
  operator: Operator;
  params: Record<string, string>;
  source: { path: string; line: number; file_sha256: string; block_sha256: string };
  effective_scope: { source_scope: string; source_patterns: string[]; directive_patterns: string[] | null; patterns: string[]; scope_registry_version: number };
  resolved_targets: string[];
  bound_to: { schema: string; operator_registry_version: number; cdas_policy_version: number; cdas_policy_hash: string; rule_registry: { version: number; hash: string } | null; type_policy: { version: number; hash: string } | null };
}

export interface PolicyFileReport {
  path: string; kind: InstructionKind; sha256: string; line_range: [number, number];
  reference: "REFERENCE";
  scope: SourceScope;
  directive_blocks: { line_start: number; line_end: number; status: "VALID" | "INVALID"; directives: number }[];
  /** `cdas-policy` fences found inside a reference-only file. They are text: never parsed, never compiled. */
  embedded_directive_blocks: { line_start: number; line_end: number; status: "NOT_COMPILED_REFERENCE_ONLY" }[];
  normative_prose: number;
}

export interface PolicyNotice { code: "DIRECTIVE_IN_INSTRUCTION_FILE"; path: string; line: number; message: string }

export interface NeedsSpecification {
  id: string; status: "NEEDS-SPECIFICATION"; path: string; line: number; column: number; matched: string; text: string;
  detector_version: number; note: string;
}

export interface PolicyCompilation {
  schema: "cdas.policy_compilation.v1";
  status: "NONE" | "COMPILED" | "BLOCKED";
  versions: { scope_registry: number; operator_registry: number; detector: number; detector_patterns: string[] };
  files: PolicyFileReport[];
  directives: CompiledDirective[];
  errors: DirectiveError[];
  needs_specification: NeedsSpecification[];
  notices: PolicyNotice[];
  spec_requests: SpecRequest[];
  compilation_hash: string;
  note: string;
}

export interface PolicySource { files: readonly string[]; read(path: string): string | null; sha256(path: string): string | null }

/* ---------- markdown scan ---------- */

interface Block { info: string; start: number; end: number; body: string; closed: boolean }

function scanFences(lines: string[]): { blocks: Block[]; fenced: boolean[] } {
  const blocks: Block[] = [];
  const fenced = new Array<boolean>(lines.length).fill(false);
  for (let i = 0; i < lines.length; i++) {
    const m = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(lines[i]!);
    if (!m || (m[1]![0] === "`" && m[2]!.includes("`"))) continue;
    const fence = m[1]!;
    let j = i + 1, closed = false;
    for (; j < lines.length; j++) {
      const c = /^ {0,3}(`{3,}|~{3,})\s*$/.exec(lines[j]!);
      if (c && c[1]![0] === fence[0] && c[1]!.length >= fence.length) { closed = true; break; }
    }
    const end = closed ? j : lines.length - 1;
    for (let k = i; k <= end; k++) fenced[k] = true;
    blocks.push({ info: m[2]!.trim(), start: i + 1, end: end + 1, body: lines.slice(i + 1, closed ? j : lines.length).join("\n"), closed });
    i = end;
  }
  return { blocks, fenced };
}

const AUTHORITY_KEY = /(?:^|[^a-z])(waive|waiver|suppress|disable|bypass|override|approve|approval|exempt|ignore|skip|severity|gate)(?:[^a-z]|$)/;
function authorityKeys(v: unknown, path: string, out: string[]): void {
  if (Array.isArray(v)) v.forEach((x, i) => authorityKeys(x, `${path}[${i}]`, out));
  else if (v !== null && typeof v === "object")
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      if (AUTHORITY_KEY.test(k.replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase())) out.push(`${path}.${k}`);
      authorityKeys(x, `${path}.${k}`, out);
    }
}

/* ---------- compiler ---------- */

export interface CompileOptions { policy: LoadedPolicy; authority?: DirectiveAuthority }

export function compilePolicy(src: PolicySource, opts: CompileOptions): PolicyCompilation {
  const auth = opts.authority ?? DEFAULT_AUTHORITY;
  const ruleHash = hashJson(auth.rules), typeHash = hashJson(auth.types), excHash = hashJson(auth.exceptions);
  const errors: DirectiveError[] = [];
  const files: PolicyFileReport[] = [];
  const needs: NeedsSpecification[] = [];
  const notices: PolicyNotice[] = [];
  const specs: SpecRequest[] = [];
  const pending: { raw: RawDirective; path: string; line: number; fileSha: string; blockSha: string; scope: SourceScope; rawJson: string }[] = [];
  const categories = new Set(opts.policy.policy.categories.map((c) => c.category));
  const err = (code: DirectiveErrorCode, path: string, line: number | null, directive_id: string | null, message: string): void => { errors.push({ code, path, line, directive_id, message }); };

  const paths = src.files.filter((p) => instructionKind(p) !== null).sort(byCodeUnit);
  for (const path of paths) {
    const kind = instructionKind(path)!;
    const text = src.read(path);
    const sha = src.sha256(path);
    if (text === null || sha === null) { err("FILE_UNREADABLE", path, null, null, "instruction file is a symlink or unreadable; not followed"); continue; }
    const lines = text.split(/\r?\n/);
    const scope = sourceScope(path, kind, text);
    const report: PolicyFileReport = { path, kind, sha256: sha, line_range: [1, lines.length], reference: "REFERENCE", scope, directive_blocks: [], embedded_directive_blocks: [], normative_prose: 0 };
    files.push(report);
    let docs: { json: unknown; line: number; rawJson: string; blockSha: string }[] = [];

    if (kind === "cdas-directives") {
      try { docs = [{ json: JSON.parse(text), line: 1, rawJson: text, blockSha: sha }]; }
      catch (e) { logSwallowed("directives.err_failed", e, {}, "INFO");  err("MALFORMED_JSON", path, 1, null, `invalid JSON: ${(e as Error).message}`); report.directive_blocks.push({ line_start: 1, line_end: lines.length, status: "INVALID", directives: 0 }); }
    } else {
      const { blocks, fenced } = scanFences(lines);
      for (const b of blocks) {
        if (b.info.split(/\s+/)[0] !== "cdas-policy") continue;
        report.embedded_directive_blocks.push({ line_start: b.start, line_end: b.end, status: "NOT_COMPILED_REFERENCE_ONLY" });
        notices.push({ code: "DIRECTIVE_IN_INSTRUCTION_FILE", path, line: b.start, message: `${path} is a reference-only instruction file; a cdas-policy block in it is not compiled. Executable directives are read only from ${DIRECTIVE_FILE_PATH}` });
      }
      // Prose scan: outside every fenced block and outside front matter.
      let from = 0;
      if (kind === "copilot-path" && /^---\r?\n/.test(text)) { const fm = lines.findIndex((l, i) => i > 0 && l.trim() === "---"); if (fm > 0) from = fm + 1; }
      for (let i = from; i < lines.length; i++) {
        if (fenced[i]) continue;
        for (const m of lines[i]!.matchAll(DETECTOR_RE)) {
          const col = (m.index ?? 0) + 1;
          needs.push({
            id: `NS-${hashJson({ path, line: i + 1, col, sha, v: DETECTOR_VERSION }).slice(0, 16)}`, status: "NEEDS-SPECIFICATION", path, line: i + 1, column: col,
            matched: m[1]!, text: lines[i]!.trim().slice(0, 200), detector_version: DETECTOR_VERSION,
            note: "possible normative statement (lexical match only; intent not inferred). Not policy: supply a cdas-policy directive or a separately validated specification",
          });
          report.normative_prose++;
        }
      }
    }

    for (const d of docs) {
      const fileParsed = strictParse(DirectiveFileSchema, d.json);
      if (!fileParsed.ok) {
        const unknownSchema = d.json !== null && typeof d.json === "object" && (d.json as { schema?: unknown }).schema !== DIRECTIVE_FILE_SCHEMA;
        err(unknownSchema ? "UNKNOWN_BLOCK_SCHEMA" : "FILE_INVALID", path, d.line, null, `${DIRECTIVE_FILE_SCHEMA} expected: ${fileParsed.issues.join("; ")}`);
        report.directive_blocks.push({ line_start: d.line, line_end: d.line, status: "INVALID", directives: 0 });
        continue;
      }
      const before = errors.length;
      const items = fileParsed.value.directives;
      items.forEach((item, idx) => {
        const at = `directives[${idx}]`;
        const id = item !== null && typeof item === "object" && typeof (item as { directive_id?: unknown }).directive_id === "string" ? (item as { directive_id: string }).directive_id : null;
        const auth_keys: string[] = [];
        authorityKeys(item, at, auth_keys);
        if (auth_keys.length) {
          err("AUTHORITY_VIOLATION", path, d.line, id, `${at} uses fields that would suppress, waive, disable or override CDAS controls (${auth_keys.join(", ")}); repository directives cannot do this`);
          specs.push(authorityRequest(path, d.line, id, auth_keys, opts.policy, scope));
          return;
        }
        const r = strictParse(DirectiveSchema, item, at);
        if (!r.ok) { err("DIRECTIVE_INVALID", path, d.line, id, r.issues.join("; ")); return; }
        pending.push({ raw: r.value, path, line: d.line, fileSha: sha, blockSha: d.blockSha, scope, rawJson: JSON.stringify(item) });
      });
      report.directive_blocks.push({ line_start: d.line, line_end: d.line, status: errors.length > before ? "INVALID" : "VALID", directives: items.length });
    }
    if (scope.error && kind === "cdas-directives" && report.directive_blocks.some((b) => b.directives > 0 || b.status === "INVALID"))
      err("SCOPE_ERROR", path, null, null, `scope cannot be determined (${scope.error}); directives in this file do not compile`);
  }

  /* ---- per-directive validation, uniqueness, scope, references ---- */
  const seen = new Map<string, { sig: string; path: string }>();
  const compiled: CompiledDirective[] = [];
  const known = new Set(pending.map((p) => p.raw.directive_id));
  for (const p of pending) {
    const d = p.raw;
    const here = (code: DirectiveErrorCode, msg: string): void => err(code, p.path, p.line, d.directive_id, msg);
    const prior = seen.get(d.directive_id);
    if (prior) { here(prior.sig === p.rawJson ? "DUPLICATE_DIRECTIVE_ID" : "CONFLICTING_DIRECTIVE", `directive_id '${d.directive_id}' is also declared in ${prior.path}${prior.sig === p.rawJson ? "" : " with different content"}`); continue; }
    seen.set(d.directive_id, { sig: p.rawJson, path: p.path });
    if (p.scope.error) continue; // already reported once per file

    // scope: maximum is the source scope; a directive may only narrow it
    let narrowed: string[] | null = null;
    if (d.scope) {
      const dp = [...new Set(d.scope.paths)].sort(byCodeUnit);
      const bad = dp.map(globProblem).find((x) => x !== null);
      if (bad) { here("SCOPE_UNSUPPORTED_GLOB", bad); continue; }
      const wide = dp.filter((g) => !p.scope.patterns.some((s) => globWithin(g, s)));
      if (wide.length) { here("SCOPE_WIDENING", `scope [${wide.join(", ")}] is not provably within the source scope [${p.scope.patterns.join(", ")}] (${p.scope.source}); a directive may only narrow`); continue; }
      narrowed = dp;
    } else if (p.scope.patterns.length === 0) { here("SCOPE_AMBIGUOUS", "no scope"); continue; }
    else if (instructionKind(p.path) === "cdas-directives") { here("SCOPE_REQUIRED", ".cdas/policy-directives.json requires an explicit scope.paths on every directive"); continue; }
    const patterns = narrowed ?? p.scope.patterns;
    const resolved = src.files.filter((f) => patterns.some((g) => matchesGlob(f, g))).sort(byCodeUnit);

    if (d.type === "EXCEPTION") {
      if (!auth.exceptions.exception_types.includes(d.exception.exception_type)) { here("UNSUPPORTED_EXCEPTION_TYPE", `exception type '${d.exception.exception_type}' is not registered in CDAS policy (exception registry v${auth.exceptions.version}); exceptions have no effect and no authority`); continue; }
      if (!known.has(d.exception.target_directive)) { here("EXCEPTION_TARGET_UNRESOLVED", `exception targets unknown directive '${d.exception.target_directive}'`); continue; }
      // A registered exception type would need semantics defined by CDAS; none exist, so even this path blocks.
      here("UNSUPPORTED_EXCEPTION_TYPE", `exception type '${d.exception.exception_type}' is registered but CDAS defines no executable semantics for it in this version`);
      continue;
    }
    if (!(OPERATORS as readonly string[]).includes(d.operator)) { here("UNKNOWN_OPERATOR", `operator '${d.operator}' is not in the closed vocabulary [${OPERATORS.join(", ")}]`); continue; }
    const typed = OperatorParams.safeParse({ operator: d.operator, params: d.params });
    const strict = typed.success ? strictParse(OperatorParams, { operator: d.operator, params: d.params }) : null;
    if (!typed.success || (strict && !strict.ok)) {
      here("DIRECTIVE_INVALID", `params invalid for '${d.operator}': ${(strict && !strict.ok ? strict.issues : typed.success ? [] : typed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`)).join("; ")}`);
      continue;
    }
    const t = typed.data;
    let rule_registry: CompiledDirective["bound_to"]["rule_registry"] = null, type_policy: CompiledDirective["bound_to"]["type_policy"] = null;
    if (t.operator === "reference_rule") {
      if (!auth.rules.rule_ids.includes(t.params.rule_id)) { here("UNKNOWN_RULE_ID", `rule '${t.params.rule_id}' is not in the CDAS rule registry v${auth.rules.version}; referencing never creates a rule`); continue; }
      rule_registry = { version: auth.rules.version, hash: ruleHash };
    } else {
      if (!categories.has(t.params.category)) { here("UNREGISTERED_CATEGORY", `category '${t.params.category}' is not registered in CDAS policy v${opts.policy.policy.policy_version}`); continue; }
      if (t.operator === "forbid_type_for_category") type_policy = { version: auth.types.version, hash: typeHash };
    }
    if (resolved.length === 0) { here("UNRESOLVED_TARGET", `scope [${patterns.join(", ")}] matches no bound file; an unresolved target is never an implicit PASS`); continue; }
    compiled.push({
      directive_id: d.directive_id, directive_version: d.directive_version, type: "DETERMINISTIC", operator: t.operator,
      params: t.params as Record<string, string>,
      source: { path: p.path, line: p.line, file_sha256: p.fileSha, block_sha256: p.blockSha },
      effective_scope: { source_scope: p.scope.source, source_patterns: p.scope.patterns, directive_patterns: narrowed, patterns, scope_registry_version: SCOPE_REGISTRY_VERSION },
      resolved_targets: resolved,
      bound_to: { schema: DIRECTIVE_SCHEMA, operator_registry_version: OPERATOR_REGISTRY_VERSION, cdas_policy_version: opts.policy.policy.policy_version, cdas_policy_hash: opts.policy.hash, rule_registry, type_policy },
    });
  }

  const blocked = errors.length > 0;
  const out: Omit<PolicyCompilation, "compilation_hash"> = {
    schema: "cdas.policy_compilation.v1",
    status: blocked ? "BLOCKED" : compiled.length ? "COMPILED" : "NONE",
    versions: { scope_registry: SCOPE_REGISTRY_VERSION, operator_registry: OPERATOR_REGISTRY_VERSION, detector: DETECTOR_VERSION, detector_patterns: [...DETECTOR_PATTERNS] },
    files,
    directives: blocked ? [] : compiled.sort((a, b) => byCodeUnit(a.directive_id, b.directive_id)),
    errors: errors.sort((a, b) => byCodeUnit(a.path, b.path) || (a.line ?? 0) - (b.line ?? 0) || byCodeUnit(a.code, b.code)),
    needs_specification: needs.sort((a, b) => byCodeUnit(a.path, b.path) || a.line - b.line || a.column - b.column),
    notices: notices.sort((a, b) => byCodeUnit(a.path, b.path) || a.line - b.line),
    spec_requests: specs,
    note: "Prose is REFERENCE only and is never interpreted. The detector flags uppercase MUST/MUST NOT/SHALL/SHALL NOT/DO NOT/NEVER/REQUIRED outside fenced blocks and front matter; lowercase or paraphrased rules, and text inside non-cdas-policy code fences, are not detected, and a non-match does not mean a passage has no normative content. Scope never makes a mandatory CDAS rule inapplicable.",
  };
  return { ...out, compilation_hash: hashJson({ out, authority: { rules: ruleHash, types: typeHash, exceptions: excHash } }) };
}

function authorityRequest(path: string, line: number, id: string | null, keys: string[], policy: LoadedPolicy, scope: SourceScope): SpecRequest {
  return SpecRequestSchema.parse({
    schema: SPEC_REQUEST_SCHEMA,
    request_id: `SR-${hashJson({ kind: "POLICY-DIRECTIVE", path, line, id, keys, policy: policy.hash }).slice(0, 16)}`,
    kind: "POLICY", status: "OPEN", raised_at: "CODE_INSPECTION",
    subject: { field: id ?? "(directive without id)", sink: null, locations: [{ path, line, column: null, symbol: id }] },
    question: `Repository directive '${id ?? "?"}' in ${path} (scope ${scope.patterns.join(", ") || "undetermined"}) declares ${keys.join(", ")}, which would suppress, waive, disable or override a CDAS-owned control. `
      + `CDAS policy v${policy.policy.policy_version} (${policy.source}) grants repositories no such authority. Neither declaration is chosen; nothing from this policy compiles until it is removed or CDAS policy changes.`,
    required: ["remove the field, or", "have the CDAS policy owner publish a new CDAS policy that grants and defines this authority (a repository cannot grant itself waiver authority)"],
    answer: null,
  });
}

/* ---------- evaluation against an inventory (no execution; results are explicit statuses) ---------- */

export type DirectiveStatus = "PASS" | "FAIL" | "NOT_APPLICABLE" | "NOT_PERFORMED" | "INCONCLUSIVE" | "REFERENCE";
export interface DirectiveResult {
  directive_id: string; operator: Operator; status: DirectiveStatus; reasons: string[]; candidate_ids: string[]; spec_request_ids: string[];
}

/**
 * Path-based language. `pythonPaths` (the Stage 4a `python.source-analysis` units) adds files whose language the
 * inventory established from content, e.g. an extension-less script with a Python shebang.
 */
export function languageOf(path: string, pythonPaths?: ReadonlySet<string>): "csharp" | "typescript" | "javascript" | "python" | "cpp" | null {
  if (pythonPaths?.has(path)) return "python";
  if (/\.(cs|cshtml|razor)$/i.test(path)) return "csharp";
  if (/\.(ts|tsx|mts|cts)$/i.test(path)) return "typescript";
  if (/\.(js|jsx|mjs|cjs)$/i.test(path)) return "javascript";
  if (/\.(py|pyi|pyw|ipynb)$/i.test(path)) return "python";
  if (/\.(cpp|cc|cxx|c\+\+|cp|ixx|cppm|hpp|hh|hxx|h\+\+|ipp|tpp|inl|h|c)$/i.test(path)) return "cpp";
  return null;
}

/** Python paths established by the Stage 4a inventory (extension or shebang). */
export function pythonPathsOf(analyses: readonly { analysis_id: string; units: string[] }[] | undefined): ReadonlySet<string> {
  return new Set(analyses?.find((a) => a.analysis_id === "python.source-analysis")?.units ?? []);
}
const DEFERRED: Record<string, string> = { csharp: "Stage 5 (Roslyn)", cpp: "Stage 5B", python: "a Python value/type adapter (Stage 5 Python analysis is syntax/structure only and produces no value candidates)" };
const RAZOR = /.(cshtml|razor)$/i;

/**
 * Identifier atoms of a declared type text: `List<double>` → [List, double]; `double?`, `double[]`, `global::System.Double`
 * → the same atoms. A forbidden type is matched on atoms so nullable, array and generic wrappers do not hide it.
 */
export function forbiddenTypeAtom(declared: string, forbidden: readonly string[]): string | null {
  const atoms = declared.replace(/global::/g, "").split(/[^A-Za-z0-9_.]+/).filter(Boolean);
  for (const a of atoms) if (forbidden.includes(a)) return a;
  return null;
}

export function evaluateDirectives(c: PolicyCompilation, inv: Pick<Inventory, "values"> & Partial<Pick<Inventory, "analyses">>, authority: DirectiveAuthority = DEFAULT_AUTHORITY): DirectiveResult[] {
  // Stage 5: when the C# value analysis ran (syntax-only), C# source files are evaluated; Razor markup never is.
  const csharpAnalyzed = inv.analyses?.some((a) => a.analysis_id === "csharp.values" && a.status !== "NOT_PERFORMED") ?? false;
  const pyPaths = pythonPathsOf(inv.analyses);
  const reqByCand = new Map<string, ValueSpecRequest[]>();
  for (const s of inv.values.spec_requests) if (s.candidate_id) (reqByCand.get(s.candidate_id) ?? reqByCand.set(s.candidate_id, []).get(s.candidate_id)!).push(s);
  return c.directives.map((d) => {
    const base = { directive_id: d.directive_id, operator: d.operator, candidate_ids: [] as string[], spec_request_ids: [] as string[] };
    const inScope = (cand: Candidate): boolean => d.effective_scope.patterns.some((g) => matchesGlob(cand.location.path, g));
    if (d.operator === "reference_rule") return { ...base, status: "REFERENCE" as const, reasons: [`references CDAS rule '${d.params.rule_id}'; no severity, applicability or result is changed`] };
    const category = d.params.category!;
    const filesByLang = (l: string): string[] => d.resolved_targets.filter((f) => languageOf(f, pyPaths) === l);
    const unevaluatedFiles = (l: string): string[] => (l === "csharp" && csharpAnalyzed ? filesByLang(l).filter((f) => RAZOR.test(f)) : filesByLang(l));
    const unevaluatedWhy = (l: string): string => (l === "csharp" && csharpAnalyzed ? "Razor markup is not analyzed"
      : l === "csharp" && inv.analyses !== undefined ? "the C# value analysis did not run: see the csharp.* analyses"
      : `value inventory deferred to ${DEFERRED[l]}`);
    if (d.operator === "require_envelope") {
      const cands = inv.values.candidates.filter((x) => x.applicability === "APPLICABLE" && inScope(x) && x.families.includes(category as "money"));
      const open = cands.filter((x) => x.envelope.status !== "COVERED");
      const deferred = (["csharp", "cpp", "python"] as const).filter((l) => unevaluatedFiles(l).length);
      const ids = cands.map((x) => x.candidate_id).sort(byCodeUnit);
      const reqs = open.flatMap((x) => (reqByCand.get(x.candidate_id) ?? []).map((r) => r.request.request_id)).sort(byCodeUnit);
      const unevaluated = deferred.map((l) => `${unevaluatedFiles(l).length} ${l} file(s) in scope were NOT evaluated (${unevaluatedWhy(l)})`);
      // A failure established for a supported candidate is never masked by an unsupported language in the same scope.
      if (open.length) return { ...base, status: "FAIL" as const, candidate_ids: ids, spec_request_ids: reqs, reasons: [`${open.length} of ${cands.length} '${category}' candidate(s) have no valid applicable envelope (${[...new Set(open.map((x) => x.envelope.status))].sort().join(", ")}); existing specification requests are the blocking questions; no bounds are invented`, ...unevaluated] };
      if (deferred.length) return { ...base, status: "NOT_PERFORMED" as const, candidate_ids: ids, spec_request_ids: [], reasons: [`scope is not fully evaluated, so no PASS is claimed: ${cands.length} supported '${category}' candidate(s) were evaluated and none lacks an envelope`, ...unevaluated] };
      if (!cands.length) return { ...base, status: "NOT_APPLICABLE" as const, reasons: [`no applicable '${category}' candidate in scope [${d.effective_scope.patterns.join(", ")}] among ${d.resolved_targets.length} bound file(s) (inventory v4a covers Node/JS/TS)`] };
      return { ...base, status: "PASS" as const, candidate_ids: ids, reasons: [`all ${cands.length} '${category}' candidate(s) in scope covered by an effective envelope declaration`] };
    }
    // forbid_type_for_category
    const lang = d.params.language!;
    const entry = authority.types.entries.find((e) => e.language === lang && e.category === category);
    if (!entry) return { ...base, status: "INCONCLUSIVE" as const, reasons: [`NEEDS_SPECIFICATION: CDAS type policy v${authority.types.version} defines no forbidden types for category '${category}' in ${lang}; none is assumed from another language`] };
    if (!filesByLang(lang).length) return { ...base, status: "NOT_APPLICABLE" as const, reasons: [`no ${lang} file in the directive's resolved targets`] };
    const cands = inv.values.candidates.filter((x) => x.applicability === "APPLICABLE" && inScope(x) && languageOf(x.location.path, pyPaths) === lang && x.families.includes(category as "money"));
    const ids = cands.map((x) => x.candidate_id).sort(byCodeUnit);
    const bad = cands.filter((x) => x.declared_type !== null && forbiddenTypeAtom(x.declared_type, entry.forbidden) !== null);
    if (bad.length) return { ...base, status: "FAIL" as const, candidate_ids: bad.map((x) => x.candidate_id).sort(byCodeUnit), reasons: [`declared type forbidden for '${category}' in ${lang} by CDAS type policy v${authority.types.version}: ${[...new Set(bad.map((x) => x.declared_type))].sort().join(", ")}`] };
    if (DEFERRED[lang] && !(lang === "csharp" && csharpAnalyzed) && !cands.length) return { ...base, status: "NOT_PERFORMED" as const, reasons: [`${lang} value/type analysis is deferred to ${DEFERRED[lang]}; not verified`] };
    const untyped = cands.filter((x) => x.declared_type === null);
    if (untyped.length) return { ...base, status: "INCONCLUSIVE" as const, candidate_ids: ids, reasons: [`${untyped.length} candidate(s) have no statically declared type`] };
    if (!cands.length) return { ...base, status: "NOT_APPLICABLE" as const, reasons: [`no '${category}' candidate in ${lang} scope`] };
    return { ...base, status: "PASS" as const, candidate_ids: ids, reasons: [`no declared type of ${cands.length} candidate(s) is forbidden for '${category}' in ${lang}`] };
  });
}
