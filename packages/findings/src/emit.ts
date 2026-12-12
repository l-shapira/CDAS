import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { canonicalJson, sha256Hex } from "@cdas/core";
import { bindingHash, writeVerified, type RunState, type StoredBinding, type VerifiedArtifact } from "@cdas/store";
import { buildGraph, dedupe } from "./graph.js";
import { isOpen, openFindingIds } from "./lifecycle.js";
import {
  ConflictSchema, EVIDENCE_LEVELS, ExecutionReceiptSchema, FINDING_STATES, FindingSchema, RULE_STATUSES, RuleResultSchema,
  SEVERITIES, SpecRequestSchema,
  type Conflict, type ExecutionReceipt, type Finding, type RuleResult, type SpecRequest,
} from "./schemas.js";

/**
 * Outputs (doc §7, §48.1, §48.16): findings.json is authoritative; findings.sarif and review.md are projections.
 * Every file is written, read back and verified. Sections not yet produced say NOT_PERFORMED explicitly.
 */

export interface ReviewInput {
  review_id: string;
  binding: StoredBinding;
  state: RunState | null;
  findings: Finding[];
  rule_results: RuleResult[];
  spec_requests: SpecRequest[];
  conflicts: Conflict[];
  receipts: ExecutionReceipt[];
  tool: { name: string; version: string };
}

const byId = <T>(key: (t: T) => string) => (a: T, b: T): number => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0);
const count = <K extends string>(keys: readonly K[], vals: readonly K[]): Record<K, number> =>
  Object.fromEntries(keys.map((k) => [k, vals.filter((v) => v === k).length])) as Record<K, number>;

export class StaleFindingError extends Error {
  constructor(message: string) {
    super(`STALE_EVIDENCE: ${message}`);
    this.name = "StaleFindingError";
  }
}

/** Validate inputs and refuse anything bound to a different subject (GR-002/003). */
export function prepare(input: ReviewInput): ReviewInput {
  const s = input.binding.subject_hash;
  const findings = input.findings.map((f) => FindingSchema.parse(f)).sort(byId((f) => f.finding_id));
  const rule_results = input.rule_results.map((r) => RuleResultSchema.parse(r)).sort(byId((r) => r.rule_id));
  const receipts = input.receipts.map((r) => ExecutionReceiptSchema.parse(r)).sort(byId((r) => r.action_id));
  for (const x of [...findings, ...rule_results, ...receipts])
    if (x.subject_hash !== s) throw new StaleFindingError(`${"finding_id" in x ? x.finding_id : "rule_id" in x ? x.rule_id : x.action_id} is bound to ${x.subject_hash.slice(0, 12)}…, review subject is ${s.slice(0, 12)}…`);
  const dup = (ids: string[]) => ids.find((id, i) => ids.indexOf(id) !== i);
  const d = dup(findings.map((f) => f.finding_id)) ?? dup(rule_results.map((r) => r.rule_id));
  if (d) throw new Error(`duplicate id ${d}`);
  const known = new Set(findings.map((f) => f.finding_id));
  for (const r of rule_results) for (const id of r.finding_ids) if (!known.has(id)) throw new Error(`rule ${r.rule_id} references unknown finding ${id}`);
  return {
    ...input, findings, rule_results, receipts,
    spec_requests: input.spec_requests.map((r) => SpecRequestSchema.parse(r)).sort(byId((r) => r.request_id)),
    conflicts: input.conflicts.map((c) => ConflictSchema.parse(c)).sort(byId((c) => c.conflict_id)),
  };
}

/** Everything that blocks PASS, by kind. Never empty-by-omission: every open item is listed. */
export function gateBlockers(i: ReviewInput): {
  open_findings: string[]; open_spec_requests: string[]; open_conflicts: string[]; escalations: string[];
  /** Missing evidence is not a pass: NOT_PERFORMED, INCONCLUSIVE and NEEDS_SPECIFICATION rules block. */
  unresolved_rules: string[];
} {
  return {
    open_findings: openFindingIds(i.findings),
    unresolved_rules: i.rule_results.filter((r) => ["NOT_PERFORMED", "INCONCLUSIVE", "NEEDS_SPECIFICATION"].includes(r.status))
      .map((r) => `${r.rule_id}:${r.status}`),
    open_spec_requests: i.spec_requests.filter((r) => r.status !== "ANSWERED").map((r) => r.request_id),
    open_conflicts: i.conflicts.filter((c) => c.status === "OPEN").map((c) => c.conflict_id),
    escalations: i.state ? [...i.state.escalations] : [],
  };
}

export function findingsJson(i: ReviewInput) {
  return {
    schema: "cdas.findings.v1" as const,
    review_id: i.review_id,
    subject_hash: i.binding.subject_hash,
    findings: i.findings,
    open_finding_ids: openFindingIds(i.findings),
    rule_results: i.rule_results,
    spec_requests: i.spec_requests,
    conflicts: i.conflicts,
    execution_receipts: i.receipts,
    dedupe: dedupe(i.findings).canonical,
    graph: buildGraph(i.findings),
  };
}

export function coverageJson(i: ReviewInput) {
  const statuses = i.rule_results.map((r) => r.status);
  const ids = (st: string) => i.rule_results.filter((r) => r.status === st).map((r) => r.rule_id);
  return {
    schema: "cdas.coverage.v1" as const,
    review_id: i.review_id,
    subject_hash: i.binding.subject_hash,
    note: "raw counts only; CDAS computes no aggregate score",
    rules: {
      total: i.rule_results.length,
      by_status: count(RULE_STATUSES, statuses),
      not_performed: ids("NOT_PERFORMED"),
      inconclusive: ids("INCONCLUSIVE"),
      needs_specification: ids("NEEDS_SPECIFICATION"),
    },
    findings: {
      total: i.findings.length,
      open: i.findings.filter(isOpen).length,
      by_state: count(FINDING_STATES, i.findings.map((f) => f.state)),
      by_evidence_level: count(EVIDENCE_LEVELS, i.findings.map((f) => f.evidence_level)),
      by_severity: count(SEVERITIES, i.findings.map((f) => f.severity.value)),
    },
    spec_requests: { total: i.spec_requests.length, open: i.spec_requests.filter((r) => r.status === "OPEN").map((r) => r.request_id) },
    denominators: { status: "NOT_PERFORMED", reason: "endpoint/webhook/requirement denominators not yet implemented in this CDAS version" },
  };
}

const SARIF_LEVEL = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" } as const;

/** SARIF 2.1.0 projection. CDAS fields ride in `properties.cdas`; `partialFingerprints` carry the root cause. */
export function sarif(i: ReviewInput) {
  const rules = [...new Set(i.findings.map((f) => f.rule_id))].sort().map((id) => ({ id, name: id }));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: i.tool.name, version: i.tool.version, informationUri: "https://example.invalid/cdas", rules } },
      properties: { cdas: { review_id: i.review_id, subject_hash: i.binding.subject_hash } },
      results: i.findings.map((f) => ({
        ruleId: f.rule_id,
        ruleIndex: rules.findIndex((r) => r.id === f.rule_id),
        level: f.disposition === "OPEN" && f.state !== "disproven" ? SARIF_LEVEL[f.severity.value] : "none",
        kind: f.state === "disproven" ? "pass" : f.state === "inconclusive" ? "review" : "fail",
        message: { text: `[${f.evidence_level} ${f.state}] expected: ${f.expected}; observed: ${f.observed}` },
        locations: f.locations.map((l) => ({
          physicalLocation: {
            artifactLocation: { uri: l.path },
            ...(l.line ? { region: { startLine: l.line, ...(l.column ? { startColumn: l.column } : {}) } } : {}),
          },
          ...(l.symbol ? { logicalLocations: [{ fullyQualifiedName: l.symbol }] } : {}),
        })),
        partialFingerprints: { cdasRootCause: f.root_cause_key },
        ...(f.disposition === "WAIVED" ? { suppressions: [{ kind: "external", status: "accepted", justification: "WAIVED by human decision (remains a finding)" }] } : {}),
        properties: { cdas: {
          finding_id: f.finding_id, state: f.state, disposition: f.disposition, evidence_level: f.evidence_level,
          severity: f.severity.value, severity_origin: f.severity.origin, class: f.class,
          ...(f.spec_request_id ? { spec_request_id: f.spec_request_id } : {}),
        } },
      })),
    }],
  };
}

const md = (s: string): string => s.replace(/([\\`*_[\]|<>])/g, "\\$1").replace(/\r?\n/g, " ");

/** Human-readable projection. Blockers first; nothing here is authoritative. */
export function reviewMarkdown(i: ReviewInput): string {
  const b = gateBlockers(i);
  const L: string[] = [];
  L.push(`# CDAS review ${i.review_id}`, "");
  L.push("> Projection of `findings.json` (authoritative). Evidence levels describe evidence, not probability.", "");
  L.push(`- Subject: \`${i.binding.subject_hash}\``);
  L.push(`- Repo: ${md(i.binding.repo.identity)} (${i.binding.repo.vcs})${i.binding.head ? `, head \`${i.binding.head.commit}\`` : ""}${i.binding.dirty === true ? ", **dirty working tree**" : i.binding.dirty === null ? ", working-tree state **unknown** (no version control)" : ""}`);
  L.push(`- Run: ${i.state ? (i.state.terminal ? `**${i.state.terminal}**: ${md(i.state.terminal_reason ?? "")}` : `at ${i.state.phase} (iteration ${i.state.iteration})`) : "no run state"}`, "");

  L.push("## Gate blockers", "");
  const total = b.open_findings.length + b.open_spec_requests.length + b.open_conflicts.length + b.escalations.length + b.unresolved_rules.length;
  if (total === 0) L.push("None.");
  for (const e of b.escalations) L.push(`- **ESCALATION** ${md(e)}`);
  for (const r of i.spec_requests.filter((x) => b.open_spec_requests.includes(x.request_id)))
    L.push(`- **ACTION REQUIRED: specification request ${r.request_id}** (${r.status}): ${md(r.question)}`);
  for (const c of i.conflicts.filter((x) => x.status === "OPEN"))
    L.push(`- **Conflict ${c.conflict_id}**: ${c.claims.map((k) => `${md(k.provider)}=${k.status}`).join(", ")}; verification probe required`);
  if (b.open_findings.length) L.push(`- ${b.open_findings.length} open finding(s): ${b.open_findings.join(", ")}`);
  for (const r of i.rule_results.filter((x) => b.unresolved_rules.includes(`${x.rule_id}:${x.status}`)))
    L.push(`- **Rule ${r.rule_id} ${r.status}**: ${md(r.reason)}`);
  L.push("");

  L.push("## Findings", "");
  if (i.findings.length === 0) L.push("No findings.");
  else {
    L.push("| ID | Severity | Evidence | State | Disposition | Rule | Location |", "|---|---|---|---|---|---|---|");
    for (const f of i.findings) {
      const l = f.locations[0]!;
      L.push(`| ${f.finding_id} | ${f.severity.value}${f.severity.origin === "policy" ? " (policy)" : ""} | ${f.evidence_level} | ${f.state} | ${f.disposition} | ${f.rule_id} | ${md(l.path)}${l.line ? `:${l.line}` : ""} |`);
    }
    const dups = dedupe(i.findings).edges;
    if (dups.length) L.push("", `Duplicates (same root cause, kept and linked): ${dups.map((e) => `${e.from} → ${e.to}`).join(", ")}`);
    for (const f of i.findings) {
      L.push("", `### ${f.finding_id}`, "", `- Expected: ${md(f.expected)}`, `- Observed: ${md(f.observed)}`);
      if (f.delta) for (const d of f.delta.differences) L.push(`- Delta \`${d.pointer}\`: expected \`${md(canonicalJson(d.expected))}\`, observed \`${md(canonicalJson(d.observed))}\``);
      if (f.path) L.push(`- Path: ${f.path.steps.map((s) => `${s.role}@${md(s.location.path)}${s.location.line ? `:${s.location.line}` : ""}`).join(" → ")}`);
      L.push(`- Evidence: ${f.evidence.map((e) => `${e.evidence_id} (${e.level} ${e.kind}, ${e.polarity})`).join("; ") || "none"}`);
      L.push(`- Providers: ${f.providers.map((p) => `${md(p.tool)} ${md(p.version)}`).join(", ")}`);
    }
  }
  L.push("", "## Rule results", "");
  if (i.rule_results.length === 0) L.push("No rule results.");
  else {
    L.push("| Rule | Status | Reason |", "|---|---|---|");
    for (const r of i.rule_results) L.push(`| ${r.rule_id} | ${r.status} | ${md(r.reason)} |`);
  }
  L.push("");
  return L.join("\n");
}

const NotPerformed = z.object({ schema: z.string(), status: z.literal("NOT_PERFORMED"), reason: z.string() });
const notPerformed = (what: string) => ({
  schema: `cdas.${what}.v1`, status: "NOT_PERFORMED" as const,
  reason: `${what} analysis is not yet implemented in this CDAS version; absence is reported, not assumed`,
});

function writeVerifiedText(path: string, text: string): VerifiedArtifact {
  writeFileSync(path, text, { encoding: "utf8", flag: "wx" });
  const back = readFileSync(path, "utf8");
  if (back !== text) throw new Error(`artifact ${path} failed read-back`);
  return { path, sha256: sha256Hex(back), verified: true };
}

const Loose = z.record(z.string(), z.unknown());

/** doc §48.1 verification package. Immutable: writing into an existing package fails. */
export function writePackage(dir: string, input: ReviewInput): { review: VerifiedArtifact; artifacts: Record<string, string> } {
  const i = prepare(input);
  const root = join(dir, "review");
  for (const d of ["build", "static", "tests", "runtime", "security", "adversarial"]) mkdirSync(join(root, "evidence", d), { recursive: true });
  const arts: Record<string, string> = {};
  const put = (name: string, value: unknown, schema: z.ZodType = Loose) => {
    arts[name] = writeVerified(join(root, name), value, schema, { immutable: true }).sha256;
  };
  put("findings.json", findingsJson(i));
  put("coverage.json", coverageJson(i));
  put("findings.sarif", sarif(i));
  for (const w of ["traceability", "plan", "outcome"]) put(`${w}.json`, notPerformed(w), NotPerformed);
  arts["review.md"] = writeVerifiedText(join(root, "review.md"), reviewMarkdown(i)).sha256;
  const b = i.binding;
  const review = {
    schema: "cdas.review.v1",
    review_id: i.review_id,
    binding: {
      repo: b.repo, base: b.base, head: b.head, dirty: b.dirty, changed_files: b.changed_files,
      file_count: b.files.length, components: b.components, tools: b.tools, scope: b.scope,
      subject_hash: b.subject_hash, binding_hash: bindingHash(b),
    },
    run: i.state ? { phase: i.state.phase, iteration: i.state.iteration, terminal: i.state.terminal, terminal_reason: i.state.terminal_reason } : null,
    gate_blockers: gateBlockers(i),
    artifacts: arts,
  };
  const reviewArt = writeVerified(join(root, "review.json"), review, Loose, {
    immutable: true,
    crossCheck: (r) => {
      for (const [name, sha] of Object.entries(r.artifacts as Record<string, string>))
        if (sha256Hex(readFileSync(join(root, name))) !== sha) return `${name} changed after it was verified`;
      return null;
    },
  });
  return { review: reviewArt, artifacts: arts };
}

/**
 * The items a human must consider at the gate, as one sorted id list. Its length is what a phase reports
 * as `open_findings` to the state machine, and a HumanDecision's `findings_considered` must equal it
 * (so APPROVE is impossible while anything here is open; WAIVE must name every item).
 */
export function gateItemIds(i: ReviewInput): string[] {
  const b = gateBlockers(i);
  return [...b.open_findings, ...b.open_spec_requests, ...b.open_conflicts, ...b.unresolved_rules.map((r) => `RULE:${r}`)].sort();
}
