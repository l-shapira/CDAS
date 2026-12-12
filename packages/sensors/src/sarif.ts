import { z } from "zod";
import { DEFAULT_LIMITS, enforceLimit, sha256Hex, type Limits, logSwallowed } from "@cdas/core";

/**
 * Deterministic SARIF 2.1.0 normalizer (Stage 5; user decision 2026-10-10).
 *
 * This INGESTS a SARIF document supplied as data and normalizes it to CDAS observations. It does not execute any
 * analyzer. Evidence from an imported SARIF file was produced outside CDAS's control, so it is recorded as
 * `provenance: "IMPORTED_SARIF"` and can never establish a PASS (`admissible_as_pass: false` until a sandboxed CDAS run
 * produced it, Stage 8). Malformed or structurally unsound input is REJECTED explicitly, never partially accepted;
 * a result that cannot be tied to a bound file is kept as an issue, never silently dropped.
 */

export const SARIF_INGEST_SCHEMA = "cdas.sarif_ingest.v1";

const Region = z.object({ startLine: z.number().int().positive().optional(), startColumn: z.number().int().positive().optional() }).passthrough();
const ArtifactLocation = z.object({ uri: z.string().optional(), uriBaseId: z.string().optional() }).passthrough();
const Location = z.object({ physicalLocation: z.object({ artifactLocation: ArtifactLocation.optional(), region: Region.optional() }).passthrough().optional() }).passthrough();
const Message = z.object({ text: z.string().optional(), markdown: z.string().optional(), id: z.string().optional() }).passthrough();
const SarifResult = z.object({
  ruleId: z.string().optional(),
  rule: z.object({ id: z.string().optional() }).passthrough().optional(),
  level: z.enum(["none", "note", "warning", "error"]).optional(),
  kind: z.string().optional(),
  message: Message.optional(),
  locations: z.array(Location).optional(),
  suppressions: z.array(z.object({ kind: z.string().optional() }).passthrough()).optional(),
  baselineState: z.string().optional(),
  codeFlows: z.array(z.object({
    threadFlows: z.array(z.object({
      locations: z.array(z.object({ location: Location.optional(), kinds: z.array(z.string()).optional() }).passthrough()).optional(),
    }).passthrough()).optional(),
  }).passthrough()).optional(),
}).passthrough();
const Run = z.object({
  tool: z.object({ driver: z.object({ name: z.string().min(1), version: z.string().optional(), semanticVersion: z.string().optional() }).passthrough() }).passthrough(),
  results: z.array(SarifResult).optional(),
  originalUriBaseIds: z.record(z.string(), z.object({ uri: z.string().optional() }).passthrough()).optional(),
  invocations: z.array(z.object({ executionSuccessful: z.boolean().optional() }).passthrough()).optional(),
}).passthrough();
const Sarif = z.object({ version: z.literal("2.1.0"), runs: z.array(Run) }).passthrough();

export const NormalizedObservationSchema = z.strictObject({
  tool: z.string(),
  tool_version: z.string().nullable(),
  rule: z.string().min(1),
  /** SARIF level after CDAS mapping; `suppressed` for results carrying a suppression. */
  severity: z.enum(["error", "warning", "note", "suppressed"]),
  level_raw: z.string().nullable(),
  message: z.string(),
  location: z.strictObject({ path: z.string().min(1), line: z.number().int().positive().nullable(), column: z.number().int().positive().nullable() }).nullable(),
  /**
   * Stage 6: the first codeFlow/threadFlow of a path-query result (CodeQL `path-problem`), resolved to bound files.
   * `complete: false` when a step could not be tied to a bound file (the unresolved steps are listed as issues and
   * omitted here, so a partial flow is never presented as a whole one). Imported flows are observations, not proof.
   */
  flow: z.strictObject({
    complete: z.boolean(),
    steps: z.array(z.strictObject({ path: z.string().min(1), line: z.number().int().positive().nullable(), column: z.number().int().positive().nullable() })),
  }).optional(),
});
export type NormalizedObservation = z.infer<typeof NormalizedObservationSchema>;

export const SarifIssueSchema = z.strictObject({
  code: z.enum(["MALFORMED", "UNSUPPORTED_VERSION", "NO_RUNS", "RUN_NOT_SUCCESSFUL", "UNBOUND_FILE", "OUTSIDE_SUBJECT", "NO_LOCATION", "NO_RULE_ID", "UNRESOLVED_URI_BASE", "LIMIT_EXCEEDED"]),
  detail: z.string(),
});
export type SarifIssue = z.infer<typeof SarifIssueSchema>;

export const SarifIngestSchema = z.strictObject({
  schema: z.literal(SARIF_INGEST_SCHEMA),
  status: z.enum(["ACCEPTED", "ACCEPTED_WITH_ISSUES", "REJECTED"]),
  provenance: z.literal("IMPORTED_SARIF"),
  admissible_as_pass: z.literal(false),
  input_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  runs: z.array(z.strictObject({ tool: z.string(), tool_version: z.string().nullable(), results: z.number().int(), execution_successful: z.boolean().nullable() })),
  observations: z.array(NormalizedObservationSchema),
  issues: z.array(SarifIssueSchema),
});
export type SarifIngest = z.infer<typeof SarifIngestSchema>;

export interface SarifOptions {
  /** Root-relative posix paths of the bound subject; every location must resolve to one of them. */
  boundFiles: ReadonlySet<string>;
  /** Value of the `%SRCROOT%`-style base the producer used, as a root-relative prefix ("" when the base is the root). */
  uriBases?: Readonly<Record<string, string>>;
  limits?: Limits;
  /** Hard cap on results in one document (explicit REJECTED beyond it; never truncated). */
  maxResults?: number;
}

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

const reject = (input: string, issues: SarifIssue[]): SarifIngest =>
  SarifIngestSchema.parse({ schema: SARIF_INGEST_SCHEMA, status: "REJECTED", provenance: "IMPORTED_SARIF", admissible_as_pass: false, input_sha256: sha256Hex(Buffer.from(input, "utf8")), runs: [], observations: [], issues });

/** Resolve a SARIF artifact URI to a root-relative posix path, or an issue. */
function resolveUri(uri: string, baseId: string | undefined, opts: SarifOptions): { path: string } | { issue: SarifIssue } {
  let u = uri;
  let prefix = "";
  if (baseId !== undefined) {
    const b = opts.uriBases?.[baseId];
    if (b === undefined) return { issue: { code: "UNRESOLVED_URI_BASE", detail: `uriBaseId '${baseId}' is not a known base for ${uri}` } };
    prefix = b;
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(u) && !/^file:/i.test(u)) {
    if (!/^[A-Za-z]:[\\/]/.test(u)) return { issue: { code: "OUTSIDE_SUBJECT", detail: `${uri}: only relative and file: URIs can name a subject file` } };
  }
  if (/^file:/i.test(u)) {
    // Absolute file: URIs (file:///E:/x/y.cs, file:///home/x/y.cs) are unsupported: converting one would need the
    // producer's checkout root, which a SARIF file does not state. They are never silently resolved or dropped: each is
    // reported as an issue and its observation keeps no location. Producers should emit root-relative URIs (optionally
    // with a uriBaseId that the caller maps through SarifOptions.uriBases).
    return { issue: { code: "OUTSIDE_SUBJECT", detail: `${uri}: absolute file: URIs are not supported (express the location relative to the subject root, or via a uriBaseId mapped in uriBases)` } };
  }
  try { u = decodeURIComponent(u); } catch (e) { logSwallowed("sarif.resolve_uri_failed", e);  return { issue: { code: "MALFORMED", detail: `${uri}: invalid percent-encoding` } }; }
  u = u.replace(/\\/g, "/");
  if (/^[A-Za-z]:\//.test(u) || u.startsWith("/")) return { issue: { code: "OUTSIDE_SUBJECT", detail: `${uri}: absolute path` } };
  const joined = (prefix === "" ? u : `${prefix.replace(/\/+$/, "")}/${u}`).split("/").filter((s) => s !== "" && s !== ".");
  if (joined.includes("..")) return { issue: { code: "OUTSIDE_SUBJECT", detail: `${uri}: path escapes the subject root` } };
  const path = joined.join("/");
  if (!opts.boundFiles.has(path)) return { issue: { code: "UNBOUND_FILE", detail: `${uri}: ${path} is not a bound file of the subject` } };
  return { path };
}

export function ingestSarif(text: string, opts: SarifOptions): SarifIngest {
  const limits = opts.limits ?? DEFAULT_LIMITS;
  enforceLimit(limits, "maxEvidenceFileBytes", Buffer.byteLength(text, "utf8"), "SARIF input");
  let json: unknown;
  try { json = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text); } catch (e) {
    return reject(text, [{ code: "MALFORMED", detail: `not valid JSON: ${(e as Error).message.split("\n")[0]}` }]);
  }
  if (typeof json === "object" && json !== null && (json as { version?: unknown }).version !== "2.1.0" && "version" in json)
    return reject(text, [{ code: "UNSUPPORTED_VERSION", detail: `SARIF version '${String((json as { version?: unknown }).version)}' is not supported (2.1.0 only)` }]);
  const parsed = Sarif.safeParse(json);
  if (!parsed.success) return reject(text, [{ code: "MALFORMED", detail: `${parsed.error.issues[0]?.path.join(".") || "(root)"}: ${parsed.error.issues[0]?.message ?? "invalid"}` }]);
  const doc = parsed.data;
  if (doc.runs.length === 0) return reject(text, [{ code: "NO_RUNS", detail: "the document contains no runs" }]);
  const total = doc.runs.reduce((n, r) => n + (r.results?.length ?? 0), 0);
  const cap = opts.maxResults ?? 100_000;
  if (total > cap) return reject(text, [{ code: "LIMIT_EXCEEDED", detail: `${total} results exceed the limit of ${cap}; the document is not truncated` }]);

  const issues: SarifIssue[] = [];
  const observations: NormalizedObservation[] = [];
  const runs: SarifIngest["runs"] = [];
  for (const [ri, run] of doc.runs.entries()) {
    const tool = run.tool.driver.name;
    const version = run.tool.driver.semanticVersion ?? run.tool.driver.version ?? null;
    const ok = run.invocations?.length ? run.invocations.every((i) => i.executionSuccessful !== false) : null;
    if (ok === false) issues.push({ code: "RUN_NOT_SUCCESSFUL", detail: `run ${ri} (${tool}) reports executionSuccessful=false: its results are incomplete evidence` });
    runs.push({ tool, tool_version: version, results: run.results?.length ?? 0, execution_successful: ok });
    const bases: Record<string, string> = { ...(opts.uriBases ?? {}) };
    for (const [id, v] of Object.entries(run.originalUriBaseIds ?? {})) if (bases[id] === undefined && v.uri === "") bases[id] = "";
    const runOpts: SarifOptions = { ...opts, uriBases: bases };
    for (const [qi, r] of (run.results ?? []).entries()) {
      const rule = r.ruleId ?? r.rule?.id;
      const where = `run ${ri} result ${qi}`;
      if (rule === undefined || rule === "") { issues.push({ code: "NO_RULE_ID", detail: `${where} (${tool}) has no ruleId` }); continue; }
      const raw = r.level ?? null;
      // SARIF default level for a result with kind "fail" is "warning".
      const level = r.level ?? "warning";
      const suppressed = (r.suppressions?.length ?? 0) > 0;
      const severity: NormalizedObservation["severity"] = suppressed ? "suppressed" : level === "error" ? "error" : level === "warning" ? "warning" : "note";
      const message = r.message?.text ?? r.message?.markdown ?? (r.message?.id !== undefined ? `message id ${r.message.id}` : "");
      let location: NormalizedObservation["location"] = null;
      const pl = r.locations?.[0]?.physicalLocation;
      const uri = pl?.artifactLocation?.uri;
      if (uri === undefined) issues.push({ code: "NO_LOCATION", detail: `${where} ${rule} (${tool}) has no physical location` });
      else {
        const res = resolveUri(uri, pl?.artifactLocation?.uriBaseId, runOpts);
        if ("issue" in res) issues.push({ code: res.issue.code, detail: `${where} ${rule}: ${res.issue.detail}` });
        else location = { path: res.path, line: pl?.region?.startLine ?? null, column: pl?.region?.startColumn ?? null };
      }
      const obs: NormalizedObservation = { tool, tool_version: version, rule, severity, level_raw: raw, message, location };
      const tf = r.codeFlows?.[0]?.threadFlows?.[0]?.locations;
      if (tf && tf.length > 0) {
        const steps: NonNullable<NormalizedObservation["flow"]>["steps"] = [];
        let complete = true;
        for (const [si, st] of tf.entries()) {
          const spl = st.location?.physicalLocation;
          const suri = spl?.artifactLocation?.uri;
          if (suri === undefined) { complete = false; issues.push({ code: "NO_LOCATION", detail: `${where} ${rule}: codeFlow step ${si} has no physical location` }); continue; }
          const sres = resolveUri(suri, spl?.artifactLocation?.uriBaseId, runOpts);
          if ("issue" in sres) { complete = false; issues.push({ code: sres.issue.code, detail: `${where} ${rule} codeFlow step ${si}: ${sres.issue.detail}` }); continue; }
          steps.push({ path: sres.path, line: spl?.region?.startLine ?? null, column: spl?.region?.startColumn ?? null });
        }
        obs.flow = { complete, steps };
      }
      observations.push(obs);
    }
  }
  observations.sort((a, b) => byCodeUnit(
    `${a.location?.path ?? "~"}|${String(a.location?.line ?? 0).padStart(9, "0")}|${String(a.location?.column ?? 0).padStart(9, "0")}|${a.tool}|${a.rule}|${a.message}`,
    `${b.location?.path ?? "~"}|${String(b.location?.line ?? 0).padStart(9, "0")}|${String(b.location?.column ?? 0).padStart(9, "0")}|${b.tool}|${b.rule}|${b.message}`));
  issues.sort((a, b) => byCodeUnit(`${a.code}|${a.detail}`, `${b.code}|${b.detail}`));
  return SarifIngestSchema.parse({
    schema: SARIF_INGEST_SCHEMA, status: issues.length ? "ACCEPTED_WITH_ISSUES" : "ACCEPTED", provenance: "IMPORTED_SARIF", admissible_as_pass: false,
    input_sha256: sha256Hex(Buffer.from(text, "utf8")), runs, observations, issues,
  });
}
