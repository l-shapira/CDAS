import { hashJson, logSwallowed } from "@cdas/core";
import { z } from "zod";
import {
  AcceptanceCriterionSchema, ExpectedOutcomeSchema, LinkSchema, PLAN_FILE_PATH, PLAN_SCHEMA, PlanSchema, REQUIREMENTS_FILE_PATH,
  REQUIREMENTS_FILE_SCHEMA, RequirementSchema, RequirementsFileSchema, UseCaseSchema, EXPECTED_OUTCOME_SCHEMA,
  type Plan, type RequirementsFile,
} from "./schemas.js";
import { ASSERTION_TYPES, QUERY_KINDS } from "./vocab.js";

/**
 * Structural loading of `.cdas/requirements.json` and the plan artifact. Invalid, ambiguous or unknown input is reported
 * with a code and a JSON pointer and makes the artifact BLOCKED: nothing is used from a blocked artifact, and nothing is
 * ever interpreted permissively (an unknown assertion type, query kind or schema version is a blocking error).
 */

export type ArtifactErrorCode =
  | "MALFORMED_JSON" | "UNKNOWN_SCHEMA_VERSION" | "FILE_INVALID" | "ELEMENT_INVALID" | "UNKNOWN_ASSERTION_TYPE"
  | "UNKNOWN_QUERY_KIND" | "DUPLICATE_ID" | "NOT_BOUND" | "NOT_A_TEXT_FILE" | "PLAN_PATH_CONFLICT";

export interface ArtifactError { code: ArtifactErrorCode; pointer: string; message: string }

export interface LoadedArtifact<T> {
  path: string;
  status: "ABSENT" | "VALID" | "BLOCKED";
  file_sha256: string | null;
  /** Canonical digest of the validated content (null unless VALID). */
  content_digest: string | null;
  errors: ArtifactError[];
  value: T | null;
}

/** Binding-verified read access (the reviewed-repository reader; scope-checked and hash-verified). */
export interface ArtifactSource {
  has(path: string): boolean;
  read(path: string): string | null;
  sha256(path: string): string | null;
}

const pointer = (path: readonly PropertyKey[], prefix = ""): string => `${prefix}${path.map((p) => `/${String(p)}`).join("")}` || "/";

function zodErrors(prefix: string, e: z.ZodError, code: ArtifactErrorCode): ArtifactError[] {
  return e.issues.map((i) => ({ code, pointer: pointer(i.path, prefix), message: i.message }));
}

const byPointer = (a: ArtifactError, b: ArtifactError): number => (a.pointer < b.pointer ? -1 : a.pointer > b.pointer ? 1 : a.message < b.message ? -1 : a.message > b.message ? 1 : 0);

function fetch(src: ArtifactSource, path: string, explicit: boolean): { absent: true } | { absent: false; text: string | null; sha: string } | { error: ArtifactError } {
  if (!src.has(path)) {
    if (!explicit) return { absent: true };
    return { error: { code: "NOT_BOUND", pointer: "", message: `${path} is not a bound file in scope: it does not exist, is excluded by scope, or lies outside the repository` } };
  }
  // CHECK + CORRECT + LOG: the file was listed a moment ago but can be locked, changed or removed before it is read. A transient
  // read error is tried again (the bound source is read-only, so repeating is safe); a final failure is logged and returned as a
  // BLOCKED reason in words instead of an exception that would stop the whole review.
  let lastError: unknown;
  for (let attempt = 0; attempt < 3; attempt++) {
    try { return { absent: false, text: src.read(path), sha: src.sha256(path) ?? "" }; } catch (e) {
      lastError = e;
      if (attempt < 2) logSwallowed("load.read_corrected", new Error(`reading ${path} failed (${(e as Error).message}); trying again`), {}, "INFO");
    }
  }
  logSwallowed("load.read_failed", lastError, { path }, "ERROR");
  return { error: { code: "NOT_BOUND", pointer: "", message: `${path} could not be read (${(lastError as Error).message}). Check that the file exists, is not locked by another program, and is inside the reviewed folder.` } };
}

function blocked<T>(path: string, sha: string | null, errors: ArtifactError[]): LoadedArtifact<T> {
  return { path, status: "BLOCKED", file_sha256: sha, content_digest: null, errors: errors.sort(byPointer), value: null };
}

function parseJson(text: string): { ok: true; value: unknown } | { ok: false; message: string } {
  try { return { ok: true, value: JSON.parse(text) as unknown }; } catch (e) { logSwallowed("load.parse_json_failed", e, {}, "INFO");  return { ok: false, message: (e as Error).message }; }
}

function duplicateIdErrors(collections: [string, string, string[]][]): ArtifactError[] {
  const out: ArtifactError[] = [];
  for (const [key, field, ids] of collections) {
    const first = new Map<string, number>();
    ids.forEach((id, i) => {
      const prior = first.get(id);
      if (prior === undefined) { first.set(id, i); return; }
      out.push({ code: "DUPLICATE_ID", pointer: `/${key}/${i}/${field}`, message: `${field} '${id}' is declared more than once (first at /${key}/${prior}/${field}); CDAS will not choose between the declarations` });
    });
  }
  return out;
}

export function loadRequirements(src: ArtifactSource, path: string = REQUIREMENTS_FILE_PATH): LoadedArtifact<RequirementsFile> {
  const f = fetch(src, path, path !== REQUIREMENTS_FILE_PATH);
  if ("error" in f) return blocked(path, null, [f.error]);
  if (f.absent) return { path, status: "ABSENT", file_sha256: null, content_digest: null, errors: [], value: null };
  if (f.text === null) return blocked(path, f.sha, [{ code: "NOT_A_TEXT_FILE", pointer: "", message: `${path} is a symbolic link; links are bound by their link text and never followed` }]);
  const j = parseJson(f.text);
  if (!j.ok) return blocked(path, f.sha, [{ code: "MALFORMED_JSON", pointer: "", message: j.message }]);
  const raw = j.value;
  if (raw !== null && typeof raw === "object" && !Array.isArray(raw) && (raw as Record<string, unknown>).schema !== REQUIREMENTS_FILE_SCHEMA)
    return blocked(path, f.sha, [{ code: "UNKNOWN_SCHEMA_VERSION", pointer: "/schema", message: `expected '${REQUIREMENTS_FILE_SCHEMA}', got ${JSON.stringify((raw as Record<string, unknown>).schema ?? null)}` }]);
  const top = RequirementsFileSchema.safeParse(raw);
  if (!top.success) return blocked(path, f.sha, zodErrors("", top.error, "FILE_INVALID"));
  const errors: ArtifactError[] = [];
  const each = <S extends z.ZodType>(key: string, items: unknown[], schema: S): z.infer<S>[] => {
    const out: z.infer<S>[] = [];
    items.forEach((it, i) => {
      const r = schema.safeParse(it);
      if (r.success) out.push(r.data); else errors.push(...zodErrors(`/${key}/${i}`, r.error, "ELEMENT_INVALID"));
    });
    return out;
  };
  const requirements = each("requirements", top.data.requirements, RequirementSchema);
  const use_cases = each("use_cases", top.data.use_cases, UseCaseSchema);
  const acceptance_criteria = each("acceptance_criteria", top.data.acceptance_criteria, AcceptanceCriterionSchema);
  const links = each("links", top.data.links, LinkSchema);
  const outcomes: RequirementsFile["outcomes"] = [];
  top.data.outcomes.forEach((o, i) => {
    const base = `/outcomes/${i}`;
    if (o !== null && typeof o === "object" && !Array.isArray(o)) {
      const rec = o as Record<string, unknown>;
      if (rec.schema !== EXPECTED_OUTCOME_SCHEMA) {
        errors.push({ code: "UNKNOWN_SCHEMA_VERSION", pointer: `${base}/schema`, message: `expected '${EXPECTED_OUTCOME_SCHEMA}', got ${JSON.stringify(rec.schema ?? null)}` });
        return;
      }
      if (Array.isArray(rec.expected)) {
        let unknown = false;
        rec.expected.forEach((a: unknown, k) => {
          const t = a !== null && typeof a === "object" ? (a as Record<string, unknown>).type : undefined;
          if (typeof t !== "string" || !(ASSERTION_TYPES as readonly string[]).includes(t)) {
            unknown = true;
            errors.push({ code: "UNKNOWN_ASSERTION_TYPE", pointer: `${base}/expected/${k}/type`, message: `assertion type ${JSON.stringify(t ?? null)} is not in the closed vocabulary (${ASSERTION_TYPES.join(", ")})` });
          }
        });
        if (unknown) return;
      }
    }
    const r = ExpectedOutcomeSchema.safeParse(o);
    if (r.success) outcomes.push(r.data); else errors.push(...zodErrors(base, r.error, "ELEMENT_INVALID"));
  });
  if (errors.length > 0) return blocked(path, f.sha, errors);
  const value: RequirementsFile = { schema: REQUIREMENTS_FILE_SCHEMA, requirements_version: top.data.requirements_version, requirements, use_cases, acceptance_criteria, outcomes, links };
  return { path, status: "VALID", file_sha256: f.sha, content_digest: hashJson(value), errors: [], value };
}

export function loadPlan(src: ArtifactSource, requestedPath: string | null): LoadedArtifact<Plan> {
  const path = requestedPath ?? PLAN_FILE_PATH;
  const explicit = requestedPath !== null && requestedPath !== PLAN_FILE_PATH;
  // Two candidate plans are ambiguous; neither is chosen (never the permissive reading).
  if (explicit && src.has(PLAN_FILE_PATH))
    return blocked(path, null, [{ code: "PLAN_PATH_CONFLICT", pointer: "", message: `plan_path '${path}' was supplied but ${PLAN_FILE_PATH} is also bound: CDAS will not choose between two plan artifacts (remove one, or omit plan_path)` }]);
  const f = fetch(src, path, explicit);
  if ("error" in f) return blocked(path, null, [f.error]);
  if (f.absent) return { path, status: "ABSENT", file_sha256: null, content_digest: null, errors: [], value: null };
  if (f.text === null) return blocked(path, f.sha, [{ code: "NOT_A_TEXT_FILE", pointer: "", message: `${path} is a symbolic link; links are bound by their link text and never followed` }]);
  const j = parseJson(f.text);
  if (!j.ok) return blocked(path, f.sha, [{ code: "MALFORMED_JSON", pointer: "", message: j.message }]);
  const raw = j.value;
  if (raw !== null && typeof raw === "object" && !Array.isArray(raw) && (raw as Record<string, unknown>).schema !== PLAN_SCHEMA)
    return blocked(path, f.sha, [{ code: "UNKNOWN_SCHEMA_VERSION", pointer: "/schema", message: `expected '${PLAN_SCHEMA}', got ${JSON.stringify((raw as Record<string, unknown>).schema ?? null)}` }]);
  const errors: ArtifactError[] = [];
  // Unknown query kinds are reported by name before the structural parse, so the error says what is wrong.
  const assumptions = raw !== null && typeof raw === "object" ? (raw as Record<string, unknown>).assumptions : undefined;
  if (Array.isArray(assumptions)) {
    assumptions.forEach((a: unknown, i) => {
      const fal = a !== null && typeof a === "object" ? (a as Record<string, unknown>).falsifier : undefined;
      const kind = fal !== null && typeof fal === "object" ? (fal as Record<string, unknown>).kind : undefined;
      if (fal !== undefined && fal !== null && (typeof kind !== "string" || !(QUERY_KINDS as readonly string[]).includes(kind)))
        errors.push({ code: "UNKNOWN_QUERY_KIND", pointer: `/assumptions/${i}/falsifier/kind`, message: `query kind ${JSON.stringify(kind ?? null)} is not in the closed vocabulary (${QUERY_KINDS.join(", ")})` });
    });
  }
  if (errors.length > 0) return blocked(path, f.sha, errors);
  const r = PlanSchema.safeParse(raw);
  if (!r.success) return blocked(path, f.sha, zodErrors("", r.error, "FILE_INVALID"));
  // Ambiguous identifiers block the plan before any keyed structure (Map by task_id, change_id, ...) can silently keep one.
  // Assumption ids and planned-field declaration ids are reported by the challenge itself and are not repeated here.
  const dup = duplicateIdErrors([
    ["tasks", "task_id", r.data.tasks.map((t) => t.task_id)],
    ["tests", "test_id", r.data.tests.map((t) => t.test_id)],
    ["interface_changes", "change_id", r.data.interface_changes.map((c) => c.change_id)],
    ["planned_fields", "field_id", r.data.planned_fields.map((x) => x.field_id)],
  ]);
  if (dup.length > 0) return blocked(path, f.sha, dup);
  return { path, status: "VALID", file_sha256: f.sha, content_digest: hashJson(r.data), errors: [], value: r.data };
}
