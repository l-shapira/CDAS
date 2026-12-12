import { z } from "zod";
import { REVIEW_MODES } from "@cdas/store";

/**
 * CDAS sensor model (doc §3–4, §33, §48.4; Stage 3 capability comparison rows 1–6).
 * Interface concepts adapted from AWS AI-DLC's sensor manifest (id/kind/command/matches/timeout);
 * the status set, evidence and blocking semantics are CDAS's own six-point sensor contract.
 */

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const Id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/).max(200);

/** Sensor contract item 2: every run ends in exactly one of these. */
export const SENSOR_STATUSES = ["PASS", "FAIL", "NOT_APPLICABLE", "NOT_PERFORMED", "INCONCLUSIVE"] as const;
export const SensorStatusSchema = z.enum(SENSOR_STATUSES);
export type SensorStatus = z.infer<typeof SensorStatusSchema>;

/** Characters that make a path argument a pattern instead of a concrete path. */
export const PATTERN_CHARS = /[*?[\]{}!]/;
const ConcretePath = z.string().min(1).refine((p) => !PATTERN_CHARS.test(p) && !p.startsWith("/") && !p.includes("\\") && !/^[A-Za-z]:/.test(p),
  "must be a concrete, root-relative posix path (no glob characters)");

export const SENSOR_MANIFEST_SCHEMA = "cdas.sensor_manifest.v1";
export const SensorManifestSchema = z.object({
  schema: z.literal(SENSOR_MANIFEST_SCHEMA),
  sensor_id: Id,
  version: z.string().min(1),
  /** doc §54: only deterministic sensors exist. Anything else is rejected at parse time. */
  kind: z.literal("deterministic"),
  description: z.string().min(1),
  /** CDAS-owned rule ids whose status this sensor establishes. */
  rule_ids: z.array(Id).min(1),
  evidence_kind: z.literal("static"),
  /** Resolved only from the reviewed repo's own `node_modules/<package>`; never from PATH or a global install. */
  tool: z.object({ package: z.string().min(1), bin: z.string().min(1) }),
  applies_to: z.object({ include: z.array(z.string().min(1)).min(1), exclude: z.array(z.string().min(1)) }),
  /** Candidate configuration files in priority order; the first one present in the bound subject is used. */
  config: z.object({ any_of: z.array(ConcretePath).min(1) }),
  /** Review modes in which the sensor may execute (it runs code installed in the reviewed repo). */
  allowed_modes: z.array(z.enum(REVIEW_MODES)).min(1),
  /** Contract item 4: a required sensor that cannot run blocks a clean review. */
  required: z.boolean(),
  timeout_ms: z.number().int().positive().max(3_600_000),
  max_output_bytes: z.number().int().positive(),
  /** Which diagnostics count as violations. Everything else is still recorded as an observation. */
  fail_on: z.enum(["warning", "error"]),
});
export type SensorManifest = z.infer<typeof SensorManifestSchema>;

/**
 * A CDAS-owned analyzer that runs inside the CDAS process (pyinstalls.txt §1). It executes no reviewed-repo code, has no
 * tool package, configuration file, command, PID or exit code, and is NOT a sandbox: it gains no trust from running in
 * CDAS (an IN_PROCESS result is never admissible as PASS, user decision 2026-10-21). `execution.analyzer` names an analyzer that
 * CDAS code pairs with the manifest at registry construction; configuration can only name it, never supply one.
 */
export const InProcessSensorManifestSchema = z.strictObject({
  schema: z.literal(SENSOR_MANIFEST_SCHEMA),
  sensor_id: Id,
  version: z.string().min(1),
  kind: z.literal("deterministic"),
  description: z.string().min(1),
  rule_ids: z.array(Id).min(1),
  evidence_kind: z.literal("static"),
  execution: z.strictObject({ kind: z.literal("IN_PROCESS"), analyzer: Id }),
  /** Candidate files; the analyzer selects its units from these (it may classify by content). */
  applies_to: z.object({ include: z.array(z.string().min(1)).min(1), exclude: z.array(z.string().min(1)) }),
  allowed_modes: z.array(z.enum(REVIEW_MODES)).min(1),
  required: z.boolean(),
  fail_on: z.enum(["warning", "error"]),
});
export type InProcessSensorManifest = z.infer<typeof InProcessSensorManifestSchema>;
export type AnySensorManifest = SensorManifest | InProcessSensorManifest;

export const ObservationSchema = z.object({
  /** Underlying tool rule/code, e.g. `no-unused-vars` or `TS2322`. */
  rule: z.string().min(1),
  severity: z.enum(["error", "warning", "suppressed"]),
  message: z.string(),
  location: z.object({ path: z.string().min(1), line: z.number().int().positive().nullable(), column: z.number().int().positive().nullable() }).nullable(),
  /**
   * In-process sensors only (pyinstalls.txt §1.B): where the observation came from. Always a raw observation; becoming
   * verified evidence requires the finding model's own evidence and transition, never this record.
   */
  provenance: z.strictObject({
    sensor_id: Id,
    sensor_version: z.string().min(1),
    analyzer_id: Id,
    analyzer_version: z.string().min(1),
    /** sha256 of the exact bytes analyzed (verified against the bound subject before analysis). */
    source_sha256: Sha256,
    /** CDAS rule this observation is evidence for (one of the manifest's rule_ids). */
    cdas_rule_id: Id,
    /** Analyzer status for the unit the observation came from, e.g. PARSED or PARSED_WITH_ERRORS. */
    unit_status: z.string().min(1),
    /** What the observation rests on, e.g. `SYNTAX_STRUCTURE IMPORT_ALIAS p.loads -> pickle.loads`. */
    basis: z.string().min(1),
    verification: z.literal("RAW_OBSERVATION"),
  }).optional(),
});
export type Observation = z.infer<typeof ObservationSchema>;

export const InvocationSchema = z.object({
  /** Root-relative argv; `node` stands for the bound node runtime. */
  argv: z.array(z.string()),
  timeout_ms: z.number().int().positive(),
  outcome: z.enum(["EXITED", "SIGNALED", "TIMEOUT", "OUTPUT_LIMIT", "SPAWN_ERROR"]),
  exit_code: z.number().int().nullable(),
  signal: z.string().nullable(),
  stdout_sha256: Sha256,
  stdout_bytes: z.number().int().nonnegative(),
  stderr_sha256: Sha256,
  stderr_bytes: z.number().int().nonnegative(),
  /** Process-tree cleanup (pids are not recorded: not reproducible). */
  containment: z.object({
    method: z.enum(["win32-tree", "posix-group"]), trigger: z.enum(["EXIT", "TIMEOUT", "OUTPUT_LIMIT"]),
    descendants: z.number().int().nonnegative(), verified: z.boolean(),
  }).nullable(),
});
export type Invocation = z.infer<typeof InvocationSchema>;

export const SENSOR_RESULT_SCHEMA = "cdas.sensor_result.v1";
/** Contract item 3: rule id, source state, tool/version, configuration, execution result, locations. */
export const SensorResultSchema = z.object({
  schema: z.literal(SENSOR_RESULT_SCHEMA),
  sensor_id: Id,
  manifest_sha256: Sha256,
  rule_ids: z.array(Id).min(1),
  status: SensorStatusSchema,
  /** Never empty: every status, including PASS, states why. */
  reasons: z.array(z.string().min(1)).min(1),
  required: z.boolean(),
  mode: z.enum(REVIEW_MODES),
  subject_hash: Sha256,
  /** Contract item 5: dependency hashes (see @cdas/store freshness) this result was computed from. */
  deps: z.record(z.string(), Sha256),
  tool: z.object({
    package: z.string(), version: z.string(), bin: z.string(), package_json_sha256: Sha256, runtime: z.string(),
  }).nullable(),
  configuration: z.object({ path: z.string(), sha256: Sha256 }).nullable(),
  targets: z.array(z.string()),
  invocations: z.array(InvocationSchema),
  observations: z.array(ObservationSchema),
  /**
   * NOT_EXECUTED: no tool process ran. NONE: a tool ran without a sandbox (inadmissible at the gate).
   * SANDBOX_DOCKER: every invocation ran inside the verified Docker sandbox described by `sandbox` (Stage 8a).
   * IN_PROCESS: a CDAS-owned analyzer ran inside CDAS, described by `in_process` (no process, not a sandbox).
   */
  containment: z.enum(["NOT_EXECUTED", "NONE", "SANDBOX_DOCKER", "IN_PROCESS"]),
  /** Present exactly when containment is IN_PROCESS. No command, PID, exit code or transcript exists, so none is recorded. */
  in_process: z.strictObject({
    analyzer_id: Id,
    analyzer_version: z.string().min(1),
    /** Pinned components the analyzer used (e.g. grammar name/version/sha256), sorted by key. */
    identity: z.record(z.string(), z.string()),
    outcome: z.enum(["COMPLETED", "THREW", "CANCELLED"]),
    /** Every input the analyzer read, with the digest verified against the bound subject before use. */
    inputs: z.array(z.strictObject({ path: z.string().min(1), sha256: Sha256 })),
  }).optional(),
  /** Present exactly when containment is SANDBOX_DOCKER: what actually bounded the run (no durations, no container names). */
  sandbox: z.object({
    backend: z.literal("docker"),
    image: z.string().regex(/@sha256:[0-9a-f]{64}$/),
    config_sha256: Sha256,
    workspace_manifest_sha256: Sha256,
    network: z.literal("none"),
    user: z.string(),
    limits: z.object({ memory_mb: z.number(), cpus: z.number(), pids: z.number(), tmpfs_mb: z.number() }),
    probe: z.array(z.object({ name: z.string(), ok: z.boolean(), detail: z.string() })),
    invocations: z.number().int().nonnegative(),
    cleanup_verified: z.boolean(),
  }).optional(),
});
export type SensorResult = z.infer<typeof SensorResultSchema>;
