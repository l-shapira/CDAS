import { existsSync, mkdirSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import {
  canonicalJson, enforceLimit, enforceValueLimits, hashJson, isCodebaseEntry, resolveLimits, sha256Hex, type Clock, type Limits, logSwallowed, readJsonBounded } from "@cdas/core";
import { AuditLog } from "./audit.js";
import { readVerified, writeVerified } from "./artifacts.js";
import { bindingHash, toolchainHash } from "./binding.js";
import { evaluateFreshness, snapshotDeps, type FreshnessReport } from "./freshness.js";
import {
  applyHumanDecision, applyPhaseResult, initialState, nextDirective, TransitionError, type Directive,
} from "./machine.js";
import { checkAccess, normalizeInRoot, type ScopeDecision } from "./scope.js";
import {
  HumanDecisionSchema, parseCurrentBinding, PhaseResultSchema, RECEIPT_SCHEMA, ReceiptSchema, RunStateSchema, SourceBindingSchema,
  StoredBindingSchema, SUPPORTED_BINDING_SCHEMAS, UnsupportedSchemaError,
  ReviewModeSchema, type EvidenceRef, type HumanDecision, type Phase, type Receipt, type ReviewMode, type RunState,
  type SourceBinding, type StoredBinding,
} from "./schemas.js";

/**
 * File-based run store + review controller (doc §2, §5–7, §48.1, §48.14–15, §54.4).
 *
 * <store>/index.json                      projection: run ids → subject
 * <store>/runs/<id>/binding.json           bound subject (immutable)
 * <store>/runs/<id>/audit.jsonl            authoritative, hash-chained, append-only
 * <store>/runs/<id>/state.json             projection of the audit log, verified against replay on every load
 * <store>/runs/<id>/receipts/*.json        one immutable receipt per completed phase
 * <store>/runs/<id>/decisions/*.json       immutable human decisions
 * <store>/runs/<id>/evidence/              evidence files referenced by receipts
 *
 * Single-writer: concurrent writers to one store are not supported.
 */

const IndexSchema = z.object({
  schema: z.literal("cdas.run_index.v1"),
  runs: z.array(z.object({ run_id: z.string(), subject_hash: z.string() })),
});

const RunCreatedSchema = z.object({ state: RunStateSchema, review_root: z.string(), binding_hash: z.string() });

export class StoreIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StoreIntegrityError";
  }
}

export interface CompletePhaseInput {
  phase: Exclude<Phase, "HUMAN_GATE">;
  iteration: number;
  status: "COMPLETED" | "INSUFFICIENT" | "ERROR";
  open_findings: number;
  reason: string;
  started: string;
  evidence: EvidenceRef[];
  /** Extra dependency keys (see freshness.dependencyKeys). Default when nothing is declared: whole subject. */
  deps?: string[];
  /** Freshly recomputed binding of the source as it is now. */
  current: SourceBinding;
}

export class RunStore {
  readonly limits: Limits;

  constructor(readonly root: string, private readonly clock: Clock, limits: Partial<Limits> = {}) {
    this.limits = resolveLimits(limits);
    mkdirSync(join(root, "runs"), { recursive: true });
  }

  private runDir(id: string): string {
    if (!/^R-\d{6}$/.test(id)) throw new StoreIntegrityError(`invalid run id '${id}'`);
    const d = join(this.root, "runs", id);
    if (!existsSync(d)) throw new StoreIntegrityError(`unknown run ${id}`);
    return d;
  }

  private audit(id: string): AuditLog {
    return new AuditLog(join(this.runDir(id), "audit.jsonl"), this.clock, this.limits);
  }

  evidenceDir(id: string): string {
    return join(this.runDir(id), "evidence");
  }

  private index(): z.infer<typeof IndexSchema> {
    const p = join(this.root, "index.json");
    return existsSync(p) ? readVerified(p, IndexSchema, { maxBytes: this.limits.maxArtifactBytes }).value : { schema: "cdas.run_index.v1", runs: [] };
  }

  listRuns(): z.infer<typeof IndexSchema>["runs"] {
    return this.index().runs;
  }

  createRun(a: { binding: SourceBinding; reviewRoot: string; mode: ReviewMode; maxIterations?: number }): { run_id: string; directive: Directive } {
    const binding = parseCurrentBinding(a.binding, "createRun");
    const excluded = [...binding.files, ...binding.changed_files].filter((p) => !isCodebaseEntry(a.reviewRoot, typeof p === "string" ? p : p.path));
    if (excluded.length > 0) throw new StoreIntegrityError(`binding contains ${excluded.length} path(s) outside the accepted codebase file-type allowlist`);
    const mode = ReviewModeSchema.parse(a.mode);
    if (canonicalJson(binding.limits) !== canonicalJson(this.limits))
      throw new StoreIntegrityError("binding was computed under different limits than this store enforces");
    const maxIterations = a.maxIterations ?? 3;
    enforceLimit(this.limits, "maxIterations", maxIterations, "createRun maxIterations");
    const idx = this.index();
    enforceLimit(this.limits, "maxRuns", idx.runs.length + 1, "createRun run count");
    const run_id = `R-${String(idx.runs.length + 1).padStart(6, "0")}`;
    const dir = join(this.root, "runs", run_id);
    if (existsSync(dir)) throw new StoreIntegrityError(`run dir ${run_id} exists but is not indexed`);
    mkdirSync(join(dir, "evidence"), { recursive: true });

    const binding_hash = bindingHash(binding);
    writeVerified(join(dir, "binding.json"), binding, SourceBindingSchema, {
      immutable: true, crossCheck: (b) => (bindingHash(b) === binding_hash ? null : "binding hash mismatch"),
    });
    const state = initialState({
      run_id, mode, subject_hash: binding.subject_hash, binding_hash, max_iterations: maxIterations,
    });
    new AuditLog(join(dir, "audit.jsonl"), this.clock, this.limits).append("RUN_CREATED", { state, review_root: a.reviewRoot, binding_hash });
    writeVerified(join(dir, "state.json"), state, RunStateSchema);
    writeVerified(join(this.root, "index.json"),
      { schema: "cdas.run_index.v1" as const, runs: [...idx.runs, { run_id, subject_hash: binding.subject_hash }] }, IndexSchema);
    return { run_id, directive: nextDirective(state) };
  }

  /**
   * The bound subject as persisted. v1 and v2 are both readable and each keeps its own shape (a v1 binding is returned as
   * v1, never converted); any other schema string is an explicit UnsupportedSchemaError, not a generic parse failure.
   */
  binding(id: string): StoredBinding {
    const p = join(this.runDir(id), "binding.json");
    let found: string | null = null;
    try {
      const raw: unknown = readJsonBounded(p);
      if (typeof raw === "object" && raw !== null && typeof (raw as { schema?: unknown }).schema === "string") found = (raw as { schema: string }).schema;
    } catch (e) { logSwallowed("store.binding_failed", e, {}, "INFO"); /* unreadable or not JSON: readVerified reports the precise artifact failure below */ }
    if (found !== null && !(SUPPORTED_BINDING_SCHEMAS as readonly string[]).includes(found))
      throw new UnsupportedSchemaError("binding", found, SUPPORTED_BINDING_SCHEMAS, false, `of run ${id}`);
    return readVerified(p, StoredBindingSchema, { maxBytes: this.limits.maxArtifactBytes }).value;
  }

  private created(id: string): z.infer<typeof RunCreatedSchema> {
    const first = this.audit(id).entries()[0];
    if (!first || first.kind !== "RUN_CREATED") throw new StoreIntegrityError(`${id}: audit log has no RUN_CREATED`);
    return RunCreatedSchema.parse(first.data);
  }

  /** Rebuild state from the audit log and verify the state.json projection matches it. */
  state(id: string): RunState {
    const entries = this.audit(id).entries();
    let s: RunState | null = null;
    for (const e of entries) {
      if (e.kind === "RUN_CREATED") s = RunCreatedSchema.parse(e.data).state;
      else if (e.kind === "PHASE_COMPLETED") s = applyPhaseResult(s!, PhaseResultSchema.parse((e.data as { result: unknown }).result));
      // No decision can be authorized yet (Stage 14), so a decision in the log is unauthorized: fail closed, never replay it.
      else if (e.kind === "HUMAN_DECISION")
        throw new StoreIntegrityError(`${id}: audit log contains a HUMAN_DECISION but human authorization is not implemented; refusing to replay it`);
    }
    if (!s) throw new StoreIntegrityError(`${id}: empty audit log`);
    const projected = readVerified(join(this.runDir(id), "state.json"), RunStateSchema).value;
    if (canonicalJson(projected) !== canonicalJson(s)) throw new StoreIntegrityError(`${id}: state.json diverges from audit replay`);
    return s;
  }

  directive(id: string): Directive {
    return nextDirective(this.state(id));
  }

  /** Every refusal (incl. LIMIT_EXCEEDED) is audited and rethrown: nothing fails silently. */
  private guarded<T>(id: string, op: string, f: () => T): T {
    try {
      return f();
    } catch (e) {
      const err = e as Error & { code?: string };
      try {
        this.audit(id).append("REJECTED", { op, code: err.code ?? err.name, message: err.message });
      } catch (auditErr) {
        // The refusal could not be recorded (e.g. audit log itself at its limit): surface both, loudly.
        throw new AggregateError([e, auditErr], `${err.message} [and audit record failed: ${(auditErr as Error).message}]`);
      }
      throw e;
    }
  }

  completePhase(id: string, input: CompletePhaseInput): { receipt: Receipt; receipt_hash: string; directive: Directive } {
    const s = this.state(id);
    return this.guarded(id, `completePhase:${input.phase}`, () => {
      enforceValueLimits(this.limits, { ...input, current: null }, "completePhase input"); // binding limits enforced at computeBinding
      enforceLimit(this.limits, "maxOpenFindings", input.open_findings, "completePhase open_findings");
      enforceLimit(this.limits, "maxEvidenceItems", input.evidence.length, "completePhase evidence");
      this.audit(id).assertCapacity(1, "completePhase audit capacity"); // before the immutable receipt is written
      const bound = this.binding(id);
      const current = parseCurrentBinding(input.current, "completePhase current");
      if (bindingHash(current) !== s.binding_hash) {
        const why = current.subject_hash !== s.subject_hash ? "source changed"
          : bound.schema !== current.schema ? `binding schema version changed (${bound.schema} -> ${current.schema}; a run is never upgraded)`
            : "rule set/policy/tools/env/scope changed";
        throw new TransitionError("STALE_SUBJECT", `${why} since run ${id} was bound; start a new run (re-review)`);
      }
      const evDir = this.evidenceDir(id);
      const deps: Record<string, string> = {};
      for (const ev of input.evidence) {
        const rel = normalizeInRoot(evDir, ev.path);
        if (rel === null || rel === "") throw new TransitionError("INVALID_INPUT", `evidence path '${ev.path}' escapes evidence dir`);
        const abs = join(evDir, rel);
        if (!existsSync(abs)) throw new TransitionError("INVALID_INPUT", `evidence ${rel} missing`);
        enforceLimit(this.limits, "maxEvidenceFileBytes", statSync(abs).size, `evidence ${rel}`);
        const actual = sha256Hex(readFileSync(abs));
        if (actual !== ev.sha256) throw new TransitionError("INVALID_INPUT", `evidence ${rel} hash ${actual} != declared ${ev.sha256}`);
        const fr = evaluateFreshness([{ id: rel, deps: ev.deps }], current);
        if (fr.status !== "VALID") throw new TransitionError("STALE_SUBJECT", `evidence ${rel} is stale: ${fr.items[0]!.reasons.join(", ")}`);
        Object.assign(deps, ev.deps);
      }
      const declared = input.deps ?? (input.evidence.length === 0 ? ["subject"] : []);
      Object.assign(deps, snapshotDeps(current, declared));
      if (Object.keys(deps).length === 0) throw new TransitionError("INVALID_INPUT", "receipt would have no freshness dependencies");

      const seq = s.history.length + 1;
      const receipt: Receipt = {
        schema: RECEIPT_SCHEMA,
        receipt_id: `${id}-${String(seq).padStart(3, "0")}-${input.phase}-i${input.iteration}`,
        review_id: id, phase: input.phase, iteration: input.iteration, mode: s.mode,
        asset_hash: s.subject_hash, binding_hash: s.binding_hash,
        rule_set_hash: bound.components.rule_set, toolchain_hash: toolchainHash(bound),
        started: input.started, completed: this.clock.nowIso(), scope: bound.scope,
        status: input.status, open_findings: input.open_findings, reason: input.reason,
        evidence: [...input.evidence].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)), deps,
      };
      const receipt_hash = hashJson(ReceiptSchema.parse(receipt));
      const result = {
        phase: input.phase, iteration: input.iteration, status: input.status, open_findings: input.open_findings,
        subject_hash: current.subject_hash, receipt_hash, reason: input.reason,
      };
      const next = applyPhaseResult(s, result); // throws before anything is written if illegal
      const file = join(this.runDir(id), "receipts", `${receipt.receipt_id}.json`);
      writeVerified(file, receipt, ReceiptSchema, {
        immutable: true, crossCheck: (r) => (hashJson(r) === receipt_hash ? null : "receipt hash mismatch"),
      });
      this.audit(id).append("PHASE_COMPLETED", { result, receipt: `receipts/${receipt.receipt_id}.json` });
      writeVerified(join(this.runDir(id), "state.json"), next, RunStateSchema);
      return { receipt, receipt_hash, directive: nextDirective(next) };
    });
  }

  /**
   * Fails closed until Stage 14 (user decision 2026-10-09): every decision is refused with
   * HUMAN_AUTHORIZATION_NOT_IMPLEMENTED before its content is read. Nothing is written except the audited
   * refusal (a REJECTED entry with code and message only; the decision itself is never persisted).
   * No identity string, field or flag bypasses this. The run stays at HUMAN_GATE.
   */
  decide(id: string, decision: unknown): never {
    const s = this.state(id); // integrity check of the run being addressed
    return this.guarded(id, "decide", () => applyHumanDecision(s, decision));
  }

  /** Immutable decision records already on disk (read-only; MCP may expose this). */
  decisions(id: string): HumanDecision[] {
    this.state(id);
    const dir = join(this.runDir(id), "decisions");
    if (!existsSync(dir)) return [];
    return readdirSync(dir).filter((f) => f.endsWith(".json")).sort()
      .map((f) => readVerified(join(dir, f), HumanDecisionSchema, { maxBytes: this.limits.maxArtifactBytes }).value);
  }

  /** Deterministic ALLOW/DENY for a file/tool access, recorded in the audit log either way. */
  checkAccess(id: string, target: string, tool: string): ScopeDecision {
    return this.guarded(id, "checkAccess", () => {
      const d = checkAccess(this.created(id).review_root, this.binding(id).scope, target, tool, this.limits);
      this.audit(id).append("SCOPE_DECISION", d);
      return d;
    });
  }

  receipts(id: string): { receipt: Receipt; receipt_hash: string }[] {
    const dir = join(this.runDir(id), "receipts");
    if (!existsSync(dir)) return [];
    return readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => {
      const { value } = readVerified(join(dir, f), ReceiptSchema, { maxBytes: this.limits.maxArtifactBytes });
      return { receipt: value, receipt_hash: hashJson(value) };
    });
  }

  /** doc §48.14: which of this run's receipts are still valid for the source as it is now. */
  freshness(id: string, current: SourceBinding): FreshnessReport {
    const report = evaluateFreshness(this.receipts(id).map(({ receipt }) => ({ id: receipt.receipt_id, deps: receipt.deps })), current);
    const bound = this.binding(id);
    if (bound.schema === current.schema) return report;
    // Evidence from a run bound under another binding version is never reported fresh against this one (fail closed):
    // the per-dependency hashes may be equal, but the run cannot be completed against this binding and must be redone.
    const why = `binding schema version changed (${bound.schema} -> ${current.schema}); the run must be restarted`;
    return {
      status: "STALE",
      items: report.items.map((i) => ({ id: i.id, status: "STALE" as const, reasons: [...i.reasons, why] })),
      stale: report.items.map((i) => i.id),
    };
  }
}
