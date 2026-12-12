import {
  STATE_SCHEMA, PhaseResultSchema, HumanDecisionSchema,
  type HumanDecision, type Phase, type PhaseResult, type ReviewMode, type RunState, type Terminal,
} from "./schemas.js";

/**
 * Deterministic review state machine (doc §2.1). Pure: state in, state out.
 * Routing lives here only; a caller can never skip a mandatory phase or claim it was performed
 * without a receipt hash bound to the run's subject.
 */

export type TransitionErrorCode =
  | "TERMINAL" | "WRONG_PHASE" | "WRONG_ITERATION" | "STALE_SUBJECT" | "INVALID_INPUT"
  | "HUMAN_GATE_REQUIRED" | "NOT_AT_HUMAN_GATE" | "ILLEGAL_DECISION" | "HUMAN_AUTHORIZATION_NOT_IMPLEMENTED";

/**
 * Human authorization of gate decisions (user decision 2026-10-09; open security requirement for Stage 14).
 * No mechanism that proves a decision came from a present human exists yet. An identity string, actor name,
 * MCP request or local CLI invocation is not such proof. Until Stage 14 ships one and it is verified,
 * every decision (APPROVE, WAIVE, REJECT, REMEDIATE) is refused and the run stays at HUMAN_GATE.
 */
export const HUMAN_AUTHORIZATION_STATUS = "NOT_IMPLEMENTED" as const;
export const HUMAN_AUTHORIZATION_REFUSAL =
  "gate decisions are refused until the Stage 14 human-authorization mechanism is implemented and verified; " +
  "an identity string is not proof of human presence; the gate remains blocked";

export class TransitionError extends Error {
  constructor(readonly code: TransitionErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "TransitionError";
  }
}

export type Directive =
  | { kind: "RUN_PHASE"; run_id: string; phase: Exclude<Phase, "HUMAN_GATE">; iteration: number; mode: ReviewMode }
  | { kind: "AWAIT_HUMAN_DECISION"; run_id: string; open_findings: number; escalations: string[]; human_authorization: typeof HUMAN_AUTHORIZATION_STATUS }
  | { kind: "TERMINAL"; run_id: string; outcome: Terminal; reason: string };

/** Linear successor for phases whose routing does not depend on results. */
const NEXT: Partial<Record<Phase, Phase>> = {
  DISCOVER: "BASELINE", BASELINE: "DETERMINISTIC", DETERMINISTIC: "ADVERSARIAL",
  ADVERSARIAL: "REPAIR", REPAIR: "RETEST",
};

export function initialState(a: {
  run_id: string; mode: ReviewMode; subject_hash: string; binding_hash: string; max_iterations: number;
}): RunState {
  if (!Number.isInteger(a.max_iterations) || a.max_iterations < 1) throw new TransitionError("INVALID_INPUT", "max_iterations must be >= 1");
  return {
    schema: STATE_SCHEMA, run_id: a.run_id, mode: a.mode, subject_hash: a.subject_hash, binding_hash: a.binding_hash,
    max_iterations: a.max_iterations, iteration: 1, phase: "DISCOVER", terminal: null, terminal_reason: null,
    open_findings: 0, escalations: [], history: [],
  };
}

export function nextDirective(s: RunState): Directive {
  if (s.terminal) return { kind: "TERMINAL", run_id: s.run_id, outcome: s.terminal, reason: s.terminal_reason ?? "" };
  if (s.phase === "HUMAN_GATE") return { kind: "AWAIT_HUMAN_DECISION", run_id: s.run_id, open_findings: s.open_findings, escalations: [...s.escalations], human_authorization: HUMAN_AUTHORIZATION_STATUS };
  if (!s.phase) throw new TransitionError("INVALID_INPUT", "non-terminal state without phase");
  return { kind: "RUN_PHASE", run_id: s.run_id, phase: s.phase, iteration: s.iteration, mode: s.mode };
}

function assertLive(s: RunState): void {
  if (s.terminal) throw new TransitionError("TERMINAL", `run ${s.run_id} is terminal (${s.terminal})`);
}

function terminate(s: RunState, t: Terminal, reason: string): RunState {
  return { ...s, phase: null, terminal: t, terminal_reason: reason };
}

export function applyPhaseResult(s: RunState, input: PhaseResult): RunState {
  assertLive(s);
  const parsed = PhaseResultSchema.safeParse(input);
  if (!parsed.success) throw new TransitionError("INVALID_INPUT", parsed.error.message);
  const r = parsed.data;
  if (s.phase === "HUMAN_GATE") throw new TransitionError("HUMAN_GATE_REQUIRED", "HUMAN_GATE is completed only by a human decision");
  if (r.phase !== s.phase) throw new TransitionError("WRONG_PHASE", `expected ${s.phase}, got ${r.phase}`);
  if (r.iteration !== s.iteration) throw new TransitionError("WRONG_ITERATION", `expected ${s.iteration}, got ${r.iteration}`);
  if (r.subject_hash !== s.subject_hash) throw new TransitionError("STALE_SUBJECT", "result is bound to a different subject than the run");

  const base: RunState = {
    ...s, open_findings: r.open_findings,
    history: [...s.history, { phase: r.phase, iteration: r.iteration, status: r.status, receipt_hash: r.receipt_hash }],
  };
  if (r.status === "ERROR") return terminate(base, "INCOMPLETE", `${r.phase} errored: ${r.reason}`);
  if (r.status === "INSUFFICIENT") return terminate(base, "INCOMPLETE", `${r.phase} insufficient: ${r.reason}`);

  switch (r.phase) {
    case "RETEST":
      if (r.open_findings === 0) return { ...base, phase: "COVERAGE" };
      if (s.iteration < s.max_iterations) return { ...base, phase: "REPAIR", iteration: s.iteration + 1 };
      // Never silent: escalate to the human gate with the open findings explicitly flagged.
      return {
        ...base, phase: "COVERAGE",
        escalations: [...s.escalations, `REPAIR_BUDGET_EXHAUSTED: ${r.open_findings} open finding(s) after ${s.max_iterations} iteration(s)`],
      };
    case "COVERAGE":
      return { ...base, phase: "HUMAN_GATE" };
    default: {
      const next = NEXT[r.phase];
      if (!next) throw new TransitionError("WRONG_PHASE", `no successor for ${r.phase}`);
      return { ...base, phase: next };
    }
  }
}

/**
 * Legality of a decision against a gate state, without producing any state (doc §54.4: a decision authorizes,
 * it never changes results; WAIVED never becomes PASS). Kept and tested for the Stage 14 mechanism.
 */
export function checkDecisionLegality(s: RunState, input: HumanDecision): void {
  assertLive(s);
  const parsed = HumanDecisionSchema.safeParse(input);
  if (!parsed.success) throw new TransitionError("INVALID_INPUT", parsed.error.message);
  const d = parsed.data;
  if (s.phase !== "HUMAN_GATE") throw new TransitionError("NOT_AT_HUMAN_GATE", `run is at ${s.phase}`);
  if (d.review_id !== s.run_id) throw new TransitionError("INVALID_INPUT", "decision is for a different review");
  if (d.subject_hash !== s.subject_hash) throw new TransitionError("STALE_SUBJECT", "decision is bound to a different subject");
  if (d.findings_considered.length !== s.open_findings)
    throw new TransitionError("ILLEGAL_DECISION", `decision considers ${d.findings_considered.length} finding(s); run has ${s.open_findings} open`);
  if (d.decision === "APPROVE" && s.open_findings > 0) throw new TransitionError("ILLEGAL_DECISION", "cannot APPROVE with open findings; WAIVE or REMEDIATE");
  if (d.decision === "WAIVE" && s.open_findings === 0) throw new TransitionError("ILLEGAL_DECISION", "nothing to waive; use APPROVE");
  if (d.decision === "REMEDIATE" && s.iteration >= s.max_iterations) throw new TransitionError("ILLEGAL_DECISION", "repair budget exhausted; REJECT or WAIVE");
}

/**
 * Fails closed: refuses every decision, whatever it contains, before looking at it. No parameter, field or flag
 * unlocks it. The state-producing transitions (PASS / WAIVED / FAIL / back to REPAIR) return only with a verified
 * Stage 14 human-authorization mechanism; the previous implementation is in git history at 7e3c59a.
 */
export function applyHumanDecision(state: RunState, decision: unknown): never {
  void state;
  void decision;
  throw new TransitionError("HUMAN_AUTHORIZATION_NOT_IMPLEMENTED", HUMAN_AUTHORIZATION_REFUSAL);
}
