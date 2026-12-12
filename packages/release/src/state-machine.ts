import { AuthorizationState } from "./schemas.js";

export class AuthorizationStateError extends Error {
  constructor(
    readonly fromState: AuthorizationState,
    readonly toState: AuthorizationState,
    message: string
  ) {
    super(`IllegalStateTransition [${fromState} -> ${toState}]: ${message}`);
    this.name = "AuthorizationStateError";
  }
}

/**
 * Terminal states that cannot transition to any other state.
 * Any subsequent decision attempt requires initiating a brand new request.
 */
export const TERMINAL_STATES: ReadonlySet<AuthorizationState> = new Set([
  "REFUSED",
  "REVOKED",
  "INVALIDATED",
  "EXPIRED",
  "REPLAY_REJECTED",
  "POLICY_REJECTED",
  "AUDIT_FAILURE",
  "RELEASE_COMPLETED",
]);

/**
 * Legal state transition map: sourceState -> allowed destination states.
 */
export const LEGAL_TRANSITIONS: Record<AuthorizationState, ReadonlySet<AuthorizationState>> = {
  BLOCKED_PENDING_STAGE_14: new Set(["REQUESTED"]),
  REQUESTED: new Set(["PRECONDITIONS_VALIDATED", "POLICY_REJECTED", "INCONCLUSIVE"]),
  PRECONDITIONS_VALIDATED: new Set(["AWAITING_HUMAN_DECISION", "POLICY_REJECTED"]),
  AWAITING_HUMAN_DECISION: new Set(["DECISION_SIGNED", "REFUSED", "EXPIRED"]),
  DECISION_SIGNED: new Set(["DECISION_VERIFIED", "POLICY_REJECTED"]),
  DECISION_VERIFIED: new Set(["AUTHORIZED", "REPLAY_REJECTED", "AUDIT_FAILURE"]),
  AUTHORIZED: new Set([
    "RELEASE_COMPLETED",
    "RELEASE_EXECUTION_FAILED",
    "REVOKED",
    "INVALIDATED",
    "EXPIRED",
  ]),
  RELEASE_EXECUTION_FAILED: new Set(["AUTHORIZED", "REVOKED", "INVALIDATED"]),
  // Terminal states allow no successor transitions
  REFUSED: new Set(),
  REVOKED: new Set(),
  INVALIDATED: new Set(),
  EXPIRED: new Set(),
  REPLAY_REJECTED: new Set(),
  POLICY_REJECTED: new Set(),
  AUDIT_FAILURE: new Set(),
  INCONCLUSIVE: new Set(),
  RELEASE_COMPLETED: new Set(),
};

/**
 * Validates whether a state transition is legal and throws an AuthorizationStateError if prohibited.
 */
export function validateStateTransition(
  fromState: AuthorizationState,
  toState: AuthorizationState
): void {
  if (TERMINAL_STATES.has(fromState)) {
    throw new AuthorizationStateError(
      fromState,
      toState,
      `State ${fromState} is terminal and cannot be resurrected or transitioned`
    );
  }
  const allowed = LEGAL_TRANSITIONS[fromState];
  if (!allowed || !allowed.has(toState)) {
    throw new AuthorizationStateError(
      fromState,
      toState,
      `Transition from ${fromState} to ${toState} is strictly prohibited by authorization protocol`
    );
  }
}

/**
 * Checks if a state is terminal.
 */
export function isTerminalState(state: AuthorizationState): boolean {
  return TERMINAL_STATES.has(state);
}
