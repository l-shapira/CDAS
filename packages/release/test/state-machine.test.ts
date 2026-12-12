import { describe, it, expect } from "vitest";
import {
  validateStateTransition,
  AuthorizationStateError,
  isTerminalState,
  TERMINAL_STATES,
} from "../src/state-machine.js";

describe("Stage 14 Authorization State Machine", () => {
  it("allows legal progression through full authorization lifecycle", () => {
    expect(() =>
      validateStateTransition("BLOCKED_PENDING_STAGE_14", "REQUESTED")
    ).not.toThrow();

    expect(() =>
      validateStateTransition("REQUESTED", "PRECONDITIONS_VALIDATED")
    ).not.toThrow();

    expect(() =>
      validateStateTransition("PRECONDITIONS_VALIDATED", "AWAITING_HUMAN_DECISION")
    ).not.toThrow();

    expect(() =>
      validateStateTransition("AWAITING_HUMAN_DECISION", "DECISION_SIGNED")
    ).not.toThrow();

    expect(() =>
      validateStateTransition("DECISION_SIGNED", "DECISION_VERIFIED")
    ).not.toThrow();

    expect(() =>
      validateStateTransition("DECISION_VERIFIED", "AUTHORIZED")
    ).not.toThrow();

    expect(() =>
      validateStateTransition("AUTHORIZED", "RELEASE_COMPLETED")
    ).not.toThrow();
  });

  it("prohibits illegal bypass transitions", () => {
    // Cannot jump from REQUESTED directly to AUTHORIZED
    expect(() => validateStateTransition("REQUESTED", "AUTHORIZED")).toThrow(
      AuthorizationStateError
    );

    // Cannot jump from PRECONDITIONS_VALIDATED directly to AUTHORIZED
    expect(() =>
      validateStateTransition("PRECONDITIONS_VALIDATED", "AUTHORIZED")
    ).toThrow(AuthorizationStateError);

    // Cannot jump from BLOCKED directly to AUTHORIZED
    expect(() =>
      validateStateTransition("BLOCKED_PENDING_STAGE_14", "AUTHORIZED")
    ).toThrow(AuthorizationStateError);
  });

  it("prohibits resurrection from terminal states", () => {
    for (const term of TERMINAL_STATES) {
      expect(isTerminalState(term)).toBe(true);
      // Attempt to transition to AUTHORIZED or any state from terminal
      expect(() => validateStateTransition(term, "AUTHORIZED")).toThrow(
        AuthorizationStateError
      );
      expect(() => validateStateTransition(term, "REQUESTED")).toThrow(
        AuthorizationStateError
      );
    }
  });

  it("handles transient release execution failure and allows retry", () => {
    expect(() =>
      validateStateTransition("AUTHORIZED", "RELEASE_EXECUTION_FAILED")
    ).not.toThrow();

    // Idempotent retry permitted
    expect(() =>
      validateStateTransition("RELEASE_EXECUTION_FAILED", "AUTHORIZED")
    ).not.toThrow();
  });
});
