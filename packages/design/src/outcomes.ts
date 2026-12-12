import type { RequirementsFile } from "@cdas/requirements";
import type { HardGateResult } from "./schemas.js";

export interface OutcomeReconciliationResult {
  clean: boolean;
  total_outcomes: number;
  verified_outcomes: number;
  missing_outcomes: string[];
  gateResult: HardGateResult;
}

export function reconcileExpectedOutcomes(
  reqFile: RequirementsFile | null,
  observedOutcomes: Set<string> = new Set(),
  options?: { malformedError?: string | null | undefined },
): OutcomeReconciliationResult {
  // If requirements file was present but malformed, trip gate as NEEDS_SPECIFICATION
  if (options?.malformedError) {
    return {
      clean: false,
      total_outcomes: 0,
      verified_outcomes: 0,
      missing_outcomes: [],
      gateResult: {
        gate_id: "GATE_REQUIRED_OUTCOMES",
        status: "NEEDS_SPECIFICATION",
        reason: `Malformed requirements specification: ${options.malformedError}`,
        findings: [
          {
            location: null,
            message: `Requirements file is malformed and cannot be parsed: ${options.malformedError}`,
            severity: "BLOCKING",
          },
        ],
      },
    };
  }

  // Absent or empty requirements
  if (!reqFile || !reqFile.outcomes || reqFile.outcomes.length === 0) {
    return {
      clean: false,
      total_outcomes: 0,
      verified_outcomes: 0,
      missing_outcomes: [],
      gateResult: {
        gate_id: "GATE_REQUIRED_OUTCOMES",
        status: "NOT_PERFORMED",
        reason: "No expected outcomes declared; outcome verification NOT_PERFORMED",
        findings: [
          {
            location: null,
            message: "Missing expected outcomes declaration; correctness dimension is unverified",
            severity: "ADVISORY",
          },
        ],
      },
    };
  }

  const missing: string[] = [];
  let verified = 0;

  for (const outcome of reqFile.outcomes) {
    if (observedOutcomes.has(outcome.outcome_id)) {
      verified++;
    } else {
      missing.push(outcome.outcome_id);
    }
  }

  const clean = missing.length === 0 && verified > 0;

  return {
    clean,
    total_outcomes: reqFile.outcomes.length,
    verified_outcomes: verified,
    missing_outcomes: missing,
    gateResult: {
      gate_id: "GATE_REQUIRED_OUTCOMES",
      status: clean ? "PASS" : "FAIL",
      reason: clean
        ? `All ${verified} declared expected outcome(s) verified by observed test evidence`
        : `${missing.length} declared expected outcome(s) missing verification evidence`,
      findings: missing.map((id) => ({
        location: null,
        message: `Expected outcome '${id}' has no observed verification evidence`,
        severity: "BLOCKING" as const,
      })),
    },
  };
}
