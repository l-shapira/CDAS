import type { HardGateResult } from "./schemas.js";

export function evaluateDesignHardGates(results: HardGateResult[]): {
  clean: boolean;
  overallStatus: "PASS" | "FAIL" | "INCONCLUSIVE" | "NEEDS_SPECIFICATION";
  results: HardGateResult[];
} {
  const hasFailures = results.some((r) => r.status === "FAIL");
  const hasInconclusive = results.some((r) => r.status === "INCONCLUSIVE");
  const hasNeedsSpec = results.some((r) => r.status === "NEEDS_SPECIFICATION");
  const hasNotPerformed = results.some((r) => r.status === "NOT_PERFORMED");

  // Every gate must pass; missing evidence or unperformed gates never pass silently
  const clean =
    results.length > 0 &&
    results.every((r) => r.status === "PASS" || r.status === "NOT_APPLICABLE" || r.status === "WAIVED");

  const overallStatus = hasFailures
    ? "FAIL"
    : hasInconclusive
      ? "INCONCLUSIVE"
      : hasNeedsSpec || hasNotPerformed
        ? "NEEDS_SPECIFICATION"
        : clean
          ? "PASS"
          : "FAIL";

  return {
    clean,
    overallStatus,
    results,
  };
}
