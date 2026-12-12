import { z } from "zod";

/** Evidence outcomes shared by analysis stages. These describe evidence, not readiness or human authorization. */
export const EVIDENCE_OUTCOMES = ["PASS", "FAIL", "INCONCLUSIVE", "NOT_TESTED", "NOT_APPLICABLE", "ERROR"] as const;
export const EvidenceOutcomeSchema = z.enum(EVIDENCE_OUTCOMES);
export type EvidenceOutcome = z.infer<typeof EvidenceOutcomeSchema>;

/** Explicit adapter for older producers; absence or an unknown value never becomes PASS. */
export function parseEvidenceOutcome(value: unknown): EvidenceOutcome | null {
  if (value === "NOT_PERFORMED" || value === "SKIPPED") return "NOT_TESTED";
  const parsed = EvidenceOutcomeSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}
