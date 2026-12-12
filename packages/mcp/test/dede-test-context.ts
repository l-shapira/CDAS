import { mkdirSync } from "node:fs";
import { captureReviewStage0, dedePolicyIdentity, withDedeReview } from "../src/dede.js";
import { withStage0 } from "../src/stage0.js";
import { testTempPath } from "../../store/test/helpers.js";

const storage = testTempPath(import.meta.url, "stage0-export-context");
mkdirSync(storage, { recursive: true });

/** Run a direct planner test under the same validated export context the MCP wrapper provides. */
export async function withReviewExport<T>(root: string, fn: () => T | Promise<T>, deny: string[] = []): Promise<T> {
  const intake = await captureReviewStage0(root, deny, null, storage);
  if (!intake.dede) throw new Error("Test Stage 0 failed to produce the DEDE export");
  return withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage }, fn));
}
