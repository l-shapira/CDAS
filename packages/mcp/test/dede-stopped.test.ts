import { describe, expect, it, vi } from "vitest";
import { dirname, join } from "node:path";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { ENV_DEFAULTS } from "@cdas/runner";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { captureReviewStage0, contextFor, dedePolicyIdentity, documentFor, loadDede, withDedeReview } from "../src/dede.js";
import { environmentExecutionTool } from "../src/environment-execution.js";
import { withStage0 } from "../src/stage0.js";

describe("portable evidence when the host stops before execution", () => {
  it("retains newly published test evidence even when its cache sits under the process temp root", async () => {
    const root = fixtureRepo({ "notes.txt": "No build unit in this fixture" });
    const temp = testTempPath(import.meta.url, "isolated-temp");
    const storage = join(temp, "cdas-review-evidence");
    mkdirSync(storage, { recursive: true });
    vi.stubEnv("TMP", temp);
    vi.stubEnv("TEMP", temp);
    vi.stubEnv("CDAS_TEMP_DIR", temp);
    try {
      const intake = await captureReviewStage0(root, [], null, storage);
      await withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage }, async () => {
        const answer = await environmentExecutionTool("test", { root });
        const result = JSON.parse(answer.text);
        expect(result.run_manifest_error).toBeUndefined();
        expect(existsSync(result.environment_specification.final)).toBe(true);
        expect(existsSync(result.run_manifest.path)).toBe(true);
      }));
    } finally { vi.unstubAllEnvs(); }
  });
  it("retains a production-loadable environment proposal when execution approval is withheld", async () => {
    const root = fixtureRepo({
      "package.json": JSON.stringify({ name: "denied", engines: { node: ENV_DEFAULTS.node.version }, scripts: { build: "node app.js" } }),
      "package-lock.json": JSON.stringify({ name: "denied", lockfileVersion: 3, packages: { "": { name: "denied", engines: { node: ENV_DEFAULTS.node.version } } } }),
      "app.js": "throw Error('must never execute');",
    });
    const intake = await captureReviewStage0(root), storage = testTempPath(import.meta.url, "stopped-exports");
    const review = { reviewId: intake.review_id, profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage };
    await withStage0(intake, () => withDedeReview(review, async () => {
      // Ask before acquisition as well as execution, independent of the daemon's image cache.
      const response = await environmentExecutionTool("build", { root, authorize: false, runApproval: "ask_each_time", downloads: "ask_each_time" });
      const result = JSON.parse(response.text);
      expect(response.ok).toBe(false);
      expect(result.status, result.reasons?.join('; ')).toBe("AWAITING_APPROVAL");
      expect(result.commands).toEqual([]);
      expect(result.environment_specification_error).toBeUndefined();
      expect(result.environment_specification.final).toBeTruthy();
      const context = contextFor(documentFor(intake.dede!));
      const loaded = await loadDede(result.environment_specification.final, context, { reviewId: review.reviewId, storage });
      expect(loaded.bundle.document.reconciliation.observations).toEqual([]);
      expect(loaded.bundle.document.artifacts.some(a => a.role === "host-attempt-status")).toBe(true);
      const stopped = JSON.parse(readFileSync(join(dirname(result.environment_specification.final), "attempts/host-stop.json"), "utf8"));
      expect(stopped.authority).toBe("CDAS");
      expect(stopped.execution).toContain("no setup success asserted");
      expect(stopped.status).toBe(result.status);
    }));
  }, 180000);
});
