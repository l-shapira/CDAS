import { describe, expect, it } from "vitest";
import { environmentPlanTool } from "../src/environment.js";
import { fixtureRepo } from "../../store/test/helpers.js";
import { captureReviewStage0, dedePolicyIdentity, withDedeReview } from "../src/dede.js";
import { withStage0 } from "../src/stage0.js";

describe("Stage 15a MCP environment plan", () => {
  it("resolves Python from the validated Stage 0 export and returns the binding identity", async () => {
    const root = fixtureRepo({
      ".python-version": "3.12.15\n",
      "pyproject.toml": "[project]\nname = 'bound-python'\nversion = '1.0.0'\nrequires-python = '>=3.12'\n",
      "src/main.py": "print('not executed')\n",
    });
    const intake = await captureReviewStage0(root);
    const result = await withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, profile: intake.dede!, policyIdentity: dedePolicyIdentity() }, () => environmentPlanTool({ root })));
    expect(result.ok).toBe(true);
    const body = JSON.parse(result.text) as { resolution: { units: { ecosystem: string; components: { name: string; status: string; version: string | null }[] }[]; }; binding: { hash: string; files: number } };
    const python = body.resolution.units.find((u) => u.ecosystem === "python");
    expect(python?.components.find((c) => c.name === "python")).toMatchObject({ status: "RESOLVED", version: "3.12.15" });
    expect(body.binding.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(body.binding.files).toBeGreaterThan(0);
  });
});
