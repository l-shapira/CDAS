import { describe, expect, it } from "vitest";
import { DEFAULT_SANDBOX, runInSandbox, validateConfig } from "../src/sandbox.js";

describe("Stage 15 image execution boundary", () => {
  it("does not accept an environment tag or a caller-created permit object", () => {
    const config = { ...DEFAULT_SANDBOX, image: `cdas-env:${"a".repeat(64)}` };
    expect(validateConfig(config)[0]).toContain("verified Stage 15 permit");
    expect(validateConfig(config, {})[0]).toContain("verified Stage 15 permit");
  });

  it("refuses a writable review workspace without a verified Stage 15 execution permit", async () => {
    const result = await runInSandbox({ config: { ...DEFAULT_SANDBOX, image: "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a" },
      workspaceDir: "C:\\ephemeral-review-snapshot", workspaceManifestSha256: "a".repeat(64), workspaceWritable: true,
      argv: ["npm", "test"], env: {}, timeoutMs: 1000, maxOutputBytes: 1024 });
    expect(result.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(result.reasons.join(" ")).toContain("verified Stage 15 execution permit");
    expect(result.evidence.workspace_access).toBe("read-only");
  });
});
