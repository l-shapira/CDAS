import { afterEach, describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { GATE_TOOLS, runGateSelfCheck } from "../src/gate-selfcheck.js";
import type { SweepRegistration } from "../src/test-sweep.js";

describe("Stage 14 tool self-check isolation", () => {
  let tempRoot: string | undefined;

  afterEach(() => {
    if (tempRoot) rmSync(tempRoot, { recursive: true, force: true });
    tempRoot = undefined;
  });

  it("does not use reviewed repository files as self-check candidate inputs", async () => {
    tempRoot = mkdtempSync(join(tmpdir(), "cdas-gate-selfcheck-"));
    const reviewedRoot = join(tempRoot, "reviewed-project");
    mkdirSync(join(reviewedRoot, "exports"), { recursive: true });
    writeFileSync(join(reviewedRoot, "dataset.csv"), "large non-code corpus placeholder");
    writeFileSync(join(reviewedRoot, "exports", "environment.json"), "DEDE export placeholder");

    const rootsSeen: string[] = [];
    let candidateRootFiles: string[] = [];
    const request = {
      schema: "cdas.decision_request.v1",
      challenge_id: "CHAL-SELFCHECK",
      candidate_id: "SWEEP-SELFCHECK",
      source_mode: "LOCAL_SNAPSHOT",
      source_snapshot_digest: "1".repeat(64),
      stage13_receipt_id: "SWEEP-SELFCHECK-S13",
      stage13_receipt_digest: "2".repeat(64),
      artifact_digest: "3".repeat(64),
      config_digest: "4".repeat(64),
      target_environment: "STAGING",
      release_scope: "REPO",
      decision: "REFUSED",
      justification: "self-check only",
      waivers: [],
      waivers_digest: "5".repeat(64),
      policy_id: "POL-SWEEP-SELFCHECK",
      policy_version: 1,
      policy_digest: "6".repeat(64),
      reviewer_id: "sweep-reviewer",
      public_key_id: "REV-01",
      nonce: "7".repeat(64),
      expires_at: "2030-01-01T00:00:00.000Z",
    };
    const tools: SweepRegistration[] = GATE_TOOLS.map((name) => ({
      name,
      schema: undefined,
      call: async (args) => {
        const root = String(args.root);
        rootsSeen.push(root);
        if (name === "cdas_request_human_decision") {
          candidateRootFiles = readdirSync(root).sort();
          return { content: [{ type: "text", text: JSON.stringify({ status: "REQUESTED", details: { challenge: { challenge_id: "CHAL-SELFCHECK" }, decision_request: request } }) }] };
        }
        if (name === "cdas_submit_human_decision") return { content: [{ type: "text", text: JSON.stringify({ status: "REFUSED", receiptId: "REC-SELFCHECK" }) }] };
        return { content: [{ type: "text", text: JSON.stringify({ status: name === "cdas_get_decision_receipt" ? "REFUSED" : name === "cdas_verify_release_authorization" ? "REFUSED" : "REVOKED" }) }] };
      },
    }));

    const cacheRoot = join(tempRoot, "cache");
    const environmentExport = {
      schema: "cdas.dede_environment_discovery.v1",
      digest: "sha256:" + "a".repeat(64),
      source_digest: "b".repeat(64),
      binding: "c".repeat(64),
      value: { units: [{ ecosystem: "cmake", manifest: "CMakeLists.txt", declarations: [{ kind: "cmake.cxx_standard" }] }], repo_declarations: [], uncovered_sources: [] },
    };
    const result = await runGateSelfCheck(tools, { CDAS_CACHE_ROOT: cacheRoot }, environmentExport);

    expect(rootsSeen).toHaveLength(GATE_TOOLS.length);
    expect(rootsSeen.every((root) => root !== resolve(reviewedRoot))).toBe(true);
    expect(new Set(rootsSeen).size).toBe(1);
    expect(candidateRootFiles).toEqual(["policy.json"]);
    expect(result.every((entry) => entry.status === "COMPLETED")).toBe(true);
  });
});
