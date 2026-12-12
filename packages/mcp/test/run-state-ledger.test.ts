import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { testTempPath } from "../../store/test/helpers.js";
import { beginRun, endRun, recordRunOutcome, recordRunReport, runRecord, runDirFor } from "../src/run-state.js";
import { recordAndReportDetailed } from "../src/report-record.js";

const TMP = testTempPath(import.meta.url, "run-state-ledger");
let cache: string | undefined;
let oldCache: string | undefined;
afterEach(() => {
  if (oldCache === undefined) delete process.env.CDAS_CACHE_ROOT; else process.env.CDAS_CACHE_ROOT = oldCache;
  if (cache) rmSync(cache, { recursive: true, force: true });
  cache = undefined;
});

function setup(): string {
  oldCache = process.env.CDAS_CACHE_ROOT;
  mkdirSync(TMP, { recursive: true });
  cache = mkdtempSync(join(TMP, "cache-"));
  process.env.CDAS_CACHE_ROOT = cache;
  return mkdtempSync(join(TMP, "repo-"));
}

const identity = {
  source_binding_digest: "source-snapshot-a", dede_export_digest: "export-a", scope_identity: "scope-a", policy_identity: "policy-a",
  config_identity: "a".repeat(64), host_environment: { os: "test-os", architecture: "x64", node_runtime: "node-test" }, requested_scope: ["cdas_test", "cdas_inventory", "cdas_get_context"],
};

describe("durable per-run evidence record", () => {
  it("stores descriptive source/scope/config identity and separate evidence and operation outcomes", () => {
    const root = setup();
    try {
      const started = beginRun(root, undefined, identity);
      expect(started.ok).toBe(true);
      if (!started.ok) return;
      recordRunOutcome(root, started.run.run_id, "cdas_test", "FAIL", "COMPLETED_WITH_FINDINGS", "The declared check found a failing result.", {
        source_binding_digest: "source-snapshot-b", dede_export_digest: "export-b", scope_identity: "scope-b", policy_identity: "policy-b",
      });
      recordRunOutcome(root, started.run.run_id, "cdas_inventory", "NOT_TESTED", "NOT_RUN", "No required inputs were available for inventory.");
      recordRunReport(root, started.run.run_id, "E:/reports/review.txt");
      endRun(root, started.run);
      recordRunOutcome(root, started.run.run_id, "cdas_test", "PASS", "COMPLETED", "A late result must not rewrite a closed run.");

      const record = runRecord(root, started.run.run_id)!;
      expect(record.identity).toEqual(identity);
      expect(record.status).toBe("COMPLETED");
      expect(record.report_path).toBe("E:/reports/review.txt");
      expect(record.results).toContainEqual(expect.objectContaining({ item: "cdas_test", status: "FAIL", completion_status: "COMPLETED_WITH_FINDINGS", source_binding_digest: "source-snapshot-b", dede_export_digest: "export-b" }));
      expect(record.results).toContainEqual(expect.objectContaining({ item: "cdas_inventory", status: "NOT_TESTED", completion_status: "NOT_RUN", reason: "No required inputs were available for inventory." }));
      expect(record.results).toContainEqual(expect.objectContaining({ item: "cdas_get_context", status: "NOT_TESTED", completion_status: "NOT_RUN", reason: "The run ended before this requested scope item produced a result." }));
      const runDir = join(runDirFor(root), "runs", started.run.run_id);
      expect(existsSync(join(runDir, "run.json"))).toBe(true);
      const events = readFileSync(join(runDir, "events.jsonl"), "utf8").trim().split("\n").map((line) => JSON.parse(line) as { kind: string });
      expect(events.map((event) => event.kind)).toEqual(["RUN_STARTED", "SCOPE_RESULT", "SCOPE_RESULT", "REPORT_WRITTEN", "SCOPE_RESULT", "RUN_FINISHED"]);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("preserves report-write failure in the run record and returns it to the caller", () => {
    const root = setup();
    try {
      const started = beginRun(root, undefined, identity);
      expect(started.ok).toBe(true);
      if (!started.ok) return;
      const result = recordAndReportDetailed("cdas_test", { root }, { content: [{ type: "text", text: JSON.stringify({ status: "EXECUTED" }) }] }, 1,
        { reports_dir: "\0invalid" } as never);
      expect(result.status).toBe("ERROR");
      if (result.status !== "ERROR") return;
      endRun(root, started.run);
      const record = runRecord(root, started.run.run_id)!;
      expect(record.status).toBe("ERROR");
      expect(record.report_error).toBeTruthy();
      expect(readFileSync(join(runDirFor(root), "runs", started.run.run_id, "events.jsonl"), "utf8")).toContain("REPORT_FAILED");
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
});
