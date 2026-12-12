import { expect, it } from "vitest";
import { classifyResult } from "../src/report-builder.js";

const receipt = { schema: "cdas.submission_report_result.v1", submission_id: "submission", report_digest: "report", frozen_digest: "tree", report: { history: { status: "NOT_PERFORMED" } } };
it("classifies frozen intake independently of unavailable history", () => {
  expect(classifyResult("cdas_submission_report", receipt, false).status).toBe("COMPLETED");
  expect(classifyResult("cdas_submission_report", receipt, true).status).toBe("ERROR");
  expect(classifyResult("cdas_submission_report", { ...receipt, frozen_digest: null }, false).status).toBe("INCOMPLETE");
});
it("retains missing required test coverage after successful execution", () => {
  expect(classifyResult("cdas_test", { status: "EXECUTED", not_tested: ["required test"] }, false).status).toBe("INCOMPLETE");
});
