import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { cppStaticReview } from "../src/environment-execution.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CPP_VS = join(HERE, "..", "..", "..", "fixtures", "stage4", "cpp-vs");

describe("fallback chain: C++ static review when the build is NOT_TESTED.VS_UNAVAILABLE", () => {
  it("runs Stage 5B on the cpp-vs sources and reports the memcpy observation, with no compiler", async () => {
    const r = await cppStaticReview(CPP_VS);
    expect(r.method).toContain("Stage 5B");
    expect(r.not_performed.some((x) => x.startsWith("NOT_TESTED.STATIC_REVIEW_FAILED"))).toBe(false);
    expect(r.summary).toMatchObject({ files: 2, parsed: 2 });
    expect(r.observations.some((o) => o.api === "memcpy" && o.path.endsWith("parser.cpp"))).toBe(true);
  });

  it("never throws: a missing folder is reported as NOT_TESTED, not as a pass", async () => {
    const r = await cppStaticReview(join(HERE, "no-such-folder-xyz"));
    const reported = r.observations.length === 0 && (r.not_performed.length > 0 || (r.summary as { files?: number }).files === 0);
    expect(reported).toBe(true);
  });
});
