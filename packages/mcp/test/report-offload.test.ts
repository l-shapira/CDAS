import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MAX_STORED_TEXT_BYTES, offloadLargeText } from "../src/report-record.js";

describe("offloadLargeText (C11)", () => {
  const dir = join(testTempPath(import.meta.url, "vitest"), `offload-${process.pid}`);
  mkdirSync(dir, { recursive: true });
  it("returns small text unchanged and writes no companion", () => {
    expect(offloadLargeText(dir, "cdas_small", "{\"a\":1}")).toBe("{\"a\":1}");
    expect(existsSync(join(dir, "cdas_small.full.txt"))).toBe(false);
  });
  it("keeps oversized text whole in a companion file and returns a small JSON pointer", () => {
    const big = "x".repeat(MAX_STORED_TEXT_BYTES + 10);
    const out = JSON.parse(offloadLargeText(dir, "cdas_big", big));
    expect(out.status).toBe("OFFLOADED_TO_COMPANION");
    expect(out.bytes).toBe(big.length);
    expect(readFileSync(out.companion_file, "utf8")).toBe(big);
    expect(out.sha256).toMatch(/^[0-9a-f]{64}$/);
  });
});
