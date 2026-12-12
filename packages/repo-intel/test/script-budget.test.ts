import { describe, expect, it } from "vitest";
import { runInventory } from "../src/index.js";
import { fixtureRepo } from "./fixtures.js";

describe("large scripts are noted, not parsed", () => {
  it("a script over 1 MB is left unparsed and named in a plain note; small scripts and extensionless files are still handled", () => {
    const big = `var a = 0;\n${"a = a + 1;\n".repeat(110_000)}`;
    const { inventory } = runInventory(fixtureRepo({ "small.js": "console.log(1);\n", "vendor/bundle.min.js": big, "data/blob": "x".repeat(2_000_000), "bin/run": "#!/usr/bin/env python3\nprint(1)\n" }));
    const note = inventory.analyses.find((a) => a.analysis_id === "node.parse-budget");
    expect(note?.status).toBe("NOT_PERFORMED");
    expect(note?.units).toEqual(["vendor/bundle.min.js"]);
    expect(note?.reason).toContain("larger than 1 MB");
    expect(inventory.analyses.find((a) => a.analysis_id === "python.source-analysis")?.units).toContain("bin/run");
  });
});
