import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { noopLogger, resetLogCounts, setDefaultLogger } from "@cdas/core";
import { loadSandboxConfig } from "../src/policy.js";

// A package below the MCP layer reports a swallowed error through the one shared logger.
describe("runner reports what it carries on past", () => {
  afterEach(() => { setDefaultLogger(noopLogger); resetLogCounts(); });

  it("a missing sandbox declaration is logged, not silently dropped", () => {
    const seen: string[] = [];
    setDefaultLogger({ event: (event) => { seen.push(event); } });
    const root = mkdtempSync(join(tmpdir(), "runner-log-"));
    try { expect(loadSandboxConfig(root).status).toBe("MISSING"); } finally { rmSync(root, { recursive: true, force: true }); }
    expect(seen).toContain("policy.load_sandbox_config_failed");
  });
});
