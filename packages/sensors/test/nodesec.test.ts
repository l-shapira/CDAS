import { describe, expect, it } from "vitest";
import { DEFERRED_NODE_SENSORS, DeferredSensorSchema, deferredNodeSensorsHash, ingestSarif } from "../src/index.js";

const BOUND = new Set(["src/a.ts", "src/b.ts", "src/c.ts"]);
const loc = (uri: string, line: number): Record<string, unknown> => ({ location: { physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } } });

describe("deferred Node/JS/TS sensors (Stage 6)", () => {
  it("are registered, deterministic, never acquired and never executable before Stage 8", () => {
    expect(DEFERRED_NODE_SENSORS.map((s) => s.sensor_id)).toEqual(["cdas.node.eslint-plugin-security", "cdas.node.njsscan", "cdas.node.semgrep", "cdas.node.codeql"]);
    for (const s of DEFERRED_NODE_SENSORS) {
      expect(DeferredSensorSchema.parse(s)).toEqual(s);
      expect(s).toMatchObject({ kind: "deterministic", acquisition: "NOT_ACQUIRED", requires: "STAGE_8_SANDBOX", status: "NOT_PERFORMED", version: null });
    }
    expect(deferredNodeSensorsHash()).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("SARIF codeFlows (CodeQL path-queries)", () => {
  const doc = (locations: unknown[]): string => JSON.stringify({
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "CodeQL", semanticVersion: "2.20.0" } }, results: [{
      ruleId: "js/path-injection", level: "error", message: { text: "tainted path" },
      locations: [{ physicalLocation: { artifactLocation: { uri: "src/c.ts" }, region: { startLine: 9 } } }],
      codeFlows: [{ threadFlows: [{ locations }] }],
    }] }],
  });

  it("keeps the first thread flow as ordered steps, resolved to bound files", () => {
    const r = ingestSarif(doc([loc("src/a.ts", 3), loc("src/b.ts", 8), loc("src/c.ts", 9)]), { boundFiles: BOUND });
    expect(r.status).toBe("ACCEPTED");
    expect(r.admissible_as_pass).toBe(false);
    expect(r.observations[0]!.flow).toEqual({ complete: true, steps: [
      { path: "src/a.ts", line: 3, column: null }, { path: "src/b.ts", line: 8, column: null }, { path: "src/c.ts", line: 9, column: null }] });
  });

  it("marks a flow incomplete (never partial-as-whole) and records each unresolved step as an issue", () => {
    const r = ingestSarif(doc([loc("src/a.ts", 3), loc("node_modules/x/y.js", 1), { location: {} }, loc("src/c.ts", 9)]), { boundFiles: BOUND });
    expect(r.status).toBe("ACCEPTED_WITH_ISSUES");
    expect(r.observations[0]!.flow!.complete).toBe(false);
    expect(r.observations[0]!.flow!.steps.map((s) => s.path)).toEqual(["src/a.ts", "src/c.ts"]);
    expect(r.issues.map((i) => i.code).sort()).toEqual(["NO_LOCATION", "UNBOUND_FILE"]);
  });

  it("omits `flow` when the result has no code flow (existing outputs are unchanged)", () => {
    const r = ingestSarif(JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "T" } }, results: [{ ruleId: "R", message: { text: "m" }, locations: [loc("src/a.ts", 1).location] }] }] }), { boundFiles: BOUND });
    expect("flow" in r.observations[0]!).toBe(false);
  });
});
