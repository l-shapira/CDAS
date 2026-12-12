import { describe, expect, it } from "vitest";
import { LimitExceededError, resolveLimits } from "@cdas/core";
import { ingestSarif, SarifIngestSchema } from "../src/index.js";

const BOUND = new Set(["src/Api/Program.cs", "src/Api/Models/Money.cs", "src/Api/Controllers/OrdersController.cs"]);
const doc = (runs: unknown[], over: Record<string, unknown> = {}): string => JSON.stringify({ version: "2.1.0", runs, ...over });
const run = (results: unknown[], over: Record<string, unknown> = {}): Record<string, unknown> =>
  ({ tool: { driver: { name: "Meziantou.Analyzer", semanticVersion: "2.0.100" } }, results, ...over });
const result = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  ruleId: "MA0001", level: "warning", message: { text: "Use StringComparison" },
  locations: [{ physicalLocation: { artifactLocation: { uri: "src/Api/Program.cs" }, region: { startLine: 7, startColumn: 3 } } }],
  ...over,
});

describe("SARIF 2.1.0 normalizer", () => {
  it("normalizes results to observations with tool, rule, severity and a root-relative location", () => {
    const r = ingestSarif(doc([run([result(), result({ ruleId: "SCS0005", level: "error", message: { text: "weak RNG" }, locations: [{ physicalLocation: { artifactLocation: { uri: "src/Api/Models/Money.cs" }, region: { startLine: 2 } } }] })])]), { boundFiles: BOUND });
    expect(SarifIngestSchema.parse(r)).toEqual(r);
    expect(r.status).toBe("ACCEPTED");
    expect(r.provenance).toBe("IMPORTED_SARIF");
    expect(r.admissible_as_pass).toBe(false);
    expect(r.runs).toEqual([{ tool: "Meziantou.Analyzer", tool_version: "2.0.100", results: 2, execution_successful: null }]);
    expect(r.observations.map((o) => [o.rule, o.severity, o.location])).toEqual([
      ["SCS0005", "error", { path: "src/Api/Models/Money.cs", line: 2, column: null }],
      ["MA0001", "warning", { path: "src/Api/Program.cs", line: 7, column: 3 }],
    ]);
  });

  it("applies SARIF defaults and mappings: missing level is warning, none/note are notes, suppressions win", () => {
    const r = ingestSarif(doc([run([
      result({ ruleId: "A", level: undefined, locations: [{ physicalLocation: { artifactLocation: { uri: "src/Api/Program.cs" }, region: { startLine: 1 } } }] }),
      result({ ruleId: "B", level: "note" }),
      result({ ruleId: "C", level: "none" }),
      result({ ruleId: "D", level: "error", suppressions: [{ kind: "inSource" }] }),
    ])]), { boundFiles: BOUND });
    const by = Object.fromEntries(r.observations.map((o) => [o.rule, o]));
    expect(by.A).toMatchObject({ severity: "warning", level_raw: null });
    expect(by.B!.severity).toBe("note");
    expect(by.C!.severity).toBe("note");
    expect(by.D).toMatchObject({ severity: "suppressed", level_raw: "error" });
  });

  it("output is sorted deterministically regardless of input order", () => {
    const a = result({ ruleId: "Z1" });
    const b = result({ ruleId: "A1", locations: [{ physicalLocation: { artifactLocation: { uri: "src/Api/Controllers/OrdersController.cs" }, region: { startLine: 3 } } }] });
    const x = ingestSarif(doc([run([a, b])]), { boundFiles: BOUND });
    const y = ingestSarif(doc([run([b, a])]), { boundFiles: BOUND });
    expect(x.observations).toEqual(y.observations);
    expect(x.observations.map((o) => o.rule)).toEqual(["A1", "Z1"]);
  });

  it("resolves uriBaseId through the supplied bases, percent-decoding and backslashes", () => {
    const r = ingestSarif(doc([run([
      result({ ruleId: "B1", locations: [{ physicalLocation: { artifactLocation: { uri: "Api/Program.cs", uriBaseId: "SRCROOT" } } }] }),
      result({ ruleId: "B2", locations: [{ physicalLocation: { artifactLocation: { uri: "src%5CApi%5CModels%5CMoney.cs" } } }] }),
    ])]), { boundFiles: BOUND, uriBases: { SRCROOT: "src" } });
    expect(r.issues).toEqual([]);
    expect(r.observations.map((o) => o.location!.path).sort()).toEqual(["src/Api/Models/Money.cs", "src/Api/Program.cs"]);
  });

  it("keeps results it cannot tie to the subject as explicit issues (never dropped silently)", () => {
    const loc = (uri: string, extra: Record<string, unknown> = {}) => [{ physicalLocation: { artifactLocation: { uri, ...extra } } }];
    const r = ingestSarif(doc([run([
      result({ ruleId: "U1", locations: loc("src/Api/Other.cs") }),
      result({ ruleId: "U2", locations: loc("../../etc/passwd") }),
      result({ ruleId: "U3", locations: loc("/abs/path.cs") }),
      result({ ruleId: "U4", locations: loc("C:\\x\\y.cs") }),
      result({ ruleId: "U5", locations: loc("file:///E:/other/x.cs") }),
      result({ ruleId: "U6", locations: loc("x.cs", { uriBaseId: "NOPE" }) }),
      result({ ruleId: "U7", locations: [] }),
      result({ ruleId: undefined }),
    ])]), { boundFiles: BOUND });
    expect(r.status).toBe("ACCEPTED_WITH_ISSUES");
    expect(r.issues.map((i) => i.code).sort()).toEqual(["NO_LOCATION", "NO_RULE_ID", "OUTSIDE_SUBJECT", "OUTSIDE_SUBJECT", "OUTSIDE_SUBJECT", "OUTSIDE_SUBJECT", "UNBOUND_FILE", "UNRESOLVED_URI_BASE"]);
    // the observations that carry a rule are still reported, with a null location
    expect(r.issues.some((i) => /absolute file: URIs are not supported/.test(i.detail))).toBe(true);
    expect(r.observations).toHaveLength(7);
    expect(r.observations.every((o) => o.location === null)).toBe(true);
  });

  it("reports unsuccessful tool invocations as an issue", () => {
    const r = ingestSarif(doc([run([result()], { invocations: [{ executionSuccessful: false }] })]), { boundFiles: BOUND });
    expect(r.status).toBe("ACCEPTED_WITH_ISSUES");
    expect(r.issues.map((i) => i.code)).toEqual(["RUN_NOT_SUCCESSFUL"]);
    expect(r.runs[0]!.execution_successful).toBe(false);
  });

  it("REJECTS malformed, unsupported or empty documents explicitly", () => {
    expect(ingestSarif("{ not json", { boundFiles: BOUND })).toMatchObject({ status: "REJECTED", observations: [], issues: [{ code: "MALFORMED" }] });
    expect(ingestSarif(doc([run([])], { version: "2.0.0" }), { boundFiles: BOUND }).issues[0]!.code).toBe("UNSUPPORTED_VERSION");
    expect(ingestSarif(JSON.stringify({ runs: [] }), { boundFiles: BOUND }).issues[0]!.code).toBe("MALFORMED");
    expect(ingestSarif(doc([]), { boundFiles: BOUND }).issues[0]!.code).toBe("NO_RUNS");
    expect(ingestSarif(doc([{ results: [] }]), { boundFiles: BOUND }).issues[0]!.code).toBe("MALFORMED"); // no tool.driver
    expect(ingestSarif(doc([run([result({ level: "fatal" })])]), { boundFiles: BOUND }).status).toBe("REJECTED");
    const big = ingestSarif(doc([run([result(), result()])]), { boundFiles: BOUND, maxResults: 1 });
    expect(big).toMatchObject({ status: "REJECTED", observations: [] });
    expect(big.issues[0]!.code).toBe("LIMIT_EXCEEDED");
  });

  it("enforces the evidence size limit with an explicit error", () => {
    const limits = resolveLimits({ maxEvidenceFileBytes: 64 });
    expect(() => ingestSarif(doc([run([result()])]), { boundFiles: BOUND, limits })).toThrow(LimitExceededError);
  });

  it("never turns imported evidence into a PASS: every ingest is inadmissible as PASS and carries its input hash", () => {
    const t = doc([run([])]);
    const a = ingestSarif(t, { boundFiles: BOUND });
    expect(a).toMatchObject({ status: "ACCEPTED", admissible_as_pass: false, observations: [] });
    expect(ingestSarif(t, { boundFiles: BOUND }).input_sha256).toBe(a.input_sha256);
    expect(ingestSarif(`${t} `, { boundFiles: BOUND }).input_sha256).not.toBe(a.input_sha256);
  });

  it("strips a UTF-8 BOM", () => {
    expect(ingestSarif(`\ufeff${doc([run([result()])])}`, { boundFiles: BOUND }).status).toBe("ACCEPTED");
  });
});
