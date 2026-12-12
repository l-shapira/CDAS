import { describe, expect, it } from "vitest";
import { AttackGraphSchema, buildAttackGraph, runDataflow, type Dataflow, type Flow, type FlowOrigin } from "../src/index.js";
import { decl, envelope, file } from "./decl.js";
import { repoOf6 } from "./fixtures.js";

const SYMBOLS = [
  "payOk/amount", "payMissing/amount", "payFallsThrough/amount", "payUpperOnly/amount", "payLoose/amount", "payApproved/amount",
  "payViaGuardFunction/amount", "payFromDb/price", "payWrapped/total", "payWrappedMissing/total", "chargeIt(cents)",
];
const decls = SYMBOLS.map((s) => decl({
  declaration_id: `ENV-${s.replace(/[^A-Za-z]/g, "").toUpperCase()}`,
  selector: { kind: "symbol", path: "src/pay.ts", symbol: s },
  type_mappings: {},
  envelope: envelope({ envelope_id: `ENVV-${s.replace(/[^A-Za-z]/g, "").toUpperCase()}`, applies_to: [{ field: s, sink: null }] }),
}));

const run = (extra: Record<string, string> = {}): ReturnType<typeof runDataflow> =>
  runDataflow(repoOf6("node-flow", { ".cdas/envelopes.json": file(...decls), ...extra }));

const ROUTES: Record<string, string> = {};
/** Guard verdicts of the request origins of `handler` at sink arguments whose value is named `symbol`. */
function verdict(df: Dataflow, handler: string, symbol = "amount"): string[] {
  const id = ROUTES[handler]!;
  return df.flows.filter((f) => f.symbol === symbol)
    .flatMap((f) => f.origins.filter((o) => o.endpoint_ids.includes(id)).map((o) => o.guard?.verdict ?? "NONE"));
}

describe("Stage 6 dataflow (fixture node-flow)", () => {
  const { dataflow: df, capture } = run();
  const eps = capture.node.endpoints;
  for (const e of eps) { const h = e.handler.name; if (h) ROUTES[h] = e.endpoint_id; }

  it("is deterministic and schema-valid", () => {
    expect(JSON.stringify(run().dataflow)).toBe(JSON.stringify(df));
    expect(df.mode).toBe("SYNTAX_ONLY");
    expect(df.flows.length).toBeGreaterThan(8);
    expect(eps.length).toBe(12);
  });

  it("classifies every guard shape per handler", () => {
    expect(verdict(df, "payOk")).toEqual(["ENFORCED_STATIC"]);
    expect(verdict(df, "payMissing")).toEqual(["MISSING"]);
    expect(verdict(df, "payFallsThrough")).toEqual(["NOT_DOMINATING"]);
    expect(verdict(df, "payUpperOnly")).toEqual(["ONE_SIDED"]);
    expect(verdict(df, "payLoose")).toEqual(["WEAKER_THAN_HARD"]);
    expect(verdict(df, "payApproved")).toEqual(["APPROVAL_BYPASS"]);
    expect(verdict(df, "payViaGuardFunction")).toEqual(["ENFORCED_STATIC"]);
  });

  it("follows a wrapper: guard in the handler, sink inside the repository function", () => {
    const all = df.flows.flatMap((f) => f.origins.map((o) => ({ f, o })));
    const sinkInside = all.filter((x) => x.f.symbol === "amount: cents");
    const verdicts = sinkInside.map((x) => `${x.o.endpoint_ids.map((id) => id).join(",")}=${x.o.guard?.verdict}`);
    const ok = sinkInside.find((x) => x.o.endpoint_ids.includes(ROUTES["payWrapped"]!));
    const bad = sinkInside.find((x) => x.o.endpoint_ids.includes(ROUTES["payWrappedMissing"]!));
    expect(ok?.o.guard?.verdict, verdicts.join(" ")).toBe("ENFORCED_STATIC");
    expect(bad?.o.guard?.verdict, verdicts.join(" ")).toBe("MISSING");
  });

  it("flags failures only for request origins and never PASSes", () => {
    const fails = df.rules.filter((r) => r.status === "FAIL");
    expect(fails.map((r) => r.rule_id)).toEqual(expect.arrayContaining(["CDAS-FLOW-ENVELOPE-GUARD", "CDAS-FLOW-APPROVAL-BYPASS"]));
    expect(fails.some((r) => r.rule_id === "CDAS-FLOW-FIELD-TRANSPOSITION")).toBe(false);
    expect(fails.every((r) => r.endpoint_ids.length > 0)).toBe(true);
    expect(df.rules.some((r) => (r.status as string) === "PASS")).toBe(false);
    expect(df.gate.clean).toBe(false);
    const fixedFlow = df.flows.find((f) => f.symbol === "amount" && f.origins.every((o) => o.kind === "CONSTANT"));
    expect(fixedFlow?.origins[0]?.guard).toBeNull();
  });

  it("detects field transposition by name vocabulary only for direct request properties", () => {
    const t = df.flows.flatMap((f) => f.origins).filter((o: FlowOrigin) => o.transposition !== null);
    expect(t.map((o) => o.transposition!.source_property)).toEqual(["accountId"]);
    const rule = df.rules.filter((r) => r.rule_id === "CDAS-FLOW-FIELD-TRANSPOSITION");
    expect(rule.map((r) => r.status)).toEqual(["INCONCLUSIVE"]);
    expect(rule[0]!.evidence_basis).toBe("NAME_BASED_STATIC");
  });

  it("keeps unresolved provenance explicit", () => {
    const fromDb = df.flows.filter((f) => f.origins.some((o) => o.kind === "EXTERNAL_CALL"));
    expect(fromDb.length).toBeGreaterThan(0);
    expect(df.analyses.find((a) => a.analysis_id === "node.dataflow.external-calls")?.status).toBe("INCONCLUSIVE");
    expect(df.analyses.find((a) => a.analysis_id === "node.dataflow.third-party")?.status).toBe("NOT_PERFORMED");
    expect(df.analyses.find((a) => a.analysis_id === "node.dataflow.type-information")?.status).toBe("NOT_PERFORMED");
    expect(df.analyses.find((a) => a.analysis_id === "dataflow.runtime")?.status).toBe("NOT_PERFORMED");
  });

  it("builds an attack graph whose paths end source→sink→side-effect", () => {
    const g = buildAttackGraph(df, capture.node.endpoints);
    expect(g.paths.length).toBeGreaterThan(0);
    for (const p of g.paths) {
      const roles = p.steps.map((s) => s.role);
      expect(roles.at(-1)).toBe("side-effect");
      expect(roles.at(-2)).toBe("sink");
    }
    expect(JSON.stringify(buildAttackGraph(df, capture.node.endpoints))).toBe(JSON.stringify(g));
  });

  it("exports SARIF codeFlows for located flows and omits them when empty", () => {
    const g = buildAttackGraph(df, capture.node.endpoints);

    // 1. A fixture with a located flow yields code_flows whose locations follow the path's node order
    expect(g.code_flows).toBeDefined();
    expect(g.code_flows!.length).toBeGreaterThan(0);
    for (const cf of g.code_flows!) {
      const p = g.paths.find((x) => x.path_id === cf.path_id);
      expect(p).toBeDefined();
      const locatedNodes = p!.node_ids
        .map((nid) => g.nodes.find((n) => n.node_id === nid)!)
        .filter((n) => n.location !== null);
      expect(locatedNodes.length).toBeGreaterThan(0);
      const locs = cf.codeFlows[0]!.threadFlows[0]!.locations;
      expect(locs.length).toBe(locatedNodes.length);
      for (let i = 0; i < locs.length; i++) {
        expect(locs[i]!.location.message.text).toBe(locatedNodes[i]!.label);
        const uri = locatedNodes[i]!.location!.path.replace(/\\/g, "/").replace(/^\.?\//, "");
        expect(locs[i]!.location.physicalLocation.artifactLocation.uri).toBe(uri);
        if (locatedNodes[i]!.location!.line !== null) {
          expect(locs[i]!.location.physicalLocation.region?.startLine).toBe(locatedNodes[i]!.location!.line);
        } else {
          expect(locs[i]!.location.physicalLocation.region).toBeUndefined();
        }
        expect(locs[i]!.nestingLevel).toBe(0);
      }
    }

    // 2. A path with only unlocated nodes yields no entry, and a graph with no entries has no code_flows field
    const unlocatedDf: Dataflow = {
      ...df,
      flows: [{
        ...df.flows[0]!,
        flow_id: "F-UNLOCATED",
        origins: [{
          ...df.flows[0]!.origins[0]!,
          origin_id: "O-UNLOCATED",
          endpoint_ids: [capture.node.endpoints[0]!.endpoint_id],
          steps: [],
        }],
      }],
    };
    const gUnloc = buildAttackGraph(unlocatedDf, capture.node.endpoints);
    expect(gUnloc.paths.length).toBe(1);
    expect(gUnloc.paths[0]!.node_ids.length).toBe(1);
    expect(gUnloc.nodes.find((n) => n.node_id === gUnloc.paths[0]!.node_ids[0])!.location).toBeNull();
    expect("code_flows" in gUnloc).toBe(false);
    expect(gUnloc.code_flows).toBeUndefined();

    // 3. Two builds give byte-identical JSON
    const g1 = buildAttackGraph(df, capture.node.endpoints);
    const g2 = buildAttackGraph(df, capture.node.endpoints);
    expect(JSON.stringify(g1)).toBe(JSON.stringify(g2));

    // 4. Output validates against AttackGraphSchema
    expect(AttackGraphSchema.parse(g)).toEqual(g);
    expect(AttackGraphSchema.parse(gUnloc)).toEqual(gUnloc);
  });

  it("a located node with no line yields a location with no region", () => {
    const noLineDf: Dataflow = {
      ...df,
      flows: [{
        ...df.flows[0]!,
        flow_id: "F-NOLINE",
        origins: [{
          ...df.flows[0]!.origins[0]!,
          origin_id: "O-NOLINE",
          endpoint_ids: [capture.node.endpoints[0]!.endpoint_id],
          steps: [{
            role: "sink",
            location: { path: "src/pay.ts", line: null, column: null, symbol: null },
            note: "sink without line",
          }],
        }],
      }],
    };
    const gNoLine = buildAttackGraph(noLineDf, capture.node.endpoints);
    expect(gNoLine.code_flows).toBeDefined();
    expect(gNoLine.code_flows!.length).toBe(1);
    const loc = gNoLine.code_flows![0]!.codeFlows[0]!.threadFlows[0]!.locations[0]!;
    expect(loc.location.physicalLocation.artifactLocation.uri).toBe("src/pay.ts");
    expect("region" in loc.location.physicalLocation).toBe(false);
    expect(loc.location.physicalLocation.region).toBeUndefined();
    expect(AttackGraphSchema.parse(gNoLine)).toEqual(gNoLine);
  });
});
void (undefined as unknown as Flow);
