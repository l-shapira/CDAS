import { describe, expect, it } from "vitest";
import { runDataflow, type Dataflow, type FlowOrigin } from "../src/index.js";
import { decl, envelope, file } from "./decl.js";
import { repoOf6 } from "./fixtures.js";

const SYMBOLS = [
  "enclosing/amount", "elseBranch/amount", "mutated/amount", "scaled/amount", "validated/amount", "header/safe", "imported/amount",
  "asserted/amount", "destructured/amount", "several/base",
];
const decls = SYMBOLS.map((s) => decl({
  declaration_id: `ENV-${s.replace(/[^A-Za-z]/g, "").toUpperCase()}`,
  selector: { kind: "symbol", path: "src/edge.ts", symbol: s },
  type_mappings: {},
  envelope: envelope({ envelope_id: `ENVV-${s.replace(/[^A-Za-z]/g, "").toUpperCase()}`, applies_to: [{ field: s, sink: null }] }),
}));

describe("Stage 6 dataflow edge cases (fixture node-flow-edge)", () => {
  const r = runDataflow(repoOf6("node-flow-edge", { ".cdas/envelopes.json": file(...decls) }));
  const df: Dataflow = r.dataflow;
  const id = new Map(r.capture.node.endpoints.map((e) => [e.handler.name!, e.endpoint_id]));
  const origins = (handler: string, symbol: string): FlowOrigin[] =>
    df.flows.filter((f) => f.symbol === symbol).flatMap((f) => f.origins.filter((o) => o.endpoint_ids.includes(id.get(handler)!)));
  const one = (handler: string, symbol = "amount"): FlowOrigin => {
    const os = origins(handler, symbol);
    expect(os.length, `${handler}: ${JSON.stringify(df.flows.filter((f) => f.symbol === symbol).map((f) => f.origins.map((o) => o.detail)))}`).toBeGreaterThan(0);
    return os[0]!;
  };

  it("resolves all ten handlers", () => { expect(id.size).toBe(10); });

  it("accepts an enclosing positive branch and an else branch", () => {
    expect(one("enclosing").guard!.verdict).toBe("ENFORCED_STATIC");
    expect(one("elseBranch").guard!.verdict).toBe("ENFORCED_STATIC");
  });

  it("drops a guard when the value is reassigned before the sink", () => {
    const g = origins("mutated", "amount").find((o) => o.property === "amount")!;
    expect(g.guard!.verdict).toBe("MISSING");
    expect(g.guard!.constraints.some((c) => c.invalidated)).toBe(true);
    expect(origins("mutated", "amount").some((o) => o.property === "tip")).toBe(true);
  });

  it("does not tie a bound on a ×100 derived value to the envelope: UNIT_UNCERTAIN (NOT_PERFORMED)", () => {
    expect(one("scaled").guard!.verdict).toBe("UNIT_UNCERTAIN");
    expect(df.rules.some((x) => x.status === "NOT_PERFORMED" && x.message.startsWith("UNIT_UNCERTAIN"))).toBe(true);
  });

  it("a schema validator without evaluable bounds is BOUND_UNRESOLVED, not a pass", () => {
    expect(one("validated").guard!.verdict).toBe("BOUND_UNRESOLVED");
  });

  it("reads request headers and does not treat a clamp as a rejection", () => {
    const os = origins("header", "amount: safe");
    const h = os.find((o) => o.kind === "REQUEST")!;
    expect(h).toMatchObject({ channel: "headers", property: "x-amount" });
    expect(h.guard!.verdict).toBe("MISSING");
    expect(df.flows.filter((f) => f.symbol === "amount: safe").some((f) => f.origins.some((o) => o.kind === "CONSTANT"))).toBe(true);
  });

  it("follows a relative import and records the hop", () => {
    const o = one("imported");
    expect(o).toMatchObject({ kind: "REQUEST", channel: "body", property: "amount" });
    expect(o.steps.some((s) => s.note.includes("value returned by function readAmount"))).toBe(true);
  });

  it("accepts an assertion-style call and a destructured request parameter", () => {
    expect(one("asserted").guard!.verdict).toBe("ENFORCED_STATIC");
    expect(one("destructured")).toMatchObject({ kind: "REQUEST", channel: "body", property: "amount" });
  });

  it("keeps every branch of a conditional as its own origin", () => {
    const os = origins("several", "amount: base");
    expect(os.map((o) => `${o.channel}.${o.property}`).sort()).toEqual(["body.amount", "params.amount"]);
  });

  it("is deterministic", () => {
    const again = runDataflow(repoOf6("node-flow-edge", { ".cdas/envelopes.json": file(...decls) })).dataflow;
    expect(JSON.stringify(again)).toBe(JSON.stringify(df));
  });
});
