import { describe, expect, it } from "vitest";
import { effectiveLexicon, runInventory, type Candidate, type Inventory } from "../src/index.js";
import { repoOf } from "./fixtures.js";

/**
 * Stage 4a corrections 2 and 3 (fixture node-values): value-bearing arguments at recognized sinks are found in
 * positional, object/options, nested, aliased and wrapper-forwarded positions; unrelated arguments (logger,
 * request context, properties a wrapper never forwards) are not; unmappable shapes are INCONCLUSIVE; explicit
 * signatures resolve roles without overriding lexicon names; test sources are labelled, never dropped.
 */

const inv = (extra: Record<string, string> = {}): Inventory => runInventory(repoOf("node-values", extra)).inventory;
const sinkArg = (i: Inventory, symbol: string, path = "src/pay.ts"): Candidate | undefined =>
  i.values.candidates.find((c) => c.kind === "sink-argument" && c.symbol === symbol && c.location.path === path);
const must = (c: Candidate | undefined, what: string): Candidate => { if (!c) throw new Error(`missing candidate ${what}`); return c; };
const requestOf = (i: Inventory, c: Candidate) => i.values.spec_requests.find((s) => s.candidate_id === c.candidate_id);

describe("unfamiliar values at recognized sinks (fixture node-values)", () => {
  const i = inv();

  it("object-shaped payment arguments: every property is examined, nested options included", () => {
    expect(must(sinkArg(i, "amount: cents"), "amount").families).toEqual(["money"]);
    const customer = must(sinkArg(i, "customer: user.id"), "customer");
    expect(customer).toMatchObject({ families: ["unrecognized"], applicability: "APPLICABLE" });
    expect(customer.context).toBe("property 'customer' of argument 0 of stripe.paymentIntents.create");
    expect(requestOf(i, customer)!.missing[0]).toMatch(/what this sink argument represents/);
    expect(must(sinkArg(i, "metadata.zorch: cents"), "nested").sinks.map((s) => s.sink_id)).toContain("PAY-CHARGE");
    expect(must(sinkArg(i, 'metadata.note: "web"'), "literal")).toMatchObject({ applicability: "NOT_APPLICABLE", applicability_reason: expect.stringMatching(/constant non-numeric literal/) });
  });

  it("renamed amount fields: a destructuring rename is followed and linked; an unknown key still asks", () => {
    const grand = must(sinkArg(i, "amount: grand"), "grand");
    expect(grand.context).toMatch(/value follows local alias line 14 \(names: grand, total\)/);
    expect(grand.applicability_reason).toMatch(/linked to declaration renamed\(order\)\.total/);
    const decl = i.values.candidates.find((c) => c.kind === "declaration" && c.symbol === "renamed(order).total")!;
    expect(decl.sinks.map((s) => s.sink_id)).toContain("PAY-CHARGE");
    const value = must(sinkArg(i, "value: order.glarb"), "value");
    expect(value).toMatchObject({ families: ["unrecognized"], applicability: "APPLICABLE" });
    expect(value.sinks.map((s) => s.sink_id)).toEqual(["PAY-REFUND"]);
    expect(requestOf(i, value)).toBeDefined();
  });

  it("local aliases: an options object built before the call, and a scalar alias of a property", () => {
    expect(must(sinkArg(i, "sum: basket.sum"), "sum").context).toMatch(/followed local alias line 21/);
    expect(must(sinkArg(i, "memo: note"), "memo").families).toEqual(["unrecognized"]);
    const quux = must(sinkArg(i, "quux: v"), "quux");
    expect(quux.context).toMatch(/value follows local alias line 23 \(names: v, frob\)/);
    expect(requestOf(i, quux)).toBeDefined();
  });

  it("wrapper functions: only what the wrapper forwards is value-bearing; logger and request context are not", () => {
    for (const s of ["sum: s", "memo: m"]) {
      const c = must(sinkArg(i, s), s);
      expect(c.path.steps.map((x) => x.role)).toEqual(["source", "transform", "sink"]);
      expect(c.sinks[0]!.callee).toBe("stripe.charges.create");
    }
    for (const s of ["unrelated: u", "log", "req"]) expect(sinkArg(i, s)).toBeUndefined();
  });

  it("a repository function named like a sink whose body reaches no known sink stays a sink by name", () => {
    expect(must(sinkArg(i, "f"), "f").sinks.map((s) => `${s.sink_id} ${s.callee}`)).toEqual(["PAY-CHARGE payVendor"]);
  });

  it("money-bearing database writes: only lexicon-named values, not every property", () => {
    expect(must(sinkArg(i, "amount"), "amount").sinks.map((s) => s.sink_id)).toEqual(["DB-WRITE"]);
    expect(i.values.candidates.some((c) => c.symbol === "note" && c.location.line === 47)).toBe(false);
  });

  it("unresolved mappings (spreads, computed keys) are INCONCLUSIVE and block the gate; nothing is invented", () => {
    const a = i.analyses.find((x) => x.analysis_id === "node.values.sink-arguments")!;
    expect(a.status).toBe("INCONCLUSIVE");
    expect(a.units).toEqual([
      "src/pay.ts:39 stripe.charges.create: spread property '...extra' in argument 0: the keys it supplies cannot be enumerated statically",
      "src/pay.ts:40 stripe.payouts.create: computed property key '[k]' in argument 0: the key cannot be resolved statically",
      "src/pay.ts:41 settle: spread argument '...args' at position 0: the arguments it supplies cannot be enumerated statically",
    ]);
    expect(i.gate.blockers.some((b) => b.startsWith("INCONCLUSIVE:node.values.sink-arguments:"))).toBe(true);
    expect(i.coverage.endpoints.inconclusive).toBe(0); // value analyses never inflate endpoint counts
  });

  it("no request for identifiers unrelated to recognized sinks; every unrecognized candidate names its sink", () => {
    const unrecognized = i.values.candidates.filter((c) => c.families.includes("unrecognized"));
    expect(unrecognized.length).toBeGreaterThan(0);
    for (const c of unrecognized) expect(c.sinks.length, c.symbol).toBeGreaterThan(0);
    for (const r of i.values.spec_requests) expect(r.request.question).toMatch(/will not assume a range, unit, currency, multiplier or threshold/);
  });
});

describe("explicit sink signatures (repository lexicon extension)", () => {
  const ext = (signatures: unknown[]): string => JSON.stringify({ schema: "cdas.lexicon_extension.v1", extension_version: 1, add: { signatures } });
  const sig = { signature_id: "STRIPE-PI", callee: "paymentIntents.create", value_positions: [], value_properties: [], non_value_positions: [], non_value_properties: ["customer", "amount"] };

  it("a non-value declaration resolves an unrecognized argument (recorded, with the signature as evidence)", () => {
    const i = inv({ ".cdas/lexicon.json": ext([sig]) });
    const customer = must(sinkArg(i, "customer: user.id"), "customer");
    expect(customer.applicability).toBe("NOT_APPLICABLE");
    expect(customer.applicability_reason).toBe("explicit sink signature STRIPE-PI marks property 'customer' of stripe.paymentIntents.create as non-value");
    expect(requestOf(i, customer)).toBeUndefined();
    // A signature never overrides a lexicon name: `amount` stays an applicable money candidate.
    expect(must(sinkArg(i, "amount: cents"), "amount")).toMatchObject({ applicability: "APPLICABLE", families: ["money"] });
  });

  it("a value declaration makes a database-write argument value-bearing", () => {
    const i = inv({ ".cdas/lexicon.json": ext([{ ...sig, signature_id: "REPO-SAVE", callee: "repo.save", non_value_properties: [], value_properties: ["note"] }]) });
    expect(must(sinkArg(i, "note"), "note")).toMatchObject({ families: ["unrecognized"], applicability: "APPLICABLE" });
  });

  it("contradictory or duplicate signatures block the extension", () => {
    const both = effectiveLexicon(ext([{ ...sig, value_properties: ["customer"] }]));
    expect(both.extension.status).toBe("BLOCKED");
    expect(both.extension.issues[0]!.message).toMatch(/marks customer as both value and non-value/);
    expect(effectiveLexicon(ext([sig, sig])).extension.issues.map((x) => x.code)).toEqual(["INVALID"]);
    expect(effectiveLexicon(ext([sig])).hash).not.toBe(effectiveLexicon(null).hash);
  });
});

describe("test sources: narrow, evidenced NOT_APPLICABLE; never dropped from inventory or coverage", () => {
  const i = inv();
  const EVIDENCE = "test-path-rules-v1: directory segment 'test/' in 'test/server.test.ts'";

  it("test-only candidates are NOT_APPLICABLE for production envelopes, with the path evidence", () => {
    for (const s of ["amount: 100", "wibble: 3"]) {
      const c = must(sinkArg(i, s, "test/server.test.ts"), s);
      expect(c.applicability).toBe("NOT_APPLICABLE");
      expect(c.applicability_reason).toContain(`test source (${EVIDENCE})`);
      expect(requestOf(i, c)).toBeUndefined();
    }
  });

  it("test files stay in the source inventory, endpoint inventory, analyses and coverage", () => {
    expect(i.inventory.tests).toEqual([{ path: "test/server.test.ts", evidence: EVIDENCE }]);
    const t = i.endpoints.find((e) => e.path === "/test-only/charge")!;
    expect(t).toMatchObject({ origin: "test", origin_evidence: EVIDENCE, method: "POST" });
    expect(i.endpoints.find((e) => e.path === "/health")).toMatchObject({ origin: "production", origin_evidence: null });
    expect(i.coverage.endpoints.discovered).toBe(1);
    expect(i.coverage.test_endpoints.discovered).toBe(1);
    for (const id of ["node.endpoints", "node.values"]) expect(i.analyses.find((a) => a.analysis_id === id)!.units).toContain("test/server.test.ts");
  });
});
