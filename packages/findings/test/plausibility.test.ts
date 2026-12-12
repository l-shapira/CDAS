import { describe, expect, it } from "vitest";
import {
  compareDecimal, ratioDecimal, isDecimal, evaluateValue, validateEnvelope, envelopeCoverage, specRequestFinding,
  answerSpecRequest, isOpen, EnvelopeError, type ValueEnvelope,
} from "../src/index.js";
import { jewelryEnvelope, loc, SUBJ, PROVIDER } from "./fixture.js";

/** Wholesale transfer envelope modeled on the Citi incidents: absurd magnitudes must never execute. */
const transfer: ValueEnvelope = {
  schema: "cdas.value_envelope.v1", envelope_id: "ENV-XFER",
  quantity: { name: "transfer amount", unit: "USD", scale: "major", minor_per_major: null },
  applies_to: [{ field: "Transfer.Amount", sink: "Ledger.Post" }],
  hard: { min: "0.01", max: "5000000000" },
  plausible: [],
  relative: [{ baseline: "account_balance", max_ratio: "10" }, { baseline: "amount_due", max_ratio: "1" }],
  escalation: { above: "1000000", display: ["normalized_amount", "baseline_ratio", "envelope_verdict"] },
  declared_by: "treasury@example.invalid", reason: "treasury policy",
};

describe("exact decimals", () => {
  it("compares exactly at any magnitude; no floats", () => {
    expect(compareDecimal("81000000000000", "5000000000")).toBe(1);
    expect(compareDecimal("0.10", "0.1")).toBe(0);
    expect(compareDecimal("-1", "0.0000001")).toBe(-1);
    expect(compareDecimal("9007199254740993", "9007199254740992")).toBe(1); // beyond double precision
    expect(ratioDecimal("280", "28")).toBe("10.000000");
    expect(ratioDecimal("1", "3", 4)).toBe("0.3333");
    for (const bad of ["1e9", "01", "1.", ".5", " 1", "NaN", "Infinity", "1,000"]) expect(isDecimal(bad)).toBe(false);
  });
});

describe("§34.9 plausibility envelopes", () => {
  it("costume jewelry: $25,000,000 necklace is rejected at the hard ceiling", () => {
    const v = evaluateValue(jewelryEnvelope, "25000000", { category: "costume-jewelry" });
    expect(v.verdict).toBe("REJECT_HARD");
    expect(evaluateValue(jewelryEnvelope, "2500", { category: "costume-jewelry" })).toMatchObject({
      verdict: "REJECT", reasons: ['2500 outside plausible [1, 500] for {"category":"costume-jewelry"}'] });
    expect(evaluateValue(jewelryEnvelope, "2500", { category: "fine-jewelry" }).verdict).toBe("WITHIN");
    expect(evaluateValue(jewelryEnvelope, "25", { category: "costume-jewelry" }).verdict).toBe("WITHIN");
  });

  it("Citi-style $81T credit is REJECT_HARD; evaluation has no approval input to override it", () => {
    expect(evaluateValue(transfer, "81000000000000", {}, { account_balance: "1000", amount_due: "280" }).verdict).toBe("REJECT_HARD");
    expect(evaluateValue.length).toBe(3); // envelope, value, context (+ defaulted baselines); no approvers parameter exists
  });

  it("relative bounds catch the $280 → huge mistake even under the ceiling; escalation gate is explicit", () => {
    const due = { account_balance: "1000000000", amount_due: "280" };
    expect(evaluateValue(transfer, "280", {}, due).verdict).toBe("WITHIN");
    const e = evaluateValue(transfer, "28000", {}, due); // ×100 unit confusion
    expect(e.verdict).toBe("ESCALATE");
    expect(e.ratios.amount_due).toBe("100.000000");
    expect(e.reasons).toContain("28000 is 100.000000× amount_due (280); max 1×");
    expect(evaluateValue(transfer, "2000000", {}, { account_balance: "1000000000", amount_due: "5000000" }).verdict).toBe("ESCALATE");
    expect(evaluateValue(transfer, "280", {}, { account_balance: "1000" }).verdict).toBe("INCONCLUSIVE");
    expect(evaluateValue(transfer, "1", {}, { account_balance: "0", amount_due: "1" }).verdict).toBe("ESCALATE");
  });

  it("unknown or ambiguous context ⇒ NEEDS_SPECIFICATION (CDAS asks, never assumes)", () => {
    expect(evaluateValue(jewelryEnvelope, "10", { category: "watches" }).verdict).toBe("NEEDS_SPECIFICATION");
    expect(evaluateValue(jewelryEnvelope, "10", {}).verdict).toBe("NEEDS_SPECIFICATION");
    expect(evaluateValue(jewelryEnvelope, "ten", { category: "costume-jewelry" }).verdict).toBe("REJECT_HARD");
  });

  it("invalid envelopes are rejected loudly", () => {
    const bad = (o: Partial<ValueEnvelope>) => () => validateEnvelope({ ...transfer, ...o });
    expect(bad({ hard: { min: "10", max: "1" } })).toThrow(EnvelopeError);
    expect(bad({ quantity: { ...transfer.quantity, scale: "minor" } })).toThrow(/minor_per_major/);
    expect(bad({ plausible: [{ when: {}, min: "1", max: "9000000000" }] })).toThrow(/exceeds hard/);
    expect(bad({ relative: [{ baseline: "b", max_ratio: "0" }] })).toThrow(/> 0/);
    expect(bad({ escalation: { above: "6000000000", display: ["normalized_amount", "baseline_ratio", "envelope_verdict"] } })).toThrow(/escalation/);
    expect(bad({ hard: { min: "0", max: "1e9" } })).toThrow();
  });

  it("missing envelope ⇒ blocking specification request + open finding; answering records the declaration", () => {
    const sites = [
      { field: "Product.Price", sink: "Catalog.Save", locations: [loc("src/Catalog.cs", 12)] },
      { field: "Refund.Amount", sink: "Ledger.Post", locations: [loc("src/Refund.cs", 7)] },
    ];
    const cov = envelopeCoverage(sites, [jewelryEnvelope, transfer], "CODE_INSPECTION");
    expect(cov.covered.map((c) => c.envelope_id)).toEqual(["ENV-PRICE"]);
    expect(cov.requests).toHaveLength(1);
    const req = cov.requests[0]!;
    expect(req).toMatchObject({ kind: "VALUE_ENVELOPE", status: "OPEN", raised_at: "CODE_INSPECTION" });
    expect(req.question).toContain("'Refund.Amount'");
    expect(req.question).toContain("CDAS will not assume a range");
    const f = specRequestFinding(req, SUBJ, PROVIDER);
    expect([f.state, isOpen(f), f.spec_request_id]).toEqual(["inconclusive", true, req.request_id]);
    const ans = answerSpecRequest(req, "ANSWERED", { ref: "policy/envelopes/refund.json", sha256: "3".repeat(64), by: "owner@example.invalid" });
    expect(ans.status).toBe("ANSWERED");
    expect(() => answerSpecRequest(ans, "DECLINED", ans.answer!)).toThrow(/already ANSWERED/);
    // Deterministic ids: same site → same request id.
    expect(envelopeCoverage(sites, [jewelryEnvelope], "PLAN").requests.map((r) => r.request_id)).toContain(req.request_id);
  });

  it("two envelopes claiming one site are ambiguous and asked about", () => {
    const dup = { ...jewelryEnvelope, envelope_id: "ENV-PRICE-2" };
    const cov = envelopeCoverage([{ field: "Product.Price", sink: null, locations: [loc("src/C.cs")] }], [jewelryEnvelope, dup], "CODE_INSPECTION");
    expect(cov.ambiguous[0]!.envelope_ids).toEqual(["ENV-PRICE", "ENV-PRICE-2"]);
    expect(cov.requests).toHaveLength(1);
  });
});
