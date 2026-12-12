import { describe, expect, it } from "vitest";
import {
  verifyEnvelopeBoundsProperty,
  verifySerializationPreservationProperty,
  type ValueEnvelopeSpec,
} from "../src/property-checks.js";
import { compareDecimal } from "@cdas/findings";

describe("Stage 10 §34.9 Property-Based Invariant Verification", () => {
  const sampleEnvelope: ValueEnvelopeSpec = {
    declaration_id: "DECL-TRANSFER-LIMIT",
    field: "amount",
    min: "0.01",
    max: "10000.00",
    unit: "USD",
  };

  describe("Out-of-Envelope Rejection Property", () => {
    it("passes when all out-of-envelope values are strictly rejected without side effects", () => {
      let sideEffectCounter = 0;
      const validator = (val: string) => {
        const inBounds = compareDecimal(val, sampleEnvelope.min) >= 0 && compareDecimal(val, sampleEnvelope.max) <= 0;
        if (inBounds) {
          sideEffectCounter++;
          return { accepted: true, side_effect_occurred: true };
        }
        return { accepted: false, side_effect_occurred: false };
      };

      const result = verifyEnvelopeBoundsProperty(sampleEnvelope, validator, "fixed-test-seed", 50);
      expect(result.status).toBe("PASS");
      expect(result.iterations).toBe(50);
      expect(sideEffectCounter).toBeGreaterThanOrEqual(2);
      expect(result.counterexample).toBeUndefined();
    });

    it("captures counterexample when an out-of-envelope value is accepted", () => {
      // Flawed validator: accepts negative numbers
      const flawedValidator = (val: string) => {
        const num = parseFloat(val);
        if (num < 0) {
          return { accepted: true, side_effect_occurred: false };
        }
        const inBounds = compareDecimal(val, sampleEnvelope.min) >= 0 && compareDecimal(val, sampleEnvelope.max) <= 0;
        return { accepted: inBounds, side_effect_occurred: false };
      };

      const result = verifyEnvelopeBoundsProperty(sampleEnvelope, flawedValidator, "fixed-test-seed", 50);
      expect(result.status).toBe("FAIL");
      expect(result.counterexample).toBeDefined();
      expect(result.counterexample?.error).toContain("out-of-envelope value");
      expect(result.counterexample?.value).toBeDefined();
    });

    it("captures counterexample when an out-of-envelope value triggers side effects", () => {
      // Flawed validator: rejects out-of-envelope but has side-effects (e.g. logging/state leak)
      const leakyValidator = (val: string) => {
        const inBounds = compareDecimal(val, sampleEnvelope.min) >= 0 && compareDecimal(val, sampleEnvelope.max) <= 0;
        return { accepted: inBounds, side_effect_occurred: true };
      };

      const result = verifyEnvelopeBoundsProperty(sampleEnvelope, leakyValidator, "fixed-test-seed", 50);
      expect(result.status).toBe("FAIL");
      expect(result.counterexample?.error).toContain("unauthorized side-effects");
    });
  });

  describe("Serialization Round-Trip Invariance Property", () => {
    it("passes when serialization and deserialization preserve amount and unit exactly", () => {
      const serializer = (amount: string, unit: string) => JSON.stringify({ a: amount, u: unit });
      const deserializer = (payload: string) => {
        const p = JSON.parse(payload);
        return { amount: p.a, unit: p.u };
      };

      const result = verifySerializationPreservationProperty(
        ["USD", "EUR", "GBP", "JPY"],
        serializer,
        deserializer,
        "serialize-test-seed",
        50,
      );
      expect(result.status).toBe("PASS");
      expect(result.iterations).toBe(50);
      expect(result.counterexample).toBeUndefined();
    });

    it("captures counterexample when float rounding alters decimal precision", () => {
      // Flawed serializer that rounds or truncates to 2 decimal places
      const lossySerializer = (amount: string, unit: string) => JSON.stringify({ a: (parseFloat(amount)).toFixed(2), u: unit });
      const lossyDeserializer = (payload: string) => {
        const p = JSON.parse(payload);
        return { amount: String(p.a), unit: p.u };
      };

      const result = verifySerializationPreservationProperty(
        ["USD"],
        lossySerializer,
        lossyDeserializer,
        "precision-loss-seed",
        50,
      );
      expect(result.status).toBe("FAIL");
      expect(result.counterexample).toBeDefined();
      expect(result.counterexample?.error).toContain("round-trip discrepancy");
    });
  });

  describe("Deterministic Replay", () => {
    it("produces identical evaluations and iterations for identical seed", () => {
      const validator = (val: string) => {
        const inBounds = compareDecimal(val, sampleEnvelope.min) >= 0 && compareDecimal(val, sampleEnvelope.max) <= 0;
        return { accepted: inBounds, side_effect_occurred: inBounds };
      };

      const run1 = verifyEnvelopeBoundsProperty(sampleEnvelope, validator, "fixed-seed-42", 25);
      const run2 = verifyEnvelopeBoundsProperty(sampleEnvelope, validator, "fixed-seed-42", 25);
      expect(run1).toEqual(run2);
    });
  });
});
