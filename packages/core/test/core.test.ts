import { describe, expect, it } from "vitest";
import {
  canonicalJson, hashJson, sha256Hex, createRng, fixedClock, recordedClock, ExternalVariableLog,
  assertDeterministic, StatusSchema, toJsonSchema,
} from "../src/index.js";

describe("canonical JSON + hashing", () => {
  it("sorts keys and is insertion-order independent", () => {
    expect(canonicalJson({ b: 1, a: { d: 2, c: [3, { z: 1, y: 2 }] } })).toBe('{"a":{"c":[3,{"y":2,"z":1}],"d":2},"b":1}');
    expect(hashJson({ a: 1, b: 2 })).toBe(hashJson({ b: 2, a: 1 }));
  });
  it("rejects unstable values", () => {
    expect(() => canonicalJson({ a: undefined })).toThrow();
    expect(() => canonicalJson(NaN)).toThrow();
    expect(() => canonicalJson(new Date(0))).toThrow();
    expect(() => canonicalJson(1n)).toThrow();
  });
  it("sha256 known vector", () => {
    expect(sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });
});

describe("seeded RNG", () => {
  it("same seed -> same sequence; different seed differs", () => {
    const a = createRng("s"), b = createRng("s"), c = createRng("t");
    const sa = Array.from({ length: 8 }, () => a.next());
    expect(Array.from({ length: 8 }, () => b.next())).toEqual(sa);
    expect(Array.from({ length: 8 }, () => c.next())).not.toEqual(sa);
    expect(sa.every((x) => x >= 0 && x < 1)).toBe(true);
  });
  it("int stays in range", () => {
    const r = createRng("x");
    for (let i = 0; i < 200; i++) { const n = r.int(3, 5); expect(n >= 3 && n <= 5).toBe(true); }
  });
});

describe("clock", () => {
  it("records readings as external variables", () => {
    const log = new ExternalVariableLog();
    recordedClock(fixedClock("2026-01-01T00:00:00.000Z"), log).nowIso();
    expect(log.list()).toEqual([{ name: "clock.now", value: "2026-01-01T00:00:00.000Z", source: "clock" }]);
  });
});

describe("determinism harness", () => {
  it("passes for pure ops and fails for non-deterministic ones", async () => {
    await assertDeterministic(() => ({ x: hashJson([1, 2]) }));
    let n = 0;
    await expect(assertDeterministic(() => ({ n: n++ }))).rejects.toThrow(/Non-deterministic/);
  });
  it("normalizer can strip declared volatile fields", async () => {
    let n = 0;
    await assertDeterministic(() => ({ n: n++, v: 1 }), ({ v }) => ({ v }));
  });
});

describe("schemas", () => {
  it("exports stable JSON Schema", async () => {
    const s = await assertDeterministic(() => toJsonSchema(StatusSchema));
    expect(s.type).toBe("object");
  });
});
