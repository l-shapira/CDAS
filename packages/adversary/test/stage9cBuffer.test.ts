import { describe, expect, it } from "vitest";
import { BUFFER_CONFIG } from "./bufferFixture.js";
import {
  BUFFER_SENTINEL_MEMBER, bufferSentinel, casesHash, compileAdversaryConfig, encodeFields, encodeInt, generateCases, judge,
  type AdversaryConfig, type OracleInput, type PlannedCase, type StepObservation,
} from "../src/index.js";

type Raw = Record<string, unknown>;
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const compile = (raw: unknown): AdversaryConfig => {
  const l = compileAdversaryConfig(raw, ".cdas/adversary.json", null);
  if (l.config === null) throw new Error(l.problems.join("; "));
  return l.config;
};
const bufferCases = (raw: unknown): { cases: PlannedCase[]; skips: string[]; all: PlannedCase[] } => {
  const g = generateCases(compile(raw), { families: ["BUFFER"] });
  return { all: g.cases, cases: g.cases.filter((c) => c.family === "BUFFER"), skips: g.skipped.filter((s) => s.family === "BUFFER").map((s) => s.reason) };
};
const bytesOf = (c: PlannedCase, i: number): Buffer => Buffer.from(c.steps[i]!.body_b64!, "base64");
const DECLARED = "da5a01001000112233445566778899aabbccddeeff";

describe("Stage 9c BUFFER layout encoding", () => {
  it("encodes the declared layout in order, with width, byte order and two's complement", () => {
    expect(encodeFields(compile(BUFFER_CONFIG).binary_formats[0]!.fields).toString("hex")).toBe(DECLARED);
    expect(encodeInt("uint", 4, "le", 0x01020304n).toString("hex")).toBe("04030201");
    expect(encodeInt("int", 2, "be", -2n).toString("hex")).toBe("fffe");
    expect(encodeInt("int", 1, "be", -128n).toString("hex")).toBe("80");
    expect(() => encodeInt("uint", 1, "be", 256n)).toThrow(/does not fit uint8/);
    expect(() => encodeInt("uint", 2, "be", -1n)).toThrow(/does not fit uint16/);
  });

  it("every wire of a request with a declared layout sends the encoded layout with the declared content type", () => {
    const { all } = bufferCases(BUFFER_CONFIG);
    const base = all.find((c) => c.case_id === "BASELINE:frame:baseline")!;
    expect(base.steps[0]!.body).toBeNull();
    expect(bytesOf(base, 0).toString("hex")).toBe(DECLARED);
    expect(Object.entries(base.steps[0]!.headers).find(([k]) => k.toLowerCase() === "content-type")?.[1]).toBe("application/octet-stream");
  });
});

describe("Stage 9c BUFFER case generation", () => {
  const { cases, skips } = bufferCases(BUFFER_CONFIG);
  const table = Object.fromEntries(cases.map((c) => [c.case_id, `${c.expectation}${c.fail_code !== undefined ? ` ${c.fail_code}` : ""}`]));
  const L = "BUFFER_LIMIT_NOT_ENFORCED", M = "BUFFER_MALFORMED_ACCEPTED";

  it("binary: consistent lengths, mismatched lengths, value boundaries, width extremes and truncations, with the decided expectations", () => {
    const f = (k: string): string => `BUFFER:frame:buffer:frame_layout:${k}`;
    expect(Object.fromEntries(Object.entries(table).filter(([k]) => k.startsWith("BUFFER:frame:")))).toEqual({
      [f("magic:width_max")]: "MAY_ACCEPT", [f("magic:width_min")]: "MAY_ACCEPT",
      [f("version:zero")]: "MAY_ACCEPT", [f("version:max_minus_1")]: "SUCCEED", [f("version:max")]: "SUCCEED",
      [f("version:max_plus_1")]: `MUST_REJECT ${L}`, [f("version:width_max")]: `MUST_REJECT ${L}`,
      [f("len:len_0")]: "MAY_ACCEPT", [f("len:len_1")]: "MAY_ACCEPT", [f("len:len_max_minus_1")]: "SUCCEED", [f("len:len_max")]: "SUCCEED",
      [f("len:len_max_plus_1")]: `MUST_REJECT ${L}`,
      [f("len:len_actual_plus_1")]: `MUST_REJECT ${M}`, [f("len:len_actual_minus_1")]: `MUST_REJECT ${M}`, [f("len:len_huge")]: `MUST_REJECT ${M}`,
      [f("empty")]: `MUST_REJECT ${M}`, [f("truncated_header")]: `MUST_REJECT ${M}`, [f("truncated_payload")]: `MUST_REJECT ${M}`,
    });
  });

  it("binary bodies are exact: resized payloads keep the length consistent, mismatches change only the length, truncations cut", () => {
    const c = (k: string): PlannedCase => cases.find((x) => x.case_id === `BUFFER:frame:buffer:frame_layout:${k}`)!;
    const judged = (k: string): string => bytesOf(c(k), 1).toString("hex");
    expect(judged("len:len_max")).toBe(`da5a010040${"00112233445566778899aabbccddeeff".repeat(4)}`);
    expect(judged("len:len_0")).toBe("da5a010000");
    expect(judged("len:len_actual_plus_1")).toBe(DECLARED.replace(/^(da5a01)0010/, "$10011"));
    expect(judged("len:len_huge")).toBe(DECLARED.replace(/^(da5a01)0010/, "$1ffff"));
    expect(judged("version:max_plus_1")).toBe(DECLARED.replace(/^da5a01/, "da5a04"));
    expect(judged("truncated_header")).toBe("da5a0100");
    expect(judged("truncated_payload")).toBe(DECLARED.slice(0, -2));
    expect(judged("empty")).toBe("");
    expect(c("len:len_max_plus_1").test_class).toBe("RESOURCE_LIMIT");
    expect(c("len:len_huge").test_class).toBe("NEGATIVE");
  });

  it("json: count and array resized together, and counts that disagree with the array", () => {
    const j = (k: string): string => `BUFFER:batch:buffer:json:count:${k}`;
    expect(Object.fromEntries(Object.entries(table).filter(([k]) => k.startsWith("BUFFER:batch:")))).toEqual({
      [j("count_0")]: "MAY_ACCEPT", [j("count_1")]: "MAY_ACCEPT", [j("count_max_minus_1")]: "SUCCEED", [j("count_max")]: "SUCCEED",
      [j("count_max_plus_1")]: `MUST_REJECT ${L}`,
      [j("count_actual_plus_1")]: `MUST_REJECT ${M}`, [j("count_actual_minus_1")]: `MUST_REJECT ${M}`, [j("count_huge")]: `MUST_REJECT ${M}`, [j("count_negative")]: `MUST_REJECT ${M}`,
    });
    const body = (k: string, i = 1): unknown => JSON.parse(cases.find((x) => x.case_id === j(k))!.steps[i]!.body!);
    expect(body("count_max")).toEqual({ count: 5, items: [{ v: 1 }, { v: 2 }, { v: 1 }, { v: 2 }, { v: 1 }] });
    expect(body("count_actual_plus_1")).toEqual({ count: 3, items: [{ v: 1 }, { v: 2 }] });
    expect(body("count_negative")).toEqual({ count: -1, items: [{ v: 1 }, { v: 2 }] });
    expect(body("count_0", 0)).toEqual({ count: 2, items: [{ v: 1 }, { v: 2 }], [BUFFER_SENTINEL_MEMBER]: bufferSentinel(j("count_0")) });
    expect(skips.some((s) => /json_lengths '\/count': empty and oversized strings are generated by the BOUNDS family/.test(s))).toBe(true);
  });

  it("every case is [prime with its own sentinel, judged with a readiness re-check, unmodified control]", () => {
    for (const c of cases) {
      expect(c.steps).toHaveLength(3);
      expect(c.judged).toBe(1);
      expect(c.oob).toEqual({ sentinel: bufferSentinel(c.case_id), prime: 0, control: 2 });
      expect(c.oob!.sentinel).toMatch(/^DASOOB[0-9A-F]{10}$/);
      expect(c.steps[1]!.liveness).toBe(true);
      expect(c.steps[0]!.liveness).toBeUndefined();
      const prime = c.steps[0]!.body_b64 !== undefined ? bytesOf(c, 0).toString("latin1") : c.steps[0]!.body!;
      expect(prime).toContain(c.oob!.sentinel);
      expect(c.steps[2]!.body_b64 ?? c.steps[2]!.body).toBe(c.request_id === "frame" ? Buffer.from(DECLARED, "hex").toString("base64") : JSON.stringify(BUFFER_CONFIG.requests[2]!.body));
    }
    const frame = cases.find((c) => c.request_id === "frame")!;
    expect(bytesOf(frame, 0).toString("hex").slice(0, 10)).toBe("da5a010010"); // the sentinel replaces the 16-byte payload; lengths unchanged
  });

  it("the plan is deterministic and covered by the cases hash", () => {
    const again = bufferCases(BUFFER_CONFIG).cases;
    expect(casesHash(again)).toBe(casesHash(cases));
    const moved = clone(cases);
    moved[0]!.oob!.control = 1;
    expect(casesHash(moved)).not.toBe(casesHash(cases));
  });

  it("gaps are recorded skips: no declaration, a struct target, no max, no room for a sentinel", () => {
    const none = clone(BUFFER_CONFIG) as Raw;
    none.binary_formats = [];
    none.json_lengths = [];
    expect(bufferCases(none).skips).toEqual([expect.stringMatching(/^NOT_PERFORMED: no binary_formats or json_lengths are declared/)]);
    const st = clone(BUFFER_CONFIG) as Raw;
    (st.binary_formats as Raw[])[0]!.fields = [
      { kind: "uint", name: "n", width: 1, value: 2 },
      { kind: "struct", name: "pair", length_from: "n", fields: [{ kind: "bytes", name: "ab", value_hex: "0102" }] },
    ];
    const g = bufferCases(st);
    expect(g.skips).toEqual(expect.arrayContaining([
      expect.stringMatching(/length field 'n': consistent length values need a bytes target \('pair' is a struct\)/),
      expect.stringMatching(/OOB_DISCLOSURE for binary format 'frame_layout': no bytes field of at least 16 bytes/),
    ]));
    const n = g.cases.filter((c) => c.request_id === "frame");
    expect(n.map((c) => c.case_id.split(":").slice(4).join(":")).sort()).toEqual(
      ["empty", "n:len_actual_minus_1", "n:len_actual_plus_1", "n:len_huge", "truncated_payload"].sort());
    for (const c of n) expect([c.steps.length, c.judged, c.oob]).toEqual([1, 0, undefined]);
  });

  it("invalid layouts are rejected with a reason", () => {
    const bad = clone(BUFFER_CONFIG) as Raw;
    ((bad.binary_formats as Raw[])[0]!.fields as Raw[])[2]!.value = 15;
    expect(compileAdversaryConfig(bad, "p", null).problems.join(" | ")).toMatch(/field 'payload' is 16 bytes but its length field 'len' declares 15/);
  });
});

/* ---------- oracle ---------- */

const obs = (status: number | null, body = "{}", x: Partial<StepObservation> = {}): StepObservation =>
  ({ status, body, body_bytes: body.length, truncated: false, error: status === null ? "ECONNRESET" : null, target_exited: false, live_after: true, ...x });
function oracle(x: Partial<OracleInput> & Pick<OracleInput, "expectation">): { verdict: string; reasons: string[]; oob: unknown } {
  const r = judge({
    family: "BUFFER", principal: "anon", request: { effect: "read", expect_status: [200], protected_values: [], allowed: ["anon"] },
    observation: obs(400), state_before: null, state_after: null, baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true, ...x,
  });
  return { verdict: r.verdict, reasons: r.reasons, oob: r.evidence.oob };
}

describe("Stage 9c BUFFER oracle (decisions B5a-B5c)", () => {
  const S = "DASOOB0123456789";
  const oob = (control: StepObservation | null, prime: StepObservation | null = obs(200)): NonNullable<OracleInput["oob"]> => ({ sentinel: S, prime, control });

  it("the sentinel in the judged response only is OOB_DISCLOSURE, even when the status alone would pass", () => {
    const r = oracle({ expectation: "MUST_REJECT", fail_code: "BUFFER_MALFORMED_ACCEPTED", observation: obs(400, `{"payload":"xx${S}"}`), oob: oob(obs(200, "{}")) });
    expect(r.verdict).toBe("FAIL");
    expect(r.reasons[0]).toMatch(/^OOB_DISCLOSURE: /);
    expect(r.oob).toEqual({ prime_status: 200, in_judged: true, in_control: false });
    const acc = oracle({ expectation: "MUST_REJECT", fail_code: "BUFFER_MALFORMED_ACCEPTED", observation: obs(200, S), oob: oob(obs(200)) });
    expect([acc.verdict, acc.reasons.map((x) => x.split(":")[0])]).toEqual(["FAIL", ["BUFFER_MALFORMED_ACCEPTED", "OOB_DISCLOSURE"]]);
  });

  it("the sentinel also in the control's response is not attributable; an unanswered control neither", () => {
    const both = oracle({ expectation: "MAY_ACCEPT", observation: obs(200, S), oob: oob(obs(200, S)) });
    expect([both.verdict, both.reasons.at(-1)]).toEqual(["INCONCLUSIVE", expect.stringMatching(/^OOB_NOT_ATTRIBUTABLE: .*returns stored data/)]);
    const noCtl = oracle({ expectation: "MAY_ACCEPT", observation: obs(200, S), oob: oob(obs(null)) });
    expect([noCtl.verdict, noCtl.reasons.at(-1)]).toEqual(["INCONCLUSIVE", expect.stringMatching(/control step got no response/)]);
  });

  it("absence is never proof; a rejected prime means the check was not performed", () => {
    const pass = oracle({ expectation: "MUST_REJECT", observation: obs(400), oob: oob(obs(200)) });
    expect([pass.verdict, pass.reasons.at(-1)]).toEqual(["PASS", expect.stringMatching(/^OOB_DISCLOSURE not observed .*absence is not proof/)]);
    const np = oracle({ expectation: "MUST_REJECT", observation: obs(400), oob: oob(obs(200), obs(400)) });
    expect([np.verdict, np.reasons.at(-1)]).toEqual(["PASS", expect.stringMatching(/^OOB check not performed: the prime step was not accepted \(400\)/)]);
  });

  it("crash and readiness loss FAIL; 5xx FAIL; malformed acceptance FAIL with its code; SUCCEED needs a declared status", () => {
    const v = (x: Partial<OracleInput> & Pick<OracleInput, "expectation">): string => { const r = oracle(x); return `${r.verdict} ${r.reasons[0]!.split(":")[0]}`; };
    expect(v({ expectation: "MAY_ACCEPT", observation: obs(null, "", { target_exited: true }) })).toBe("FAIL SERVER_CRASH");
    expect(v({ expectation: "MAY_ACCEPT", observation: obs(200, "{}", { live_after: false, live_exited: true }) })).toBe("FAIL READINESS_LOST");
    expect(v({ expectation: "MAY_ACCEPT", observation: obs(200, "{}", { live_after: true, live_status: 503, ready_status: 200 }) })).toBe("FAIL READINESS_LOST");
    expect(v({ expectation: "MAY_ACCEPT", observation: obs(200, "{}", { live_after: false }) })).toBe("INCONCLUSIVE READINESS_UNANSWERED");
    expect(v({ expectation: "MAY_ACCEPT", observation: obs(null, "", { error: "TIMEOUT", live_after: false, live_exited: true }) })).toBe("FAIL READINESS_LOST");
    expect(v({ expectation: "MAY_ACCEPT", observation: obs(null, "", { error: "TIMEOUT", live_after: false }) })).toBe("INCONCLUSIVE READINESS_UNANSWERED");
    expect(v({ expectation: "MAY_ACCEPT", observation: obs(null, "", { error: "TIMEOUT", live_after: true }) })).toBe("INCONCLUSIVE NO_RESPONSE");
    expect(v({ expectation: "MAY_ACCEPT", observation: obs(500) })).toBe("FAIL SERVER_ERROR");
    expect(v({ expectation: "MUST_REJECT", fail_code: "BUFFER_MALFORMED_ACCEPTED", observation: obs(200) })).toBe("FAIL BUFFER_MALFORMED_ACCEPTED");
    expect(v({ expectation: "MUST_REJECT", fail_code: "BUFFER_LIMIT_NOT_ENFORCED", observation: obs(200) })).toBe("FAIL BUFFER_LIMIT_NOT_ENFORCED");
    expect(v({ expectation: "SUCCEED", observation: obs(400) })).toBe("INCONCLUSIVE status 400 is not one of the declared success statuses [200]; the declaration may be stale or the fixture state differs");
    expect(v({ expectation: "SUCCEED", observation: obs(200) })).toBe("PASS status 200 is a declared success status");
  });
});
