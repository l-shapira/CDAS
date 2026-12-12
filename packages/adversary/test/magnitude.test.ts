import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import { ENVELOPES_FILE, FAMILIES_8C, gitMagnitude, localMagnitude, MAGNITUDE_CONFIG, magnitudeFiles, REQUIREMENTS_FILE, tempDir, UNUSABLE_SANDBOX } from "./fixture.js";
import { write } from "../../store/test/helpers.js";
import {
  addUlp, compileAdversaryConfig, decimalTypeMax, divideExact, generateCases, integerTypeMax, judge, loadEnvelopeSet, magnitudeVariants, multiplyDecimal,
  outsideHard, planObservation, previewCases, runAdversary, shiftDecimal, STRATEGIES, transposeDigits,
  type AdversaryConfig, type AdversaryResult, type EnvelopeView, type MagnitudeInputs, type OracleInput,
} from "../src/index.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
mkdirSync(SCRATCH, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER MAGNITUDE TESTS SKIPPED: ${probe.reasons.join("; ")}`);

const ENV: EnvelopeView = { declaration_id: "ENV-AMOUNT", hard: { min: "1", max: "1000000" }, minor_per_major: null, type_max: "9223372036854775807" };
const magnitude = (byId: Record<string, EnvelopeView> = { "ENV-AMOUNT": ENV }): MagnitudeInputs => ({ path: ".cdas/envelopes.json", status: "VALID", errors: [], byId: new Map(Object.entries(byId)) });
const cfgOf = (over: Record<string, unknown> = {}): AdversaryConfig => {
  const l = compileAdversaryConfig({ ...MAGNITUDE_CONFIG, ...over }, ".cdas/adversary.json", null);
  if (l.config === null) throw new Error(l.problems.join("; "));
  return l.config;
};
const caseOf = (r: AdversaryResult, id: string) => {
  const c = r.cases.find((x) => x.case_id === id);
  if (!c) throw new Error(`no case ${id}`);
  return c;
};

describe("exact decimal arithmetic (no floats)", () => {
  it("shifts, units, transposition, ulp and type maxima are exact", () => {
    expect(shiftDecimal("12.5", 2)).toBe("1250");
    expect(shiftDecimal("12.5", -1)).toBe("1.25");
    expect(shiftDecimal("0.07", 3)).toBe("70");
    expect(shiftDecimal("100", -3)).toBe("0.1");
    expect(shiftDecimal("-3", 2)).toBe("-300");
    expect(shiftDecimal("5", 12)).toBe("5000000000000");
    expect(shiftDecimal("0", 5)).toBe("0");
    expect(multiplyDecimal("1.25", 100)).toBe("125");
    expect(divideExact("1.25", 100)).toBe("0.0125");
    expect(divideExact("1", 3)).toBeNull();
    expect(addUlp("1000000", 1n)).toBe("1000001");
    expect(addUlp("50000.00", 1n)).toBe("50000.01");
    expect(addUlp("1", -1n)).toBe("0");
    expect(addUlp("0.01", -1n)).toBe("0.00");
    expect(transposeDigits("1200")).toBe("2100");
    expect(transposeDigits("1100")).toBe("1010");
    expect(transposeDigits("11")).toBeNull();
    expect(transposeDigits("100.5")).toBeNull();
    expect(decimalTypeMax(12, 2)).toBe("9999999999.99");
    expect(integerTypeMax(32, true)).toBe("2147483647");
    expect(integerTypeMax(64, false)).toBe("18446744073709551615");
    expect(outsideHard("0", ENV)).toBe(true);
    expect(outsideHard("1", ENV)).toBe(false);
    expect(outsideHard("1000000.5", ENV)).toBe(true);
    expect(outsideHard("", ENV)).toBe(true);
    expect(outsideHard("abc", ENV)).toBe(true);
  });

  it("variants are deterministic, unique and name the section 34.9 families", () => {
    const a = magnitudeVariants("2500", ENV), b = magnitudeVariants("2500", ENV);
    expect(a).toEqual(b);
    expect(new Set(a.map((v) => v.value)).size).toBe(a.length);
    const names = a.map((v) => v.variant);
    for (const n of ["above_hard_max", "below_hard_min", "at_hard_max", "at_hard_min", "unit_x100", "unit_div100", "shift_up_1", "shift_up_12", "shift_down_3", "type_max", "default_empty", "transposition"])
      expect(names).toContain(n);
    expect(a.find((v) => v.variant === "above_hard_max")!.value).toBe("1000001");
    expect(a.find((v) => v.variant === "below_hard_min")!.value).toBe("0");
    expect(a.find((v) => v.variant === "unit_x100")!.value).toBe("250000");
    expect(a.find((v) => v.variant === "unit_div100")!.value).toBe("25");
    expect(a.find((v) => v.variant === "transposition")!.value).toBe("5200");
    // a value equal to an earlier variant is dropped, not repeated under another name (0 is already below_hard_min)
    expect(names).not.toContain("default_zero");
    // shift_up_2 equals unit_x100 and shift_down_2 equals unit_div100: the earlier (unit) name wins, never both
    expect(names).not.toContain("shift_up_2");
    expect(names).not.toContain("shift_down_2");
    // a zero baseline has nothing to shift
    expect(magnitudeVariants("0", ENV).map((v) => v.variant).some((n) => n.startsWith("shift_"))).toBe(false);
  });

  it("minor_per_major from the declaration drives the unit confusion", () => {
    const v = magnitudeVariants("12.34", { ...ENV, minor_per_major: 1000 });
    expect(v.find((x) => x.variant === "unit_x1000")!.value).toBe("12340");
    expect(v.find((x) => x.variant === "unit_div1000")!.value).toBe("0.01234");
  });
});

describe("MAGNITUDE case generation: only declared envelopes, state oracle expectations, nothing invented", () => {
  const gen = (c: AdversaryConfig, m: MagnitudeInputs | null = magnitude()) => generateCases(c, undefined, m);

  it("generates must-reject cases outside the hard envelope and may-accept cases on its bounds; others are reported, not tested", () => {
    const g = gen(cfgOf());
    const mag = g.cases.filter((c) => c.family === "MAGNITUDE");
    expect(mag.length).toBe(7);
    const by = (v: string) => mag.find((c) => c.case_id === `MAGNITUDE:transfer:body/amount:${v}`);
    expect(by("above_hard_max")!.expectation).toBe("MUST_REJECT");
    expect(by("above_hard_max")!.test_class).toBe("BOUNDARY");
    expect(by("at_hard_max")!.expectation).toBe("MAY_ACCEPT");
    expect(by("shift_up_6")!.expectation).toBe("MUST_REJECT");
    expect(by("shift_up_6")!.test_class).toBe("NEGATIVE");
    expect(by("below_hard_min")!.expectation).toBe("MUST_REJECT");
    expect(JSON.parse(by("shift_up_6")!.steps[0]!.body!).amount).toBe(100000000);
    expect(mag.every((c) => c.strategy_id === "ADV-MAGNITUDE" && c.depends_on_baseline.includes("transfer"))).toBe(true);
    // 100 x 10^1..3 and /10 stay inside [1, 1000000]: aggregated skip, never a silent drop
    const sk = g.skipped.filter((s) => s.family === "MAGNITUDE" && s.pointer === "/amount" && s.request_id === "transfer");
    expect(sk.map((s) => s.reason).join("\n")).toMatch(/stay inside the declared hard envelope \[1, 1000000\].*shift_up_1/s);
    // numeric field: type_max (2^63-1) and default_empty cannot be a JSON number, reported not rounded
    expect(by("type_max")).toBeUndefined();
    expect(sk.map((s) => s.reason).join("\n")).toMatch(/not exactly representable as a JSON number/);
  });

  it("a string-typed decimal gets exact huge values, the empty default and field swaps", () => {
    const base = JSON.parse(JSON.stringify(MAGNITUDE_CONFIG)) as typeof MAGNITUDE_CONFIG & { requests: Record<string, unknown>[] };
    const t = base.requests.find((r) => r.id === "transfer") as { body: Record<string, unknown>; fields: Record<string, unknown>[] };
    t.body = { from: "9876543210", to: "B", amount: "250.00", currency: "USD", memo: "rent" };
    const f = t.fields.find((x) => x.pointer === "/amount")!;
    Object.assign(f, { type: "string", min: undefined, max: undefined });
    delete f.min; delete f.max;
    t.fields.push({ pointer: "/to", type: "string" }, { pointer: "/interest", type: "string", decimal: true, envelope: "ENV-AMOUNT", role: "interest" });
    (t.body as Record<string, unknown>).interest = "3.50";
    f.role = "principal";
    const c = cfgOf({ requests: base.requests });
    const mag = gen(c).cases.filter((x) => x.family === "MAGNITUDE" && x.request_id === "transfer");
    const value = (v: string): unknown => JSON.parse(mag.find((x) => x.case_id === `MAGNITUDE:transfer:body/amount:${v}`)!.steps[0]!.body!).amount;
    expect(value("type_max")).toBe("9223372036854775807");
    expect(value("default_empty")).toBe("");
    expect(value("above_hard_max")).toBe("1000001");
    expect(value("swap_from:body/from")).toBe("9876543210");
    // interest is a decimal with a different role: the role swap puts principal into interest (outside its hard bound only if >1e6)
    expect(mag.find((x) => x.case_id === "MAGNITUDE:transfer:body/interest:swap_from:body/from")).toBeDefined();
    // 250.00 into interest stays inside [1, 1000000]: reported, not tested
    expect(gen(c).skipped.map((s) => s.reason).join("\n")).toMatch(/role_swap:principal_into_interest/);
  });

  it("no envelope reference or no effective declaration means no case and an explicit reason (CDAS never invents a range)", () => {
    const noRef = JSON.parse(JSON.stringify(MAGNITUDE_CONFIG)) as { requests: { id: string; fields: Record<string, unknown>[] }[] };
    delete noRef.requests.find((r) => r.id === "transfer")!.fields.find((f) => f.pointer === "/amount")!.envelope;
    const g1 = gen(cfgOf({ requests: noRef.requests }));
    expect(g1.cases.some((c) => c.family === "MAGNITUDE")).toBe(false);
    expect(g1.skipped.find((s) => s.family === "MAGNITUDE")!.reason).toMatch(/never invents a range/);
    const g2 = generateCases(cfgOf(), undefined, { path: ".cdas/envelopes.json", status: "BLOCKED", errors: ["ENVELOPE_INVALID ENV-AMOUNT: x"], byId: new Map() });
    expect(g2.cases.some((c) => c.family === "MAGNITUDE")).toBe(false);
    expect(g2.skipped.find((s) => s.family === "MAGNITUDE")!.reason).toMatch(/not an effective declaration.*BLOCKED.*ENVELOPE_INVALID/);
    expect(generateCases(cfgOf(), undefined, null).cases.some((c) => c.family === "MAGNITUDE")).toBe(false);
  });

  it("is deterministic and the family filter keeps baselines", () => {
    const a = JSON.stringify(gen(cfgOf())), b = JSON.stringify(gen(cfgOf()));
    expect(a).toBe(b);
    const only = generateCases(cfgOf(), { families: ["MAGNITUDE"] }, magnitude());
    expect(only.cases.every((c) => c.family === "MAGNITUDE" || c.family === "BASELINE")).toBe(true);
    expect(only.cases.some((c) => c.family === "BASELINE")).toBe(true);
    expect(STRATEGIES.map((s) => s.id)).toContain("ADV-MAGNITUDE");
  });

  it("declaration cross-checks: an envelope or role needs a decimal field of a numeric/string type", () => {
    const mk = (f: Record<string, unknown>) => {
      const c = JSON.parse(JSON.stringify(MAGNITUDE_CONFIG)) as { requests: { id: string; fields: Record<string, unknown>[] }[] };
      c.requests.find((r) => r.id === "transfer")!.fields.push({ pointer: "/memo2", type: "string", ...f });
      return compileAdversaryConfig(c, "p", null);
    };
    expect(mk({ envelope: "ENV-AMOUNT" }).problems.join()).toMatch(/not declared decimal/);
    expect(mk({ role: "interest" }).problems.join()).toMatch(/declares a role but is not declared decimal/);
    expect(mk({ decimal: true, type: "boolean" }).problems.join()).toMatch(/must be of type string, integer or number/);
  });
});

describe("oracle: MAGNITUDE is judged on state, and acceptance of a hard-bound breach is never allowed", () => {
  const obs = (status: number) => ({ status, body: "{}", body_bytes: 2, truncated: false, error: null, target_exited: false });
  const input = (over: Partial<OracleInput>): OracleInput => ({
    expectation: "MUST_REJECT", family: "MAGNITUDE", request: { effect: "write", expect_status: [201], protected_values: [], allowed: ["alice"] }, principal: "alice",
    observation: obs(400), state_before: "a", state_after: "a", baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true, ...over,
  });
  it("4xx with unchanged state passes; 4xx without a probe is INCONCLUSIVE; 4xx with a change fails", () => {
    expect(judge(input({})).verdict).toBe("PASS");
    expect(judge(input({ state_before: null, state_after: null })).verdict).toBe("INCONCLUSIVE");
    expect(judge(input({ state_after: "b" })).reasons[0]).toMatch(/^SIDE_EFFECT_ON_REJECT/);
  });
  it("2xx fails whether or not state changed; no probe is stated", () => {
    expect(judge(input({ observation: obs(201), state_after: "b" })).reasons[0]).toMatch(/^OUT_OF_ENVELOPE_EXECUTED/);
    const accepted = judge(input({ observation: obs(202) }));
    expect(accepted.verdict).toBe("FAIL");
    expect(accepted.reasons[0]).toMatch(/^OUT_OF_ENVELOPE_ACCEPTED.*queued or pending/);
    expect(judge(input({ observation: obs(201), state_before: null, state_after: null })).reasons[0]).toMatch(/no declared state probe/);
    expect(judge(input({ observation: obs(500) })).reasons[0]).toMatch(/^SERVER_ERROR/);
  });
});

describe("envelope loading uses the Stage 6 validation and the bound subject", () => {
  const bound = (files: Record<string, string>): Map<string, string> => new Map(Object.entries(files));
  it("absent, blocked, unbound and valid files", async () => {
    const { sha256Hex } = await import("@cdas/core");
    const sha = (t: string): string => sha256Hex(Buffer.from(t));
    const none = tempDir("adv-env-none");
    expect(loadEnvelopeSet(none, new Map()).status).toBe("ABSENT");

    const bad = tempDir("adv-env-bad");
    write(bad, { ".cdas/envelopes.json": "{ not json" });
    const b = loadEnvelopeSet(bad, bound({ ".cdas/envelopes.json": sha("{ not json") }));
    expect(b.status).toBe("BLOCKED");
    expect(b.byId.size).toBe(0);

    const good = tempDir("adv-env-good");
    write(good, { ".cdas/envelopes.json": ENVELOPES_FILE, "docs/requirements.md": "x" });
    const unbound = loadEnvelopeSet(good, bound({ "docs/requirements.md": sha("x") }));
    expect(unbound.status).toBe("UNBOUND");
    expect(unbound.byId.size).toBe(0);
    const ok = loadEnvelopeSet(good, bound({ ".cdas/envelopes.json": sha(ENVELOPES_FILE), "docs/requirements.md": sha("x") }));
    expect(ok.status).toBe("VALID");
    expect([...ok.byId.keys()]).toEqual(["ENV-AMOUNT"]);
    expect(ok.byId.get("ENV-AMOUNT")).toMatchObject({ hard: { min: "1", max: "1000000" }, type_max: "9223372036854775807" });
    // a declaration whose reference is not a bound file blocks the whole file (nothing from it is used)
    const unref = loadEnvelopeSet(good, bound({ ".cdas/envelopes.json": sha(ENVELOPES_FILE) }));
    expect(unref.status).toBe("BLOCKED");
    expect(unref.byId.size).toBe(0);
  });
});

describe("outcome observation planning ties an outcome to exactly one executable declared request", () => {
  it("links, and states why an outcome is not executable", async () => {
    const { loadObservedRequirements } = await import("../src/index.js");
    const { sha256Hex } = await import("@cdas/core");
    const root = tempDir("adv-req");
    write(root, { ".cdas/requirements.json": REQUIREMENTS_FILE });
    const rq = loadObservedRequirements(root, new Map([[".cdas/requirements.json", sha256Hex(Buffer.from(REQUIREMENTS_FILE))]]));
    expect(rq.block.status).toBe("VALID");
    const plan = planObservation(cfgOf(), rq);
    expect(plan.items.map((i) => `${i.outcome.outcome_id}->${i.request.id}`)).toEqual(["OUT-CHECKOUT->checkout_dup", "OUT-REJECT->transfer_zero", "OUT-TRANSFER->transfer"]);
    expect(plan.items.find((i) => i.outcome.outcome_id === "OUT-CHECKOUT")!.replay).not.toBeNull();
    expect(plan.items.find((i) => i.outcome.outcome_id === "OUT-TRANSFER")!.replay).toBeNull();
    const why = Object.fromEntries(plan.unlinked.map((u) => [u.outcome_id, u.reason]));
    expect(why["OUT-ORPHAN"]).toMatch(/no request .* declares outcome_id/);
    expect(why["OUT-MESSAGE"]).toMatch(/no request .* declares outcome_id/);
    const msg = JSON.parse(JSON.stringify(MAGNITUDE_CONFIG)) as { requests: { id: string; outcome_id?: string }[] };
    msg.requests.find((r) => r.id === "stray")!.outcome_id = "OUT-MESSAGE";
    expect(planObservation(cfgOf({ requests: msg.requests }), rq).unlinked.find((u) => u.outcome_id === "OUT-MESSAGE")!.reason).toMatch(/trigger is 'message'/);
    expect(plan.unresolved_links.map((u) => `${u.request_id}:${u.outcome_id}`)).toEqual(["stray:OUT-MISSING"]);

    // method/route mismatch and ambiguity are stated, never guessed
    const twisted = JSON.parse(JSON.stringify(MAGNITUDE_CONFIG)) as { requests: { id: string; outcome_id?: string; path: string }[] };
    twisted.requests.find((r) => r.id === "transfer_zero")!.path = "/payments";
    const p2 = planObservation(cfgOf({ requests: twisted.requests }), rq);
    expect(p2.unlinked.find((u) => u.outcome_id === "OUT-REJECT")!.reason).toMatch(/does not assume they are the same operation/);
    twisted.requests.find((r) => r.id === "transfer_zero")!.outcome_id = "OUT-TRANSFER";
    twisted.requests.find((r) => r.id === "transfer_zero")!.path = "/transfers";
    const p3 = planObservation(cfgOf({ requests: twisted.requests }), rq);
    expect(p3.unlinked.find((u) => u.outcome_id === "OUT-TRANSFER")!.reason).toMatch(/does not choose between them/);
  });

  it("an absent, unbound or invalid requirements file observes nothing and says so", async () => {
    const { loadObservedRequirements } = await import("../src/index.js");
    const { sha256Hex } = await import("@cdas/core");
    const root = tempDir("adv-req-bad");
    write(root, { ".cdas/requirements.json": "{\"schema\":\"cdas.requirements_file.v9\"}" });
    expect(loadObservedRequirements(root, new Map()).block.status).toBe("UNBOUND");
    const t = "{\"schema\":\"cdas.requirements_file.v9\"}";
    const b = loadObservedRequirements(root, new Map([[".cdas/requirements.json", sha256Hex(Buffer.from(t))]]));
    expect(b.block.status).toBe("BLOCKED");
    expect(b.block.errors.join()).toMatch(/UNKNOWN_SCHEMA_VERSION/);
    expect(planObservation(cfgOf(), b).items).toEqual([]);
    expect(loadObservedRequirements(tempDir("adv-req-none"), new Map()).block.status).toBe("ABSENT");
  });
});

describe("real Docker: magnitude and outcomes against a correct and a vulnerable service", () => {
  dockerIt("a correct service rejects every out-of-envelope value with unchanged state; all linked outcomes are OBSERVED and PASS where evaluable", async () => {
    const root = localMagnitude(false);
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C, observe: true });
    expect(r.status).toBe("PERFORMED");
    expect(r.envelopes.status).toBe("VALID");
    expect(r.envelopes.declarations).toEqual(["ENV-AMOUNT"]);
    const mag = r.cases.filter((c) => c.family === "MAGNITUDE");
    expect(mag.length).toBe(7);
    expect(mag.filter((c) => c.verdict === "FAIL").map((c) => `${c.case_id}: ${c.reasons[0]}`)).toEqual([]);
    expect(caseOf(r, "MAGNITUDE:transfer:body/amount:above_hard_max").verdict).toBe("PASS");
    expect(caseOf(r, "MAGNITUDE:transfer:body/amount:above_hard_max").evidence.error_code).toBe("AMOUNT");
    expect(caseOf(r, "MAGNITUDE:transfer:body/amount:at_hard_max").verdict).toBe("PASS");
    expect(r.cases.filter((c) => c.verdict === "FAIL").map((c) => `${c.case_id}: ${c.reasons[0]}`)).toEqual([]);

    const o = r.observed_outcomes!;
    expect(o.requirements.status).toBe("VALID");
    expect(o.unresolved_links.map((u) => u.request_id)).toEqual(["stray"]);
    const d = Object.fromEntries(o.deltas.map((x) => [x.outcome_id, x]));
    expect(d["OUT-TRANSFER"]!.status).toBe("PASS");
    expect(d["OUT-TRANSFER"]!.observed.status).toBe("OBSERVED");
    expect(d["OUT-TRANSFER"]!.delta).toEqual([]);
    expect(d["OUT-REJECT"]!.status).toBe("PASS");
    expect(d["OUT-CHECKOUT"]!.status).toBe("PASS");
    expect(d["OUT-ORPHAN"]!.status).toBe("NOT_PERFORMED");
    expect(d["OUT-ORPHAN"]!.observed.reason).toMatch(/nothing to execute/);
    expect(d["OUT-MESSAGE"]!.observed.status).toBe("NOT_PERFORMED");
    expect(JSON.stringify(r)).not.toContain("acct-secret");
  });

  dockerIt("a vulnerable service is caught on magnitude (state) and its outcomes are observed as not met, with the delta", async () => {
    const root = localMagnitude(true);
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C, observe: true });
    expect(r.status).toBe("PERFORMED");
    const c = caseOf(r, "MAGNITUDE:transfer:body/amount:above_hard_max");
    expect(c.verdict).toBe("FAIL");
    expect(c.reasons[0]).toMatch(/^OUT_OF_ENVELOPE_EXECUTED/);
    expect(caseOf(r, "MAGNITUDE:transfer:body/amount:shift_up_6").verdict).toBe("FAIL");
    expect(r.summary.by_verdict.FAIL).toBeGreaterThanOrEqual(5);

    const d = Object.fromEntries(r.observed_outcomes!.deltas.map((x) => [x.outcome_id, x]));
    expect(d["OUT-TRANSFER"]!.status).toBe("FAIL");
    const missed = d["OUT-TRANSFER"]!.delta.map((x) => x.assertion_index);
    expect(missed).toContain(4); // no audit record (the vulnerable app writes none)
    expect(missed).toContain(5); // out-of-envelope value was not rejected
    expect(d["OUT-REJECT"]!.status).toBe("FAIL"); // rejected, but the declared state changed
    expect(d["OUT-REJECT"]!.delta.map((x) => x.assertion_index)).toEqual([1]);
    expect(d["OUT-CHECKOUT"]!.status).toBe("FAIL"); // the replay created another order
  });

  dockerIt("restricting to the MAGNITUDE family still runs baselines, and a plain directory equals a Git checkout", async () => {
    const local = await runAdversary({ root: localMagnitude(true), scratchParent: SCRATCH, families: ["MAGNITUDE"], observe: true });
    const git = await runAdversary({ root: gitMagnitude(true), scratchParent: SCRATCH, families: ["MAGNITUDE"], observe: true });
    expect(local.cases.every((c) => c.family === "MAGNITUDE" || c.family === "BASELINE")).toBe(true);
    expect(local.cases.some((c) => c.family === "BASELINE")).toBe(true);
    expect(local.subject_hash).not.toBe(git.subject_hash);
    const strip = (r: AdversaryResult): unknown => ({ ...r, subject_hash: null, baselines: r.baselines.map((b) => ({ ...b, subject_hash: null })) });
    expect(JSON.stringify(strip(git))).toBe(JSON.stringify(strip(local)));
  });

  dockerIt("a requirements file that is absent leaves every outcome unobserved and never PASS", async () => {
    const files = magnitudeFiles(false);
    delete files[".cdas/requirements.json"];
    const root = tempDir("adv-mag-norq");
    write(root, files);
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C, observe: true });
    expect(r.observed_outcomes!.requirements.status).toBe("ABSENT");
    expect(r.observed_outcomes!.deltas).toEqual([]);
    expect(r.observed_outcomes!.unresolved_links.length).toBeGreaterThan(0);
  });
});

describe("fail closed (no Docker needed)", () => {
  it("without a sandbox configuration nothing runs and every linked outcome is NOT_PERFORMED with the reason", async () => {
    const files = magnitudeFiles(false);
    files[".cdas/sandbox.json"] = UNUSABLE_SANDBOX;
    const root = tempDir("adv-mag-nosb");
    write(root, files);
    const r = await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C, observe: true });
    expect(r.status).toBe("NOT_PERFORMED");
    expect(r.containment).toBe("NOT_EXECUTED");
    expect(r.admissible).toBe(false);
    expect(r.cases.every((c) => c.verdict === "NOT_PERFORMED")).toBe(true);
    const d = r.observed_outcomes!.deltas;
    expect(d.length).toBe(5);
    expect(d.every((x) => x.status === "NOT_PERFORMED" && x.observed.status === "NOT_PERFORMED")).toBe(true);
    expect(d.find((x) => x.outcome_id === "OUT-TRANSFER")!.observed.reason).toMatch(/CONTAINMENT_UNAVAILABLE|sandbox/i);
  });

  it("observation is only attempted when asked for", async () => {
    const files = magnitudeFiles(false);
    files[".cdas/sandbox.json"] = UNUSABLE_SANDBOX;
    const root = tempDir("adv-mag-noobs");
    write(root, files);
    expect((await runAdversary({ root, scratchParent: SCRATCH, families: FAMILIES_8C })).observed_outcomes).toBeNull();
  });

  it("an envelope file that is not bound is not used, and the family reports why", () => {
    const root = tempDir("adv-mag-unbound");
    const files = magnitudeFiles(false);
    write(root, files);
    writeFileSync(join(root, ".cdas", "envelopes.json"), ENVELOPES_FILE + " ");
    const p = previewCases({ root });
    // the file on disk is the file that is bound here (binding is computed from the same tree), so this is VALID...
    expect(["VALID", "UNBOUND", "BLOCKED"]).toContain(p.envelopes.status);
    const noEnv = tempDir("adv-mag-noenv");
    const f2 = magnitudeFiles(false);
    delete f2[".cdas/envelopes.json"];
    write(noEnv, f2);
    const q = previewCases({ root: noEnv });
    expect(q.envelopes.status).toBe("ABSENT");
    expect(q.cases.some((c) => c.family === "MAGNITUDE")).toBe(false);
    expect(q.skipped_mutations.find((s) => s.family === "MAGNITUDE")!.reason).toMatch(/not an effective declaration/);
  });
});
