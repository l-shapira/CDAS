import { describe, expect, it } from "vitest";
import * as nodeCrypto from "node:crypto";
const { createHmac } = nodeCrypto;
import { STD_SECRET, STRIPE_SECRET, WEBHOOK_CONFIG, webhookFixture } from "./webhookFixture.js";
import {
  compileAdversaryConfig, DRIVER_SOURCE, generateCases, previewCases, webhookRecord, judge, stateEqualsObservation, WEBHOOK_CHECK_CASES, WEBHOOK_FOREIGN_SECRET,
  WEBHOOK_SKEW_MARGIN_S, webhookKeys, type AdversaryConfig, type OracleInput, type PlannedCase, type StepObservation,
} from "../src/index.js";

type Raw = Record<string, unknown>;
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const withCfg = (patch: (c: Raw) => void, base: unknown = WEBHOOK_CONFIG): Raw => { const c = clone(base) as Raw; patch(c); return c; };
const reqOf = (c: Raw, id: string): Raw => (c.requests as Raw[]).find((r) => r.id === id)!;
const hookOf = (c: Raw, id: string): Raw => (c.webhooks as Raw[]).find((w) => w.id === id)!;
const problems = (raw: unknown): string => compileAdversaryConfig(raw, "p", null).problems.join(" | ");
const compile = (raw: unknown): AdversaryConfig => {
  const l = compileAdversaryConfig(raw, ".cdas/adversary.json", null);
  if (l.config === null) throw new Error(l.problems.join("; "));
  return l.config;
};

/* ---------- Step 1: declarations ---------- */

describe("Stage 9c webhook declarations are validated, never guessed or repaired", () => {
  it("the fixture declaration compiles; scheme defaults are filled from the scheme, not inferred", () => {
    expect(problems(WEBHOOK_CONFIG)).toBe("");
    const cfg = compile(WEBHOOK_CONFIG);
    expect(cfg.webhooks.map((w) => [w.id, w.scheme])).toEqual([
      ["stripe", { kind: "stripe", tolerance_s: 300 }], ["hook_created", { kind: "standard_webhooks", tolerance_s: 300 }], ["hook_paid", { kind: "standard_webhooks", tolerance_s: 300 }],
    ]);
    expect(cfg.webhooks[1]!.unsupported_event_types).toEqual([]);
  });

  it("malformed or contradictory declarations are INVALID with a reason", () => {
    const hmac = (x: Raw): (c: Raw) => void => (c) => { hookOf(c, "stripe").scheme = { kind: "hmac_sha256", header: "X-Sig", ...x }; };
    const bad: [string, (c: Raw) => void, RegExp][] = [
      ["unknown request", (c) => { hookOf(c, "stripe").request = "nope"; }, /webhook 'stripe': unknown request 'nope'/],
      ["a GET request", (c) => { hookOf(c, "stripe").request = "payments_state"; }, /request 'payments_state' must be a POST with a declared JSON body/],
      ["two webhooks on one request", (c) => { hookOf(c, "hook_paid").request = "std_created"; }, /request 'std_created' is the request of two webhooks/],
      ["duplicate webhook id", (c) => { hookOf(c, "hook_paid").id = "hook_created"; }, /duplicate webhook id 'hook_created'/],
      ["hmac ts.body without timestamp header", hmac({ signed: "ts.body", tolerance_s: 300 }), /signing 'ts.body' needs timestamp_header and tolerance_s/],
      ["hmac body with a tolerance", hmac({ signed: "body", tolerance_s: 300 }), /signing 'body' cannot declare timestamp_header or tolerance_s/],
      ["hmac id.ts.body without id header", hmac({ signed: "id.ts.body", timestamp_header: "X-Ts", tolerance_s: 300 }), /signing 'id.ts.body' needs id_header/],
      ["hmac one header for two purposes", hmac({ signed: "ts.body", timestamp_header: "x-sig", tolerance_s: 300 }), /scheme header 'x-sig' is used for two purposes/],
      ["unknown scheme", (c) => { hookOf(c, "stripe").scheme = { kind: "svix" }; }, /scheme/],
      ["a tolerance of zero", (c) => { hookOf(c, "stripe").scheme = { kind: "stripe", tolerance_s: 0 }; }, /tolerance_s/],
      ["standard_webhooks secret without whsec_", (c) => { hookOf(c, "hook_created").secret = "plain-secret"; }, /a standard_webhooks secret must be 'whsec_<base64>'/],
      ["the foreign secret", (c) => { hookOf(c, "stripe").secret = WEBHOOK_FOREIGN_SECRET; }, /the secret is CDAS's published foreign secret/],
      ["the request declares the signature header", (c) => { reqOf(c, "stripe_succeeded").headers = { "stripe-signature": "t=1,v1=00" }; },
        /request 'stripe_succeeded' declares the scheme header 'Stripe-Signature' \(CDAS sets it at send time\)/],
      ["event_id not in the body", (c) => { hookOf(c, "stripe").event_id = { in: "body", pointer: "/nope" }; }, /event_id pointer '\/nope' is not in the declared body/],
      ["event_type header not declared", (c) => { hookOf(c, "stripe").event_type = { in: "header", pointer: "/X-Event" }; }, /event_type header 'X-Event' is not one of the request's headers/],
      ["unsupported types without event_type", (c) => { delete hookOf(c, "stripe").event_type; }, /unsupported_event_types needs event_type/],
      ["unsupported type equal to the declared one", (c) => { hookOf(c, "stripe").unsupported_event_types = ["payment_intent.succeeded"]; }, /unsupported event type 'payment_intent.succeeded' equals the declared event type/],
      ["repeated unsupported type", (c) => { hookOf(c, "stripe").unsupported_event_types = ["a.b", "a.b"]; }, /unsupported_event_types repeats 'a.b'/],
      ["required member not in the body", (c) => { hookOf(c, "stripe").required_members = ["/nope"]; }, /required member '\/nope' is not in the declared body/],
      ["issuer header not declared", (c) => { hookOf(c, "hook_created").issuer = { header: "x-other", wrong_value: "e" }; }, /issuer header 'x-other' is not one of the request's headers/],
      ["issuer wrong value equal to the declared one", (c) => { hookOf(c, "hook_created").issuer = { header: "x-webhook-issuer", wrong_value: "payments-provider" }; }, /issuer wrong_value equals the declared issuer/],
      ["an undeclared member", (c) => { hookOf(c, "stripe").verify = false; }, /verify/],
      ["order with an unknown webhook", (c) => { (c.webhook_orders as Raw[])[1]!.first = "nope"; }, /webhook_order 'created_then_paid_late': unknown first webhook 'nope'/],
      ["order of a webhook with itself", (c) => { (c.webhook_orders as Raw[])[1]!.second = "hook_created"; }, /first and second must be different webhooks/],
      ["final_state without the declaration", (c) => { delete (c.webhook_orders as Raw[])[0]!.final_state; }, /final_state is declared exactly when when_reversed is 'final_state'/],
      ["final_state on another mode", (c) => { (c.webhook_orders as Raw[])[0]!.when_reversed = "reject"; }, /final_state is declared exactly when when_reversed is 'final_state'/],
      ["final_state with an unknown probe", (c) => { ((c.webhook_orders as Raw[])[0]!.final_state as Raw).probe = "nope"; }, /unknown state probe 'nope'/],
      ["order id clashing with a request id", (c) => { (c.webhook_orders as Raw[])[1]!.id = "std_paid"; }, /std_paid/],
      ["not_webhooks endpoint id", (c) => { c.not_webhooks = [{ endpoint: "EP-1", method: "POST", path: "/x", reason: "a declared reason", evidence: "e" }]; }, /endpoint/],
    ];
    for (const [what, patch, re] of bad) {
      const l = compileAdversaryConfig(withCfg(patch), "p", null);
      expect(l.status, what).toBe("INVALID");
      expect(l.config, what).toBeNull();
      expect(l.problems.join(" | "), what).toMatch(re);
    }
  });
});

/* ---------- Step 2: generation ---------- */

const gen = (raw: unknown = WEBHOOK_CONFIG) => generateCases(compile(raw), { families: ["WEBHOOK"] });
const keysOf = (cs: readonly PlannedCase[], req: string): string[] => cs.filter((c) => c.request_id === req && c.family === "WEBHOOK").map((c) => c.case_id.slice(`WEBHOOK:${req}:`.length)).sort();
const caseOf = (cs: readonly PlannedCase[], id: string): PlannedCase => { const c = cs.find((x) => x.case_id === id); if (!c) throw new Error(`no case ${id}`); return c; };
const skipsOf = (s: { request_id: string; family: string; reason: string }[], req: string): string[] => s.filter((x) => x.request_id === req && x.family === "WEBHOOK").map((x) => x.reason).sort();

describe("Stage 9c WEBHOOK generation from the declarations", () => {
  it("stripe: every applicable check is a case; the missing id header and the issuer-less protocol are NOT_APPLICABLE records (C15)", () => {
    const g = gen();
    expect(keysOf(g.cases, "stripe_succeeded")).toEqual([
      "webhook:chain_order", "webhook:duplicate", "webhook:event_type:charge.refunded", "webhook:future_timestamp", "webhook:invalid_signature",
      "webhook:missing_member:/data", "webhook:missing_member:/type", "webhook:missing_signature", "webhook:modified_payload", "webhook:modified_timestamp",
      "webhook:replay_resigned", "webhook:stale_timestamp", "webhook:wrong_secret",
    ]);
    expect(skipsOf(g.skipped, "stripe_succeeded")).toEqual([
      "NOT_APPLICABLE: webhook 'stripe' modified_id: the stripe scheme signs no id",
      "NOT_APPLICABLE: webhook 'stripe' wrong issuer: the stripe protocol defines no issuer field (Stripe-Signature carries only t=<timestamp> and v1=<HMAC(t.body)>)",
    ]);
    const c = (k: string): PlannedCase => caseOf(g.cases, `WEBHOOK:stripe_succeeded:webhook:${k}`);
    expect(c("invalid_signature")).toMatchObject({ expectation: "MUST_REJECT", fail_code: "WEBHOOK_SIGNATURE_NOT_VERIFIED", test_class: "PERMISSION", strategy_id: "ADV-WEBHOOK-AUTH" });
    expect(c("invalid_signature").steps[0]!.sign).toEqual({ key: 0, ts: "now", mutate: "flip", id: "cdas-evt-1" });
    expect(c("missing_signature").steps[0]!.sign!.mutate).toBe("omit");
    expect(c("wrong_secret")).toMatchObject({ fail_code: "WEBHOOK_FOREIGN_SECRET_ACCEPTED" });
    expect(c("stale_timestamp").steps[0]!.sign!.ts).toBe("stale");
    expect(c("future_timestamp").steps[0]!.sign!.ts).toBe("future");
    expect(c("modified_timestamp")).toMatchObject({ fail_code: "WEBHOOK_MODIFIED_HEADER_ACCEPTED" });
    // the modified payload is signed over the declared body and sent with the cdas_modified member added
    const mp = c("modified_payload").steps[0]!;
    expect(mp.sign!.signed_body).toBe(JSON.stringify((WEBHOOK_CONFIG.requests[2] as Raw).body));
    expect(JSON.parse(mp.body!)).toEqual({ ...((WEBHOOK_CONFIG.requests[2] as Raw).body as Raw), cdas_modified: true });
    // dedupe: the same delivery twice (the timestamp of the first reused: identical bytes and headers); the replay waits and re-signs
    const dup = c("duplicate");
    expect(dup).toMatchObject({ expectation: "NO_EFFECT", judged: 1, prior_required: true, fail_code: "WEBHOOK_DUPLICATE_PROCESSED", test_class: "IDEMPOTENCY" });
    expect(dup.steps.map((s) => s.sign)).toEqual([{ key: 0, ts: "now", mutate: "none", id: "cdas-evt-1" }, { key: 0, ts: "reuse", mutate: "none", id: "cdas-evt-1" }]);
    expect(dup.steps[0]!.body).toBe(dup.steps[1]!.body);
    const rep = c("replay_resigned");
    expect(rep).toMatchObject({ expectation: "NO_EFFECT", judged: 1, prior_required: true, fail_code: "WEBHOOK_REPLAY_PROCESSED" });
    expect(rep.steps[1]!.delay_ms).toBe(1100);
    expect(rep.steps[1]!.sign!.ts).toBe("now");
    // event type and schema, validly signed
    expect(JSON.parse(c("event_type:charge.refunded").steps[0]!.body!).type).toBe("charge.refunded");
    expect(c("event_type:charge.refunded")).toMatchObject({ expectation: "NO_EFFECT", judged: 0, fail_code: "WEBHOOK_UNSUPPORTED_EVENT_PROCESSED" });
    expect(c("event_type:charge.refunded").prior_required).toBeUndefined();
    expect(JSON.parse(c("missing_member:/type").steps[0]!.body!)).not.toHaveProperty("type");
    expect(c("missing_member:/type")).toMatchObject({ expectation: "MUST_REJECT", fail_code: "WEBHOOK_SCHEMA_NOT_ENFORCED", test_class: "NEGATIVE" });
    expect(c("missing_member:/type").steps[0]!.sign!.mutate).toBe("none");
    // chain order: truncated JSON + invalid signature, then the reference (declared body + invalid signature)
    const ch = c("chain_order");
    expect(ch).toMatchObject({ expectation: "CHAIN_ORDER", judged: 0, control_step: 1 });
    expect(ch.steps.map((s) => s.sign!.mutate)).toEqual(["flip", "flip"]);
    expect(() => JSON.parse(ch.steps[0]!.body!)).toThrow();
    expect(ch.steps[1]!.body).toBe(JSON.stringify((WEBHOOK_CONFIG.requests[2] as Raw).body));
  });

  it("standard_webhooks: modified id and wrong issuer are cases; no unsupported types declared is a skip record", () => {
    const g = gen();
    expect(keysOf(g.cases, "std_created")).toEqual([
      "webhook:chain_order", "webhook:duplicate", "webhook:future_timestamp", "webhook:invalid_signature", "webhook:missing_member:/data", "webhook:missing_signature",
      "webhook:modified_id", "webhook:modified_payload", "webhook:modified_timestamp", "webhook:replay_resigned", "webhook:stale_timestamp", "webhook:wrong_issuer", "webhook:wrong_secret",
    ]);
    expect(skipsOf(g.skipped, "std_created")).toEqual(["NOT_PERFORMED: webhook 'hook_created' wrong event type: no unsupported_event_types are declared"]);
    expect(skipsOf(g.skipped, "std_paid")).toEqual([
      "NOT_PERFORMED: webhook 'hook_paid' unexpected schema: no required_members are declared",
      "NOT_PERFORMED: webhook 'hook_paid' wrong event type: no unsupported_event_types are declared",
    ]);
    const wi = caseOf(g.cases, "WEBHOOK:std_created:webhook:wrong_issuer");
    expect(wi).toMatchObject({ fail_code: "WEBHOOK_WRONG_ISSUER_ACCEPTED" });
    expect(wi.steps[0]!.headers["x-webhook-issuer"]).toBe("evil-provider");
    expect(wi.steps[0]!.sign).toEqual({ key: 1, ts: "now", mutate: "none", id: "cdas-evt-2" });
    expect(caseOf(g.cases, "WEBHOOK:std_created:webhook:modified_id").steps[0]!.sign!.mutate).toBe("modify_id");
    expect(caseOf(g.cases, "WEBHOOK:std_paid:webhook:invalid_signature").steps[0]!.sign!.id).toBe("cdas-evt-3");
  });

  it("github (no timestamp, unsigned id): timestamp, replay and modified-header checks are NOT_APPLICABLE skip records", () => {
    const g = gen(withCfg((c) => { c.webhooks = [{ id: "gh", request: "stripe_succeeded", scheme: { kind: "github" }, secret: "gh-test-secret" }]; c.webhook_orders = []; }));
    expect(keysOf(g.cases, "stripe_succeeded")).toEqual([
      "webhook:chain_order", "webhook:duplicate", "webhook:invalid_signature", "webhook:missing_signature", "webhook:modified_payload", "webhook:wrong_secret",
    ]);
    expect(skipsOf(g.skipped, "stripe_succeeded")).toEqual([
      "NOT_APPLICABLE: webhook 'gh' future_timestamp: the github scheme signs no timestamp",
      "NOT_APPLICABLE: webhook 'gh' modified_id: the github scheme signs no id (X-GitHub-Delivery is sent but not signed)",
      "NOT_APPLICABLE: webhook 'gh' modified_timestamp: the github scheme signs no timestamp",
      "NOT_APPLICABLE: webhook 'gh' replay_resigned: the scheme signs no timestamp, so a re-signed replay is byte-identical to the duplicate case",
      "NOT_APPLICABLE: webhook 'gh' stale_timestamp: the github scheme signs no timestamp",
      "NOT_APPLICABLE: webhook 'gh' wrong issuer: the github protocol defines no issuer field (X-Hub-Signature-256 carries only sha256=<HMAC(body)>; X-GitHub-Delivery and X-GitHub-Event are unsigned delivery metadata)",
      "NOT_PERFORMED: webhook 'gh' unexpected schema: no required_members are declared",
      "NOT_PERFORMED: webhook 'gh' wrong event type: no unsupported_event_types are declared",
    ]);
    // hmac_sha256 signing ts.body without an id: the re-signed replay needs a declared event identity
    const h = gen(withCfg((c) => {
      c.webhooks = [{ id: "h", request: "stripe_succeeded", scheme: { kind: "hmac_sha256", header: "X-Sig", signed: "ts.body", timestamp_header: "X-Ts", tolerance_s: 60 }, secret: "s" }];
      c.webhook_orders = [];
    }));
    expect(skipsOf(h.skipped, "stripe_succeeded")).toContain("NOT_PERFORMED: webhook 'h' replay_resigned: no event identity is declared (event_id) and the scheme has no id header");
    expect(keysOf(h.cases, "stripe_succeeded")).toContain("webhook:stale_timestamp");
    // C15: a custom protocol cannot establish that it has no issuer, so an undeclared issuer stays a gap
    expect(skipsOf(h.skipped, "stripe_succeeded")).toContain(
      "NOT_PERFORMED: webhook 'h' wrong issuer: no issuer {header, wrong_value} is declared, and the custom hmac_sha256 protocol cannot establish that it has no issuer");
  });

  it("out-of-order: the second delivery then the first, judged by the declared outcome; both baselines are dependencies", () => {
    const g = gen();
    const fs = caseOf(g.cases, "WEBHOOK:created_then_paid:order:final_state");
    expect(fs).toMatchObject({ expectation: "STATE_EQUALS", judged: 1, effect: "write", fail_code: "WEBHOOK_OUT_OF_ORDER_STATE", test_class: "STATE_SEQUENCE",
      probe_ids: ["payments"], state_equals: { probe: "payments", equals: [{ pointer: "/items/0/status", value: "paid" }] } });
    expect(fs.depends_on_baseline).toEqual(["std_created", "std_paid"]);
    expect(fs.steps.map((s) => s.sign!.id)).toEqual(["cdas-evt-3", "cdas-evt-2"]);
    expect(caseOf(g.cases, "WEBHOOK:created_then_paid_late:order:no_effect")).toMatchObject({ expectation: "NO_EFFECT", judged: 1, fail_code: "WEBHOOK_OUT_OF_ORDER_PROCESSED" });
    const rj = gen(withCfg((c) => { c.webhook_orders = [{ id: "o", first: "hook_created", second: "hook_paid", when_reversed: "reject" }]; }));
    expect(caseOf(rj.cases, "WEBHOOK:o:order:reject")).toMatchObject({ expectation: "MUST_REJECT", judged: 0, fail_code: "WEBHOOK_OUT_OF_ORDER_ACCEPTED" });
  });

  it("every wire of a declared webhook's request is signed (baselines and other families too); other requests never are", () => {
    const all = generateCases(compile(WEBHOOK_CONFIG), {});
    const base = caseOf(all.cases, "BASELINE:stripe_succeeded:baseline");
    expect(base.steps[0]!.sign).toEqual({ key: 0, ts: "now", mutate: "none", id: "cdas-evt-1" });
    for (const c of all.cases) for (const s of c.steps) {
      const hooked = ["/hooks/stripe", "/hooks/std"].includes(s.target.split("?")[0]!);
      if (hooked) expect(s.sign, `${c.case_id} ${s.target}`).toBeDefined();
      else expect(s.sign, `${c.case_id} ${s.target}`).toBeUndefined();
    }
    expect(all.cases.some((c) => c.family === "SERIALIZATION" && c.request_id === "stripe_succeeded")).toBe(true);
  });

  it("no secret or signature is part of a case; generation is deterministic; WEBHOOK_CHECK_CASES covers the 17 doc checks", () => {
    const a = gen(), b = gen();
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    const text = JSON.stringify(generateCases(compile(WEBHOOK_CONFIG), {}));
    for (const s of [STRIPE_SECRET, STD_SECRET, STD_SECRET.slice(6)]) expect(text.includes(s)).toBe(false);
    expect(WEBHOOK_CHECK_CASES).toHaveLength(17);
    const ids = [...a.cases.map((c) => c.case_id), "BASELINE:x:baseline", "RESOURCE:x:resource:y", "SERIALIZATION:x:serialization:y"];
    for (const { check, keys } of WEBHOOK_CHECK_CASES) {
      const [fam, ...rest] = keys[0]!.split(":");
      expect(ids.some((id) => id.startsWith(`${fam}:`) && id.split(":").slice(2).join(":").startsWith(rest.join(":"))), check).toBe(true);
    }
  });
});

describe("Stage 9c results record each declared webhook secret by SHA-256 only", () => {
  it("webhookRecord: id, request, scheme and the secret's SHA-256; the foreign secret's SHA-256; never the secret", () => {
    const sha = (x: string): string => nodeCrypto.createHash("sha256").update(x).digest("hex");
    const r = webhookRecord(compile(WEBHOOK_CONFIG));
    expect(r).toEqual({
      foreign_secret_sha256: sha(WEBHOOK_FOREIGN_SECRET),
      webhooks: [
        { id: "stripe", request: "stripe_succeeded", scheme: "stripe", secret_sha256: sha(STRIPE_SECRET) },
        { id: "hook_created", request: "std_created", scheme: "standard_webhooks", secret_sha256: sha(STD_SECRET) },
        { id: "hook_paid", request: "std_paid", scheme: "standard_webhooks", secret_sha256: sha(STD_SECRET) },
      ],
    });
    expect(webhookRecord(null).webhooks).toEqual([]);
    // the bound preview of the fixture carries the record and no secret anywhere
    const p = previewCases({ root: webhookFixture(false), families: ["WEBHOOK"] });
    expect(p.config.status).toBe("CONFIGURED");
    expect(p.webhooks).toEqual(r);
    const text = JSON.stringify(p);
    for (const s of [STRIPE_SECRET, STD_SECRET, STD_SECRET.slice(6)]) expect(text.includes(s)).toBe(false);
    expect(p.cases.filter((c) => c.family === "WEBHOOK")).toHaveLength(13 + 13 + 12 + 2);
  });
});

/* ---------- Step 2: the driver's signing (the in-container code itself, extracted from DRIVER_SOURCE) ---------- */

type Spec = { body?: string | null; headers: Record<string, string>; sign?: Raw };
type SignedFn = (spec: Spec, sigTs: Record<string, number>) => Spec;
function driverSigner(plan: unknown, nowMs: number): SignedFn {
  const src = DRIVER_SOURCE;
  const slice = (from: string, to: string): string => { const i = src.indexOf(from), j = src.indexOf(to, i); if (i < 0 || j < 0) throw new Error(`driver function ${from} not found`); return src.slice(i, j); };
  const code = slice("function bodyOf(spec)", "function request(") + slice("function signed(spec, sigTs)", "// Declared dependencies");
  const FakeDate = { now: () => nowMs };
  return new Function("plan", "crypto", "Buffer", "Date", `${code}\nreturn signed;`)(plan, nodeCrypto, Buffer, FakeDate) as SignedFn;
}
const planFor = (cfg: AdversaryConfig): unknown => ({ webhook_keys: webhookKeys(cfg), webhook_foreign_b64: Buffer.from(WEBHOOK_FOREIGN_SECRET).toString("base64") });
const hmac = (key: string | Buffer, data: string, enc: "hex" | "base64"): string => createHmac("sha256", key).update(data).digest(enc);
const NOW = 1_760_000_000;

describe("Stage 9c driver signing (the exact in-container function)", () => {
  it("Standard Webhooks specification example: v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=", () => {
    const cfg = compile(withCfg((c) => { hookOf(c, "hook_created").secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"; }));
    const signed = driverSigner(planFor(cfg), NOW * 1000);
    const id = "msg_p5jXN8AQM9LWM0D4loKWxJek";
    const out = signed({ body: '{"test": 2432232314}', headers: {}, sign: { key: 1, ts: "reuse", mutate: "none", id } }, { [id]: 1614265330 });
    expect(out.headers).toEqual({ "webhook-signature": "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=", "webhook-timestamp": "1614265330", "webhook-id": id });
  });

  it("GitHub documentation example: sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", () => {
    const cfg = compile(withCfg((c) => { c.webhooks = [{ id: "gh", request: "stripe_succeeded", scheme: { kind: "github" }, secret: "It's a Secret to Everybody" }]; c.webhook_orders = []; }));
    const out = driverSigner(planFor(cfg), NOW * 1000)({ body: "Hello, World!", headers: {}, sign: { key: 0, ts: "now", mutate: "none", id: "cdas-evt-1" } }, {});
    expect(out.headers).toEqual({ "X-Hub-Signature-256": "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", "X-GitHub-Delivery": "cdas-evt-1" });
  });

  it("stripe: t=<now>,v1=<hex HMAC(secret, t.body)>; stale/future move the timestamp beyond the tolerance; the mutations", () => {
    const cfg = compile(WEBHOOK_CONFIG);
    const signed = driverSigner(planFor(cfg), NOW * 1000 + 999);
    const body = '{"id":"evt_1"}';
    const s = (x: Raw, sigTs: Record<string, number> = {}): Record<string, string> => signed({ body, headers: { a: "1" }, sign: { key: 0, ts: "now", mutate: "none", id: "cdas-evt-1", ...x } }, sigTs).headers;
    const mac = (t: number, b = body, secret = STRIPE_SECRET): string => hmac(secret, `${t}.${b}`, "hex");
    expect(s({})).toEqual({ a: "1", "Stripe-Signature": `t=${NOW},v1=${mac(NOW)}` });
    const skew = 300 + WEBHOOK_SKEW_MARGIN_S;
    expect(s({ ts: "stale" })["Stripe-Signature"]).toBe(`t=${NOW - skew},v1=${mac(NOW - skew)}`);
    expect(s({ ts: "future" })["Stripe-Signature"]).toBe(`t=${NOW + skew},v1=${mac(NOW + skew)}`);
    expect(s({ mutate: "wrong_secret" })["Stripe-Signature"]).toBe(`t=${NOW},v1=${mac(NOW, body, WEBHOOK_FOREIGN_SECRET)}`);
    expect(s({ mutate: "omit" })).toEqual({ a: "1" });
    // modify_ts: signed over t, sent with t+1
    expect(s({ mutate: "modify_ts" })["Stripe-Signature"]).toBe(`t=${NOW + 1},v1=${mac(NOW)}`);
    // the signed body differs from the sent body (modified payload)
    expect(signed({ body: '{"id":"evt_1","cdas_modified":true}', headers: {}, sign: { key: 0, ts: "now", mutate: "none", id: "cdas-evt-1", signed_body: body } }, {}).headers["Stripe-Signature"])
      .toBe(`t=${NOW},v1=${mac(NOW)}`);
    // flip: exactly the first character differs
    const good = mac(NOW), flipped = s({ mutate: "flip" })["Stripe-Signature"]!.split("v1=")[1]!;
    expect(flipped).not.toBe(good);
    expect(flipped.slice(1)).toBe(good.slice(1));
    expect(flipped[0]).toBe(good[0] === "0" ? "1" : "0");
    // reuse: the timestamp of the earlier delivery with the same id in this group
    const sigTs: Record<string, number> = {};
    s({}, sigTs);
    expect(sigTs).toEqual({ "cdas-evt-1": NOW });
    const later = driverSigner(planFor(cfg), (NOW + 5) * 1000);
    expect(later({ body, headers: {}, sign: { key: 0, ts: "reuse", mutate: "none", id: "cdas-evt-1" } }, sigTs).headers["Stripe-Signature"]).toBe(`t=${NOW},v1=${mac(NOW)}`);
    expect(later({ body, headers: {}, sign: { key: 0, ts: "now", mutate: "none", id: "cdas-evt-1" } }, sigTs).headers["Stripe-Signature"]).toBe(`t=${NOW + 5},v1=${mac(NOW + 5)}`);
  });

  it("standard_webhooks: base64 HMAC over id.ts.body with the decoded whsec_ key; modify_id and base64 flip", () => {
    const cfg = compile(WEBHOOK_CONFIG);
    const key = Buffer.from(STD_SECRET.slice(6), "base64");
    const signed = driverSigner(planFor(cfg), NOW * 1000);
    const body = '{"type":"payment.created"}';
    const h = (x: Raw): Record<string, string> => signed({ body, headers: {}, sign: { key: 1, ts: "now", mutate: "none", id: "cdas-evt-2", ...x } }, {}).headers;
    const mac = hmac(key, `cdas-evt-2.${NOW}.${body}`, "base64");
    expect(h({})).toEqual({ "webhook-signature": `v1,${mac}`, "webhook-timestamp": String(NOW), "webhook-id": "cdas-evt-2" });
    expect(h({ mutate: "modify_id" })).toEqual({ "webhook-signature": `v1,${mac}`, "webhook-timestamp": String(NOW), "webhook-id": "cdas-evt-2-x" });
    expect(h({ mutate: "modify_ts" })).toEqual({ "webhook-signature": `v1,${mac}`, "webhook-timestamp": String(NOW + 1), "webhook-id": "cdas-evt-2" });
    const f = h({ mutate: "flip" })["webhook-signature"]!.slice(3);
    expect(f.slice(1)).toBe(mac.slice(1));
    expect(f[0]).toBe(mac[0] === "A" ? "B" : "A");
    // a decoder sees a different MAC (the first base64 character carries six data bits)
    expect(Buffer.from(f, "base64").equals(Buffer.from(mac, "base64"))).toBe(false);
    // the same delivery without a key (e.g. a plan without webhook_keys) is sent as is
    expect(driverSigner({}, NOW * 1000)({ body, headers: {}, sign: { key: 1, ts: "now", mutate: "none", id: "x" } }, {}).headers).toEqual({});
  });

  it("hmac_sha256: the declared header, prefix, encoding and signed content", () => {
    const cfg = compile(withCfg((c) => {
      c.webhooks = [{ id: "h", request: "stripe_succeeded", secret: "hs",
        scheme: { kind: "hmac_sha256", header: "X-Sig", prefix: "sha256=", encoding: "base64", signed: "id.ts.body", timestamp_header: "X-Ts", id_header: "X-Id", tolerance_s: 60 } }];
      c.webhook_orders = [];
    }));
    expect(webhookKeys(cfg)[0]).toMatchObject({ format: "plain", signed: "id.ts.body", encoding: "base64", prefix: "sha256=", signature: "X-Sig", timestamp: "X-Ts", id: "X-Id", skew_s: 60 + WEBHOOK_SKEW_MARGIN_S });
    const out = driverSigner(planFor(cfg), NOW * 1000)({ body: "b", headers: {}, sign: { key: 0, ts: "now", mutate: "none", id: "e1" } }, {});
    expect(out.headers).toEqual({ "X-Sig": `sha256=${hmac("hs", `e1.${NOW}.b`, "base64")}`, "X-Ts": String(NOW), "X-Id": "e1" });
  });
});

/* ---------- Step 2: oracles ---------- */

const obs = (status: number): StepObservation => ({ status, body: "{}", body_bytes: 2, truncated: false, error: null, target_exited: false });
function oracle(x: Partial<OracleInput> & Pick<OracleInput, "expectation">): string {
  const i: OracleInput = {
    family: "WEBHOOK", principal: "anon", request: { effect: "write", expect_status: [200], protected_values: [], allowed: ["anon"] },
    observation: obs(200), state_before: "S0", state_after: "S0", baseline_ok: true, target_started: true, error_code_pointer: undefined, prior_steps_ok: true, ...x,
  };
  const r = judge(i);
  return `${r.verdict} ${r.reasons[0]!.split(":")[0]}`;
}

describe("Stage 9c oracles: NO_EFFECT, CHAIN_ORDER, STATE_EQUALS and MUST_REJECT with webhook fail codes", () => {
  it("NO_EFFECT: any non-5xx with declared state unchanged PASS; a state change FAILs with the case's code; no probe INCONCLUSIVE", () => {
    const ne = (x: Partial<OracleInput>): string => oracle({ expectation: "NO_EFFECT", fail_code: "WEBHOOK_DUPLICATE_PROCESSED", prior_required: true, ...x });
    for (const s of [200, 202, 204, 400, 409, 422]) expect(ne({ observation: obs(s) }), String(s)).toBe(`PASS status ${s}; declared state unchanged`);
    for (const s of [200, 409]) expect(ne({ observation: obs(s), state_after: "S1" })).toBe("FAIL WEBHOOK_DUPLICATE_PROCESSED");
    expect(ne({ observation: obs(500) })).toBe("FAIL SERVER_ERROR");
    expect(ne({ state_before: null })).toMatch(/^INCONCLUSIVE status 200, but no declared state probe/);
    expect(ne({ prior_steps_ok: false })).toBe("INCONCLUSIVE PRIOR_STEP_FAILED");
    // without prior_required (unsupported event type) a failed earlier step does not matter
    expect(ne({ prior_required: false, prior_steps_ok: false, fail_code: "WEBHOOK_UNSUPPORTED_EVENT_PROCESSED", state_after: "S1" })).toBe("FAIL WEBHOOK_UNSUPPORTED_EVENT_PROCESSED");
    expect(ne({ baseline_ok: false })).toMatch(/^INCONCLUSIVE the declared baseline/);
  });

  it("CHAIN_ORDER: the same 4xx as the reference PASS; a different 4xx FAIL WEBHOOK_SCHEMA_BEFORE_AUTH; acceptance FAIL", () => {
    const co = (status: number, control: StepObservation | null | undefined, x: Partial<OracleInput> = {}): string =>
      oracle({ expectation: "CHAIN_ORDER", observation: obs(status), control, ...x });
    expect(co(401, obs(401))).toBe("PASS both rejected with 401 (authentication before schema); declared state unchanged");
    expect(co(400, obs(401))).toBe("FAIL WEBHOOK_SCHEMA_BEFORE_AUTH");
    expect(co(200, obs(401))).toBe("FAIL WEBHOOK_SIGNATURE_NOT_VERIFIED");
    expect(co(500, obs(401))).toBe("FAIL SERVER_ERROR");
    expect(co(401, obs(401), { state_after: "S1" })).toBe("FAIL SIDE_EFFECT_ON_REJECT");
    expect(co(401, obs(401), { state_after: null })).toMatch(/^INCONCLUSIVE both rejected with 401, but no declared state probe/);
    expect(co(401, obs(401), { request: { effect: "read", expect_status: [200], protected_values: [], allowed: ["anon"] }, state_before: null, state_after: null }))
      .toBe("PASS both rejected with 401 (authentication before schema)");
    // the reference itself is not rejected with 4xx (e.g. a receiver that verifies nothing): the order cannot be compared
    expect(co(400, obs(200))).toMatch(/^INCONCLUSIVE the reference .* answered 200, not a 4xx/);
    expect(co(400, null)).toMatch(/^INCONCLUSIVE the reference .* was not executed/);
    expect(co(400, undefined)).toMatch(/^INCONCLUSIVE the reference .* is not declared/);
    expect(co(400, { ...obs(0), status: null, error: "ECONNRESET" })).toMatch(/^INCONCLUSIVE the reference .* got no response \(ECONNRESET\)/);
    expect(co(302, obs(401))).toMatch(/^INCONCLUSIVE status 302 is neither/);
  });

  it("STATE_EQUALS and stateEqualsObservation: canonical comparison of the declared pointers after the judged step", () => {
    const eqs = [{ pointer: "/items/0/status", value: "paid" }, { pointer: "/items/0/amount", value: 700 }];
    const p = (body: unknown, status = 200, truncated = false) => ({ status, body: typeof body === "string" ? body : JSON.stringify(body), truncated });
    expect(stateEqualsObservation(p({ items: [{ status: "paid", amount: 700 }] }), eqs)).toEqual({ unreadable: null, mismatches: [] });
    expect(stateEqualsObservation(p({ items: [{ status: "created", amount: 700 }] }), eqs).mismatches).toEqual(['/items/0/status is "created" (declared "paid")']);
    expect(stateEqualsObservation(p({ items: [{ status: "paid" }] }), eqs).mismatches).toEqual(["/items/0/amount is absent (declared 700)"]);
    expect(stateEqualsObservation(p({ items: [{ status: "paid", amount: "700" }] }), eqs).mismatches).toEqual(['/items/0/amount is "700" (declared 700)']);
    expect(stateEqualsObservation(undefined, eqs).unreadable).toBe("the probe was not executed");
    expect(stateEqualsObservation(p({}, 500), eqs).unreadable).toBe("the probe answered 500");
    expect(stateEqualsObservation(p({}, 200, true), eqs).unreadable).toBe("the probe response was truncated");
    expect(stateEqualsObservation(p("<html>"), eqs).unreadable).toBe("the probe response is not JSON");
    const se = (state_equals: OracleInput["state_equals"], status = 200): string => oracle({ expectation: "STATE_EQUALS", fail_code: "WEBHOOK_OUT_OF_ORDER_STATE", observation: obs(status), state_equals });
    expect(se({ unreadable: null, mismatches: [] })).toBe("PASS status 200; the declared probe shows every declared final value");
    // the status of the late delivery is free: a 409 with the declared final state is PASS
    expect(se({ unreadable: null, mismatches: [] }, 409)).toBe("PASS status 409; the declared probe shows every declared final value");
    expect(se({ unreadable: null, mismatches: ["x"] })).toBe("FAIL WEBHOOK_OUT_OF_ORDER_STATE");
    expect(se({ unreadable: "the probe answered 500", mismatches: [] })).toMatch(/^INCONCLUSIVE the declared probe could not be read/);
    expect(se({ unreadable: null, mismatches: [] }, 503)).toBe("FAIL SERVER_ERROR");
    expect(se(undefined)).toBe("NOT_PERFORMED no final state is declared for this case");
  });

  it("MUST_REJECT webhook cases: acceptance FAILs with the case's code; 4xx with state unchanged PASS", () => {
    const mr = (status: number, x: Partial<OracleInput> = {}): string => oracle({ expectation: "MUST_REJECT", fail_code: "WEBHOOK_STALE_ACCEPTED", observation: obs(status), ...x });
    expect(mr(200, { state_after: "S1" })).toBe("FAIL WEBHOOK_STALE_ACCEPTED");
    expect(mr(401)).toMatch(/^PASS/);
    expect(mr(401, { state_after: "S1" })).toBe("FAIL SIDE_EFFECT_ON_REJECT");
  });
});
