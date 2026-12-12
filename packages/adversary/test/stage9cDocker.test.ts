import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import { STD_SECRET, STRIPE_SECRET, webhookFixture } from "./webhookFixture.js";
import { PROXY_SECRET, transportFixture } from "./transportFixture.js";
import { bufferFixture } from "./bufferFixture.js";
import { BUFFER_FAMILIES, runAdversary, TLS_CASE_MODES, TRANSPORT_FAMILIES, WEBHOOK_FAMILIES, type AdversaryResult } from "../src/index.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
/** Stage 9c evidence: every Docker result is kept for review. */
const EVIDENCE = testTempPath(import.meta.url, "stage9c");
mkdirSync(SCRATCH, { recursive: true });
mkdirSync(EVIDENCE, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER STAGE 9C TESTS SKIPPED: ${probe.reasons.join("; ")}`);
const LONG = 600_000;

async function run(vulnerable: boolean, tag: string): Promise<AdversaryResult> {
  const r = await runAdversary({ root: webhookFixture(vulnerable), scratchParent: SCRATCH, families: WEBHOOK_FAMILIES });
  const text = JSON.stringify(r, null, 2);
  writeFileSync(join(EVIDENCE, `docker-${tag}.json`), text);
  expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
  expect(r.admissible).toBe(true);
  // no declared secret reaches the result
  for (const s of [STRIPE_SECRET, STD_SECRET, STD_SECRET.slice(6)]) expect(text.includes(s)).toBe(false);
  expect(r.webhooks.webhooks.map((w) => w.id)).toEqual(["stripe", "hook_created", "hook_paid"]);
  return r;
}
const verdicts = (r: AdversaryResult): Record<string, string> =>
  Object.fromEntries(r.cases.map((c) => [c.case_id, c.verdict === "PASS" ? "PASS" : `${c.verdict} ${c.reasons[0]!.split(":")[0]}`]));
const only = (r: AdversaryResult, v: string): string[] => r.cases.filter((c) => c.verdict === v).map((c) => c.case_id).sort();
const S = "WEBHOOK:stripe_succeeded:webhook:", C = "WEBHOOK:std_created:webhook:", P = "WEBHOOK:std_paid:webhook:";

describe("Stage 9c Docker: webhook generation -> in-container signing -> execution -> oracle -> evidence", () => {
  dockerIt("correct receivers: every webhook case PASS (signature, timestamp, issuer, dedupe, event type, schema, chain order, order)", async () => {
    const r = await run(false, "webhook-correct");
    expect(only(r, "FAIL")).toEqual([]);
    expect(only(r, "INCONCLUSIVE")).toEqual([]);
    expect(only(r, "NOT_PERFORMED")).toEqual([]);
    expect(r.cases.filter((c) => c.family === "WEBHOOK")).toHaveLength(40);
    for (const b of ["BASELINE:stripe_succeeded:baseline", "BASELINE:std_created:baseline", "BASELINE:std_paid:baseline"]) expect(verdicts(r)[b], b).toBe("PASS");
    // the rejections were 401 (authentication), the schema rejections 400 after a valid signature
    expect(r.cases.find((c) => c.case_id === `${S}invalid_signature`)!.evidence.status).toBe(401);
    expect(r.cases.find((c) => c.case_id === `${S}missing_member:/type`)!.evidence.status).toBe(400);
    expect(r.cases.find((c) => c.case_id === `${S}chain_order`)!.evidence.status).toBe(401);
    expect(r.cases.find((c) => c.case_id === `${S}chain_order`)!.evidence.control_status).toBe(401);
    expect(r.classes.find((c) => c.test_class === "PERMISSION")!.coverage).toBe("EXERCISED");
  }, LONG);

  dockerIt("vulnerable receivers: each missing control FAILs with its code; the stripe chain order is INCONCLUSIVE (nothing is authenticated)", async () => {
    const r = await run(true, "webhook-vuln");
    expect(verdicts(r)).toMatchObject({
      // stripe: no signature or timestamp verification, no schema check, no dedupe, every type processed
      [`${S}invalid_signature`]: "FAIL WEBHOOK_SIGNATURE_NOT_VERIFIED",
      [`${S}missing_signature`]: "FAIL WEBHOOK_SIGNATURE_NOT_REQUIRED",
      [`${S}wrong_secret`]: "FAIL WEBHOOK_FOREIGN_SECRET_ACCEPTED",
      [`${S}stale_timestamp`]: "FAIL WEBHOOK_STALE_ACCEPTED",
      [`${S}future_timestamp`]: "FAIL WEBHOOK_FUTURE_ACCEPTED",
      [`${S}modified_payload`]: "FAIL WEBHOOK_MODIFIED_PAYLOAD_ACCEPTED",
      [`${S}modified_timestamp`]: "FAIL WEBHOOK_MODIFIED_HEADER_ACCEPTED",
      [`${S}duplicate`]: "FAIL WEBHOOK_DUPLICATE_PROCESSED",
      [`${S}replay_resigned`]: "FAIL WEBHOOK_REPLAY_PROCESSED",
      [`${S}event_type:charge.refunded`]: "FAIL WEBHOOK_UNSUPPORTED_EVENT_PROCESSED",
      [`${S}missing_member:/type`]: "FAIL WEBHOOK_SCHEMA_NOT_ENFORCED",
      [`${S}missing_member:/data`]: "FAIL WEBHOOK_SCHEMA_NOT_ENFORCED",
      [`${S}chain_order`]: "INCONCLUSIVE the reference (the declared body, invalidly signed) answered 200, not a 4xx; the invalid-signature case judges that, and the order cannot be compared",
      // standard webhooks: the signature is verified, but after the schema, without tolerance, issuer check or dedupe
      [`${C}invalid_signature`]: "PASS", [`${C}missing_signature`]: "PASS", [`${C}wrong_secret`]: "PASS", [`${C}modified_payload`]: "PASS",
      [`${C}modified_timestamp`]: "PASS", [`${C}modified_id`]: "PASS", [`${C}missing_member:/data`]: "PASS",
      [`${C}stale_timestamp`]: "FAIL WEBHOOK_STALE_ACCEPTED",
      [`${C}future_timestamp`]: "FAIL WEBHOOK_FUTURE_ACCEPTED",
      [`${C}wrong_issuer`]: "FAIL WEBHOOK_WRONG_ISSUER_ACCEPTED",
      [`${C}duplicate`]: "FAIL WEBHOOK_DUPLICATE_PROCESSED",
      [`${C}replay_resigned`]: "FAIL WEBHOOK_REPLAY_PROCESSED",
      [`${C}chain_order`]: "FAIL WEBHOOK_SCHEMA_BEFORE_AUTH",
      [`${P}duplicate`]: "FAIL WEBHOOK_DUPLICATE_PROCESSED",
      [`${P}chain_order`]: "FAIL WEBHOOK_SCHEMA_BEFORE_AUTH",
      // a late payment.created regresses the paid payment
      "WEBHOOK:created_then_paid:order:final_state": "FAIL WEBHOOK_OUT_OF_ORDER_STATE",
      "WEBHOOK:created_then_paid_late:order:no_effect": "FAIL WEBHOOK_OUT_OF_ORDER_PROCESSED",
    });
    expect(r.cases.find((c) => c.case_id === `${C}chain_order`)!.reasons[0]).toMatch(/got 400 but the invalidly signed declared delivery got 401/);
    expect(r.cases.find((c) => c.case_id === "WEBHOOK:created_then_paid:order:final_state")!.reasons[0]).toMatch(/\/items\/0\/status is "created" \(declared "paid"\)/);
  }, LONG);
});

async function runTransport(mode: "app" | "proxy", vulnerable: boolean): Promise<AdversaryResult> {
  const r = await runAdversary({ root: transportFixture(mode, vulnerable), scratchParent: SCRATCH, families: TRANSPORT_FAMILIES });
  const text = JSON.stringify(r, null, 2);
  writeFileSync(join(EVIDENCE, `docker-transport-${mode}-${vulnerable ? "vuln" : "correct"}.json`), text);
  expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
  expect(r.admissible).toBe(true);
  // no key material, cookie value or proxy secret reaches the result
  expect(text).not.toMatch(/PRIVATE KEY|fixture-session/);
  expect(text.includes(PROXY_SECRET)).toBe(false);
  for (const b of r.cases.filter((c) => c.family === "BASELINE")) expect(b.verdict, b.case_id).toBe("PASS");
  return r;
}
const OB = (m: string): string => `TRANSPORT:rate:transport:outbound:rates:${m}`;

describe("Stage 9c Docker: transport (HSTS, cookie flags, redirect, forwarded protocol, outbound certificate validation)", () => {
  dockerIt("app TLS, correct: every transport case PASS; each bad certificate refused, each control reached the stub", async () => {
    const r = await runTransport("app", false);
    const t = r.cases.filter((c) => c.family === "TRANSPORT");
    expect(t).toHaveLength(7);
    expect(t.filter((c) => c.verdict !== "PASS").map((c) => `${c.case_id} ${c.verdict} ${c.reasons[0]}`)).toEqual([]);
    for (const m of TLS_CASE_MODES) expect(r.cases.find((c) => c.case_id === OB(m))!.evidence.stub_hits).toEqual({ judged: 0, control: 1 });
    expect(r.cases.find((c) => c.case_id === "TRANSPORT:home:transport:redirect")!.evidence.status).toBe(308);
  }, LONG);

  dockerIt("app TLS, vulnerable: weak HSTS, insecure cookie, no redirect, every bad certificate accepted", async () => {
    const r = await runTransport("app", true);
    expect(verdicts(r)).toMatchObject({
      "TRANSPORT:home:transport:hsts": "FAIL HSTS_WEAK",
      "TRANSPORT:login:transport:cookie:sid": "FAIL COOKIE_INSECURE",
      "TRANSPORT:home:transport:redirect": "FAIL HTTP_NOT_REDIRECTED",
      ...Object.fromEntries(TLS_CASE_MODES.map((m) => [OB(m), "FAIL TLS_CERT_NOT_VALIDATED"])),
    });
  }, LONG);

  dockerIt("proxy, correct: every transport case PASS", async () => {
    const r = await runTransport("proxy", false);
    const t = r.cases.filter((c) => c.family === "TRANSPORT");
    expect(t).toHaveLength(5);
    expect(t.filter((c) => c.verdict !== "PASS").map((c) => `${c.case_id} ${c.verdict} ${c.reasons[0]}`)).toEqual([]);
  }, LONG);

  dockerIt("proxy, vulnerable: no HSTS and X-Forwarded-Proto trusted without the proxy headers", async () => {
    const r = await runTransport("proxy", true);
    expect(verdicts(r)).toMatchObject({
      "TRANSPORT:home:transport:hsts": "FAIL HSTS_MISSING",
      "TRANSPORT:home:transport:redirect:untrusted_forwarded_proto": "FAIL FORWARDED_PROTO_TRUSTED",
      "TRANSPORT:home:transport:redirect:forwarded_http": "PASS",
      "TRANSPORT:home:transport:redirect:forwarded_https": "PASS",
      "TRANSPORT:login:transport:cookie:sid": "PASS",
    });
  }, LONG);
});

async function runBuffer(vulnerable: boolean): Promise<AdversaryResult> {
  const r = await runAdversary({ root: bufferFixture(vulnerable), scratchParent: SCRATCH, families: BUFFER_FAMILIES });
  writeFileSync(join(EVIDENCE, `docker-buffer-${vulnerable ? "vuln" : "correct"}.json`), JSON.stringify(r, null, 2));
  expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
  expect(r.admissible).toBe(true);
  for (const b of r.cases.filter((c) => c.family === "BASELINE")) expect(b.verdict, b.case_id).toBe("PASS");
  expect(r.cases.filter((c) => c.family === "BUFFER")).toHaveLength(27);
  return r;
}
const BF = (k: string): string => `BUFFER:frame:buffer:frame_layout:${k}`;
const BJ = (k: string): string => `BUFFER:batch:buffer:json:count:${k}`;
const oobSeen = (r: AdversaryResult): string[] => r.cases.filter((c) => c.reasons.some((x) => x.startsWith("OOB_DISCLOSURE:"))).map((c) => c.case_id).sort();

describe("Stage 9c Docker: buffer (declared binary layout and JSON lengths; readiness re-check; OOB sentinel)", () => {
  dockerIt("correct: every buffer case PASS; the sentinel is never returned; every prime accepted", async () => {
    const r = await runBuffer(false);
    const b = r.cases.filter((c) => c.family === "BUFFER");
    expect(b.filter((c) => c.verdict !== "PASS").map((c) => `${c.case_id} ${c.verdict} ${c.reasons.join(" / ")}`)).toEqual([]);
    for (const c of b) {
      expect(c.evidence.oob, c.case_id).toEqual({ prime_status: 200, in_judged: false, in_control: false });
      expect(c.evidence.live_after, c.case_id).toBe(true);
      expect(c.reasons.at(-1)).toMatch(/^OOB_DISCLOSURE not observed/);
    }
    expect(r.cases.find((c) => c.case_id === BF("len:len_max"))!.evidence.status).toBe(200);
    expect(r.cases.find((c) => c.case_id === BF("len:len_huge"))!.evidence.status).toBe(400);
  }, LONG);

  dockerIt("vulnerable: unchecked reads disclose the planted sentinel, unchecked dispatch and array sizes crash, malformed input is accepted", async () => {
    const r = await runBuffer(true);
    const M = "FAIL BUFFER_MALFORMED_ACCEPTED", L = "FAIL BUFFER_LIMIT_NOT_ENFORCED", X = "FAIL SERVER_CRASH";
    expect(Object.fromEntries(Object.entries(verdicts(r)).filter(([k]) => k.startsWith("BUFFER:")))).toEqual({
      [BF("magic:width_max")]: "PASS", [BF("magic:width_min")]: "PASS",
      [BF("version:zero")]: "PASS", [BF("version:max_minus_1")]: "PASS", [BF("version:max")]: "PASS",
      [BF("version:max_plus_1")]: X, [BF("version:width_max")]: X,
      [BF("len:len_0")]: "PASS", [BF("len:len_1")]: "PASS", [BF("len:len_max_minus_1")]: "PASS", [BF("len:len_max")]: "PASS",
      [BF("len:len_max_plus_1")]: L, [BF("len:len_actual_plus_1")]: M, [BF("len:len_actual_minus_1")]: M, [BF("len:len_huge")]: M,
      [BF("empty")]: M, [BF("truncated_header")]: M, [BF("truncated_payload")]: M,
      [BJ("count_0")]: "PASS", [BJ("count_1")]: "PASS", [BJ("count_max_minus_1")]: "PASS", [BJ("count_max")]: "PASS",
      [BJ("count_max_plus_1")]: L, [BJ("count_actual_plus_1")]: M, [BJ("count_actual_minus_1")]: M, [BJ("count_huge")]: M, [BJ("count_negative")]: X,
    });
    // the sentinel came back only where the read ran past the request into the prime's bytes; never from the control
    expect(oobSeen(r)).toEqual([BF("empty"), BF("len:len_huge"), BF("truncated_header")].sort());
    for (const id of oobSeen(r)) expect(r.cases.find((c) => c.case_id === id)!.evidence.oob).toEqual({ prime_status: 200, in_judged: true, in_control: false });
  }, LONG);
});
