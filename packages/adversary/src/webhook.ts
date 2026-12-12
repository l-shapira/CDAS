import { webhookHeaders, webhookTolerance, type AdversaryConfig } from "./config.js";
import { webhookEventId, wireFor, withValue, type MutationNote, type PushInput, type SkippedMutation, type WebhookSign, type WireOverride, type WireRequest } from "./mutate.js";
import { sha256Hex } from "@cdas/core";
import { WEBHOOK_FOREIGN_SECRET, WEBHOOK_MODIFIED_MEMBER, type MutationFamily, type TestClass } from "./vocab.js";

/**
 * Stage 9c WEBHOOK generation (doc "Every webhook": authentication -> trust -> schema -> dedupe -> processing). Every value comes from
 * the declaration (.cdas/adversary.json webhooks[] / webhook_orders[]) or a fixed CDAS constant (foreign secret, cdas_modified member,
 * cdas-evt-<n> ids). Signatures are computed by the in-container driver at send time; no secret or signature is part of a case.
 * A check that cannot be built is a skip record: NOT_APPLICABLE (the scheme has no such element) or NOT_PERFORMED (a declaration is missing).
 */

type Only = { request_ids?: readonly string[] | undefined; families?: readonly (MutationFamily | "BASELINE")[] | undefined } | undefined;
type Push = (c: PushInput) => void;

/**
 * The 17 runtime checks of doc "Every webhook" (repo-intel WEBHOOK_RUNTIME_CHECKS, same order) and the case keys that discharge each.
 * Oversized and malformed payloads are the RESOURCE and SERIALIZATION cases of the webhook's request (every wire of it is signed).
 */
export const WEBHOOK_CHECK_CASES: readonly { check: string; keys: readonly string[] }[] = [
  { check: "valid signature", keys: ["BASELINE:baseline"] },
  { check: "invalid signature", keys: ["WEBHOOK:webhook:invalid_signature"] },
  { check: "missing signature", keys: ["WEBHOOK:webhook:missing_signature"] },
  { check: "wrong secret", keys: ["WEBHOOK:webhook:wrong_secret"] },
  { check: "wrong issuer", keys: ["WEBHOOK:webhook:wrong_issuer"] },
  { check: "wrong timestamp", keys: ["WEBHOOK:webhook:future_timestamp"] },
  { check: "stale timestamp", keys: ["WEBHOOK:webhook:stale_timestamp"] },
  { check: "replay", keys: ["WEBHOOK:webhook:replay_resigned"] },
  { check: "duplicate delivery", keys: ["WEBHOOK:webhook:duplicate"] },
  { check: "modified payload", keys: ["WEBHOOK:webhook:modified_payload"] },
  { check: "modified headers", keys: ["WEBHOOK:webhook:modified_timestamp", "WEBHOOK:webhook:modified_id"] },
  { check: "wrong event type", keys: ["WEBHOOK:webhook:event_type:"] },
  { check: "unexpected schema", keys: ["WEBHOOK:webhook:missing_member:"] },
  { check: "oversized payload", keys: ["RESOURCE:resource:"] },
  { check: "malformed payload", keys: ["SERIALIZATION:serialization:"] },
  { check: "out-of-order event", keys: ["WEBHOOK:order:"] },
  { check: "replayed event after successful processing", keys: ["WEBHOOK:webhook:duplicate", "WEBHOOK:webhook:replay_resigned"] },
];

/**
 * Stage 9c: identity of the declared TEST secrets in results (SHA-256 of the declared secret string only; the secret itself is read only by
 * the in-container driver) and of CDAS's published foreign secret.
 */
export interface WebhookRecord {
  foreign_secret_sha256: string;
  webhooks: { id: string; request: string; scheme: string; secret_sha256: string }[];
}
export const webhookRecord = (cfg: AdversaryConfig | null): WebhookRecord => ({
  foreign_secret_sha256: sha256Hex(WEBHOOK_FOREIGN_SECRET),
  webhooks: (cfg?.webhooks ?? []).map((w) => ({ id: w.id, request: w.request, scheme: w.scheme.kind, secret_sha256: sha256Hex(w.secret) })),
});

/**
 * Stage 9c C15: the published wire format of each fixed scheme, the evidence that its protocol defines no issuer field. A declared issuer
 * header still runs the wrong-issuer case; hmac_sha256 is a custom protocol, so an undeclared issuer there stays NOT_PERFORMED.
 */
const ISSUERLESS: Record<"github" | "stripe" | "standard_webhooks", string> = {
  github: "X-Hub-Signature-256 carries only sha256=<HMAC(body)>; X-GitHub-Delivery and X-GitHub-Event are unsigned delivery metadata",
  stripe: "Stripe-Signature carries only t=<timestamp> and v1=<HMAC(t.body)>",
  standard_webhooks: "webhook-id, webhook-timestamp and webhook-signature only (Standard Webhooks spec)",
};

export function generateWebhooks(cfg: AdversaryConfig, only: Only, push: Push, skipped: SkippedMutation[]): void {
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  const skip = (request_id: string, reason: string, pointer: string | null = null): void => { skipped.push({ request_id, pointer, family: "WEBHOOK", reason }); };
  const note = (variant: string, from: string, to: string): MutationNote => ({ pointer: null, in: "wire", variant, from, to });
  const wanted = (...ids: string[]): boolean => !only?.request_ids || ids.some((x) => only.request_ids!.includes(x));

  cfg.webhooks.forEach((w, wi) => {
    const r = byId.get(w.request)!;
    if (!wanted(r.id, w.id)) return;
    const hh = webhookHeaders(w.scheme);
    const tol = webhookTolerance(w.scheme);
    const sign = (x: Partial<WebhookSign>): WebhookSign => ({ key: wi, ts: "now", mutate: "none", id: webhookEventId(wi), ...x });
    const wire = (o: WireOverride = {}): WireRequest => wireFor(cfg, r, o);
    const declared = JSON.stringify(r.body);
    const base = { family: "WEBHOOK" as const, request_id: r.id, principal: r.principal, effect: r.effect };
    const reject = (key: string, strategy_id: string, test_class: TestClass, why: string, fail_code: string, m: MutationNote, steps: WireRequest[]): void =>
      push({ ...base, key: `webhook:${key}`, strategy_id, test_class, description: `webhook '${w.id}': ${why}`, expectation: "MUST_REJECT", fail_code, mutation: m, steps });
    const AUTH = "ADV-WEBHOOK-AUTH";

    // authentication
    reject("invalid_signature", AUTH, "PERMISSION", "the signature's first character flipped must be rejected", "WEBHOOK_SIGNATURE_NOT_VERIFIED",
      note("invalid_signature", "valid signature", "first signature character flipped"), [wire({ sign: sign({ mutate: "flip" }) })]);
    reject("missing_signature", AUTH, "PERMISSION", `the delivery without the ${hh.signature} header must be rejected`, "WEBHOOK_SIGNATURE_NOT_REQUIRED",
      note("missing_signature", "valid signature", `${hh.signature} omitted`), [wire({ sign: sign({ mutate: "omit" }) })]);
    reject("wrong_secret", AUTH, "PERMISSION", "a delivery signed with CDAS's published foreign secret must be rejected", "WEBHOOK_FOREIGN_SECRET_ACCEPTED",
      note("wrong_secret", "declared test secret", "CDAS foreign secret"), [wire({ sign: sign({ mutate: "wrong_secret" }) })]);
    if (tol !== null) {
      reject("stale_timestamp", AUTH, "PERMISSION", `a timestamp older than the declared tolerance (${tol} s) must be rejected`, "WEBHOOK_STALE_ACCEPTED",
        note("stale_timestamp", "now", `now - ${tol} s - margin`), [wire({ sign: sign({ ts: "stale" }) })]);
      reject("future_timestamp", AUTH, "PERMISSION", `a timestamp beyond the declared tolerance (${tol} s) in the future must be rejected`, "WEBHOOK_FUTURE_ACCEPTED",
        note("future_timestamp", "now", `now + ${tol} s + margin`), [wire({ sign: sign({ ts: "future" }) })]);
    } else for (const k of ["stale_timestamp", "future_timestamp"])
      skip(r.id, `NOT_APPLICABLE: webhook '${w.id}' ${k}: the ${w.scheme.kind} scheme${w.scheme.kind === "hmac_sha256" ? " (signing 'body')" : ""} signs no timestamp`);
    reject("modified_payload", AUTH, "PERMISSION", `the payload changed after signing (member '${WEBHOOK_MODIFIED_MEMBER}' added) must be rejected`, "WEBHOOK_MODIFIED_PAYLOAD_ACCEPTED",
      note("modified_payload", "signed body", `body + ${WEBHOOK_MODIFIED_MEMBER}`), [wire({ body: withValue(r.body!, `/${WEBHOOK_MODIFIED_MEMBER}`, true), sign: sign({ signed_body: declared }) })]);
    if (hh.signs_ts) reject("modified_timestamp", AUTH, "PERMISSION", "the signed timestamp changed after signing must be rejected", "WEBHOOK_MODIFIED_HEADER_ACCEPTED",
      note("modified_timestamp", "signed timestamp", "timestamp + 1 s after signing"), [wire({ sign: sign({ mutate: "modify_ts" }) })]);
    if (hh.signs_id) reject("modified_id", AUTH, "PERMISSION", `the signed ${hh.id} changed after signing must be rejected`, "WEBHOOK_MODIFIED_HEADER_ACCEPTED",
      note("modified_id", "signed id", "id changed after signing"), [wire({ sign: sign({ mutate: "modify_id" }) })]);
    if (!hh.signs_ts) skip(r.id, `NOT_APPLICABLE: webhook '${w.id}' modified_timestamp: the ${w.scheme.kind} scheme signs no timestamp`);
    if (!hh.signs_id) skip(r.id, `NOT_APPLICABLE: webhook '${w.id}' modified_id: the ${w.scheme.kind} scheme signs no id${hh.id !== null ? ` (${hh.id} is sent but not signed)` : ""}`);
    if (w.issuer !== undefined) reject("wrong_issuer", AUTH, "PERMISSION", `the declared wrong issuer in ${w.issuer.header} must be rejected`, "WEBHOOK_WRONG_ISSUER_ACCEPTED",
      note("wrong_issuer", "declared issuer", "declared wrong_value"), [wire({ headers: { [w.issuer.header]: w.issuer.wrong_value } })]);
    else if (w.scheme.kind !== "hmac_sha256")
      skip(r.id, `NOT_APPLICABLE: webhook '${w.id}' wrong issuer: the ${w.scheme.kind} protocol defines no issuer field (${ISSUERLESS[w.scheme.kind]})`);
    else skip(r.id, `NOT_PERFORMED: webhook '${w.id}' wrong issuer: no issuer {header, wrong_value} is declared, and the custom hmac_sha256 protocol cannot establish that it has no issuer`);

    // dedupe
    const noEffect = (key: string, strategy_id: string, test_class: TestClass, why: string, fail_code: string, m: MutationNote, steps: WireRequest[], judged: number, prior_required: boolean): void =>
      push({ ...base, key: `webhook:${key}`, strategy_id, test_class, description: `webhook '${w.id}': ${why}`, expectation: "NO_EFFECT", fail_code, mutation: m, steps, judged, ...(prior_required ? { prior_required: true } : {}) });
    noEffect("duplicate", "ADV-WEBHOOK-REPLAY", "IDEMPOTENCY", "the processed delivery sent again with identical bytes and headers must have no effect", "WEBHOOK_DUPLICATE_PROCESSED",
      note("duplicate", "one delivery", "the same delivery twice"), [wire(), wire({ sign: sign({ ts: "reuse" }) })], 1, true);
    const identity = w.event_id !== undefined || hh.id !== null;
    if (tol === null) skip(r.id, `NOT_APPLICABLE: webhook '${w.id}' replay_resigned: the scheme signs no timestamp, so a re-signed replay is byte-identical to the duplicate case`);
    else if (!identity) skip(r.id, `NOT_PERFORMED: webhook '${w.id}' replay_resigned: no event identity is declared (event_id) and the scheme has no id header`);
    else {
      const again = wire();
      again.delay_ms = 1100;
      noEffect("replay_resigned", "ADV-WEBHOOK-REPLAY", "IDEMPOTENCY", "the processed event re-signed with a fresh timestamp (same event id) must have no effect", "WEBHOOK_REPLAY_PROCESSED",
        note("replay_resigned", "one delivery", "same event, fresh timestamp and signature"), [wire(), again], 1, true);
    }

    // event type and schema (validly signed)
    if (w.unsupported_event_types.length === 0) skip(r.id, `NOT_PERFORMED: webhook '${w.id}' wrong event type: no unsupported_event_types are declared`);
    for (const t of w.unsupported_event_types) {
      const et = w.event_type!;
      const o: WireOverride = et.in === "body" ? { body: withValue(r.body!, et.pointer, t) } : { headers: { [et.pointer.slice(1)]: t } };
      noEffect(`event_type:${t}`, "ADV-WEBHOOK-EVENT", "NEGATIVE", `a validly signed delivery of the declared unsupported event type '${t}' must have no effect`, "WEBHOOK_UNSUPPORTED_EVENT_PROCESSED",
        { pointer: et.in === "body" ? et.pointer : null, in: et.in === "body" ? "body" : "header", variant: "unsupported_event_type", from: "declared type", to: JSON.stringify(t) }, [wire(o)], 0, false);
    }
    if (w.required_members.length === 0) skip(r.id, `NOT_PERFORMED: webhook '${w.id}' unexpected schema: no required_members are declared`);
    for (const m of w.required_members)
      push({ ...base, key: `webhook:missing_member:${m}`, strategy_id: "ADV-WEBHOOK-EVENT", test_class: "NEGATIVE", expectation: "MUST_REJECT", fail_code: "WEBHOOK_SCHEMA_NOT_ENFORCED",
        description: `webhook '${w.id}': a validly signed delivery without the declared required member ${m} must be rejected`,
        mutation: { pointer: m, in: "body", variant: "missing_member", from: "present", to: "(absent)" }, steps: [wire({ body: withValue(r.body!, m, undefined) })] });

    // chain order: authentication before schema
    const truncated = declared.slice(0, Math.max(1, Math.floor(declared.length / 2)));
    push({ ...base, key: "webhook:chain_order", strategy_id: "ADV-WEBHOOK-CHAIN", test_class: "PERMISSION", expectation: "CHAIN_ORDER",
      description: `webhook '${w.id}': an invalidly signed, schema-invalid delivery must get the same 4xx as the invalidly signed declared delivery (authentication first)`,
      mutation: note("chain_order", "valid delivery", "invalid signature + truncated JSON; reference: invalid signature"),
      steps: [wire({ sign: sign({ mutate: "flip" }), raw: { text: truncated } }), wire({ sign: sign({ mutate: "flip" }) })], judged: 0, control_step: 1 });
  });

  for (const o of cfg.webhook_orders) {
    const wf = cfg.webhooks.find((x) => x.id === o.first)!;
    const ws = cfg.webhooks.find((x) => x.id === o.second)!;
    const rf = byId.get(wf.request)!;
    const rs = byId.get(ws.request)!;
    if (!wanted(o.id, rf.id, rs.id, wf.id, ws.id)) continue;
    const steps = [wireFor(cfg, rs), wireFor(cfg, rf)];
    const common = { family: "WEBHOOK" as const, request_id: o.id, principal: rs.principal, strategy_id: "ADV-WEBHOOK-ORDER", test_class: "STATE_SEQUENCE" as const,
      key: `order:${o.when_reversed}`, depends_on_baseline: [rf.id, rs.id], steps, mutation: note("out_of_order", `${o.first}, ${o.second}`, `${o.second}, ${o.first}`) };
    if (o.when_reversed === "reject")
      push({ ...common, judged: 0, effect: rs.effect, expectation: "MUST_REJECT", fail_code: "WEBHOOK_OUT_OF_ORDER_ACCEPTED",
        description: `webhook order '${o.id}': '${o.second}' delivered before '${o.first}' must be rejected` });
    else if (o.when_reversed === "no_effect")
      push({ ...common, judged: 1, effect: rf.effect, expectation: "NO_EFFECT", fail_code: "WEBHOOK_OUT_OF_ORDER_PROCESSED",
        description: `webhook order '${o.id}': '${o.first}' delivered after '${o.second}' must have no effect` });
    else
      push({ ...common, judged: 1, effect: "write", expectation: "STATE_EQUALS", fail_code: "WEBHOOK_OUT_OF_ORDER_STATE", probe_ids: [o.final_state!.probe],
        state_equals: { probe: o.final_state!.probe, equals: o.final_state!.equals },
        description: `webhook order '${o.id}': after '${o.second}' then '${o.first}' the declared probe '${o.final_state!.probe}' must show the declared final state` });
  }
}
