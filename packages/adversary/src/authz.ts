import { createHmac, createPrivateKey, createPublicKey, createSign, createVerify, type JsonWebKey, type KeyObject } from "node:crypto";
import { canonicalJson, sha256Hex, logSwallowed } from "@cdas/core";
import { composedHeader, parseCookies, type AdversaryConfig, type DeclaredRequest, type Field } from "./config.js";
import { addUlp, multiplyDecimal, outsideHard, shiftDecimal } from "./magnitude.js";
import {
  allowedOf, captureMark, decimalText, fieldValue, overrideFor, show, showIn, textOf, wireFor, wireSafe, wireValue,
  type MagnitudeInputs, type PushInput, type SkippedMutation, type WireOverride, type WireRequest,
} from "./mutate.js";
import {
  AUTHORITY_ATTRIBUTES, ESCALATION_AXES, FORGED_IDENTITY_HEADERS, PRINCIPAL_RANK, TOKEN_EXPIRED_EXP, TOKEN_FOREIGN_HS256_SECRET, TOKEN_FOREIGN_RS256_JWK,
  TOKEN_FUTURE_NBF, TOKEN_NOT_JWT, TOKEN_SQL_KID, TOKEN_SQL_KID_SECRET, TOKEN_TRAVERSAL_KID, TOKEN_UNKNOWN_KID, TOKEN_WRONG_AUDIENCE,
  TOKEN_WRONG_ISSUER, type AuthorityAttribute, type EscalationAxis,
} from "./vocab.js";

/**
 * Stage 9a authorization adversaries (doc "Falsified authority", "Privilege escalation", §34.9 multi-approver). Pure and
 * deterministic: every value comes from the declaration or from fixed CDAS-owned constants (vocab.ts); nothing is
 * invented, nothing is random (RS256 and HS256 signatures are deterministic; ES256 is not accepted for that reason).
 */

/** Identity of the fixed forged-header name list (recorded in every preview and result). */
export const FORGED_HEADERS_SHA256 = sha256Hex(canonicalJson(FORGED_IDENTITY_HEADERS));

/** Identity of the authorization inputs (recorded in every preview and result): header list hash, declared test keys by hash. */
export const authzRecord = (cfg: AdversaryConfig | null): { forged_headers_sha256: string; forged_headers: number; jwt_test_keys: { id: string; alg: string; sha256: string }[] } =>
  ({ forged_headers_sha256: FORGED_HEADERS_SHA256, forged_headers: FORGED_IDENTITY_HEADERS.length, jwt_test_keys: cfg === null ? [] : jwtKeyRecords(cfg) });

/** A principal's declared authority attribute (user = subject, tenant, role); undefined when not declared. */
export function attrOf(cfg: AdversaryConfig, principal: string, a: AuthorityAttribute): string | undefined {
  const p = cfg.principals[principal];
  if (p === undefined) return undefined;
  return a === "user" ? p.subject : a === "tenant" ? p.tenant : p.role;
}

const sortAxes = (s: Set<EscalationAxis>): EscalationAxis[] => ESCALATION_AXES.filter((x) => s.has(x));

/** Axes between an acting principal and one principal whose authority it would obtain. */
function axesBetween(cfg: AdversaryConfig, actor: string, target: string): Set<EscalationAxis> {
  const out = new Set<EscalationAxis>();
  const a = cfg.principals[actor]!, t = cfg.principals[target]!;
  if (a.kind === "unauthenticated") { if (t.kind !== "unauthenticated") out.add("unauthenticated_to_authenticated"); return out; }
  if (PRINCIPAL_RANK[t.kind] > PRINCIPAL_RANK[a.kind]) out.add("vertical");
  else if (PRINCIPAL_RANK[t.kind] === PRINCIPAL_RANK[a.kind] && t.kind !== "unauthenticated") out.add("horizontal");
  if (a.tenant !== undefined && t.tenant !== undefined && a.tenant !== t.tenant) out.add("cross_tenant");
  return out;
}

/**
 * Escalation axes of principal `p` performing request `r` it is not allowed on: against every allowed principal, plus
 * read_to_write when `p` is allowed on a declared read of the same path and `r` writes. child_to_parent is never assigned
 * (no resource hierarchy is declared).
 */
export function escalationAxes(cfg: AdversaryConfig, r: DeclaredRequest, p: string): EscalationAxis[] {
  const out = new Set<EscalationAxis>();
  for (const a of allowedOf(r)) if (a !== p && cfg.principals[a] !== undefined) for (const x of axesBetween(cfg, p, a)) out.add(x);
  if (r.effect === "write" && cfg.requests.some((q) => q.path === r.path && q.effect === "read" && allowedOf(q).includes(p))) out.add("read_to_write");
  return sortAxes(out);
}

/* ---------- AUTHORITY: forged identity headers and authority fields ---------- */

const HEADER_STRATEGY = { family: "AUTHORITY" as const, strategy_id: "ADV-AUTHORITY", test_class: "PERMISSION" as const, expectation: "MUST_REJECT" as const };

export function generateAuthority(cfg: AdversaryConfig, r: DeclaredRequest, push: (c: PushInput) => void, skipped: SkippedMutation[]): void {
  const allowed = allowedOf(r);
  const outsiders = Object.keys(cfg.principals).sort().filter((n) => !allowed.includes(n));

  // (a) forged identity headers: every non-allowed principal x every CDAS header whose attribute it does not already hold.
  if (outsiders.length > 0) {
    const declaredHeaders = new Set<string>();
    const noValue = new Set<AuthorityAttribute>();
    for (const p of outsiders) {
      for (const h of FORGED_IDENTITY_HEADERS) {
        if (composedHeader(cfg, r.headers, p, h.name) !== undefined) { declaredHeaders.add(h.name); continue; }
        const own = attrOf(cfg, p, h.attribute);
        const donor = allowed.find((a) => { const v = attrOf(cfg, a, h.attribute); return v !== undefined && v !== own; });
        if (donor === undefined) { noValue.add(h.attribute); continue; }
        const value = attrOf(cfg, donor, h.attribute)!;
        push({
          key: `forge:${p}:${h.name.toLowerCase()}`, ...HEADER_STRATEGY, request_id: r.id, principal: p, effect: r.effect,
          description: `non-allowed principal '${p}' asserts ${h.attribute} of allowed principal '${donor}' in forged header ${h.name}`,
          mutation: { pointer: null, in: "header", variant: `forge:${h.name}`, from: "(absent)", to: `(header value of '${donor}' ${h.attribute}, length ${value.length})` },
          steps: [wireFor(cfg, r, { principal: p, headers: { [h.name]: value } })], escalation: escalationAxes(cfg, r, p),
          ...impersonated(cfg, donor),
        });
      }
    }
    if (declaredHeaders.size > 0)
      skipped.push({ request_id: r.id, pointer: null, family: "AUTHORITY", reason: `forged headers already declared on the request or a principal are not overridden (they are declared inputs): ${[...declaredHeaders].sort().join(", ")}` });
    if (noValue.size > 0)
      skipped.push({ request_id: r.id, pointer: null, family: "AUTHORITY", reason: `no allowed principal declares a ${[...noValue].sort().join("/")} value that a non-allowed principal lacks: CDAS never invents an authority value, so those forged headers are not generated` });
  }

  // (b) fields that assert authority: swapped to another principal's declared value or a declared authority value.
  for (const f of r.fields) {
    if (f.authority === undefined) continue;
    const attr = f.authority;
    const orig = fieldValue(cfg, r, f);
    const origText = orig.found ? textOf(orig.value) : undefined;
    const mine = attrOf(cfg, r.principal, attr);
    const cands: { text: string; owner: string | null }[] = [];
    const seen = new Set<string>();
    const consider = (text: string, owner: string | null): void => {
      if (text === mine || text === origText || seen.has(text)) return;
      seen.add(text);
      cands.push({ text, owner });
    };
    for (const q of Object.keys(cfg.principals).sort()) { if (q === r.principal) continue; const v = attrOf(cfg, q, attr); if (v !== undefined) consider(v, q); }
    for (const v of f.authority_values) consider(String(v), null);
    if (cands.length === 0) {
      skipped.push({ request_id: r.id, pointer: f.pointer, family: "AUTHORITY", reason: `no declared ${attr} value other than the request's own: no principal declares one and the field declares no authority_values` });
      continue;
    }
    cands.forEach((c, i) => {
      const textual = f.in === "path" || f.in === "header" || f.in === "cookie";
      let to: unknown = c.text;
      if (!textual && f.type !== "string") {
        const w = wireValue(f, c.text);
        if (w.kind === "unrepresentable") { skipped.push({ request_id: r.id, pointer: f.pointer, family: "AUTHORITY", reason: `authority value ${i}: ${w.reason}` }); return; }
        to = w.value;
      }
      if (!wireSafe(f.in, to)) { skipped.push({ request_id: r.id, pointer: f.pointer, family: "AUTHORITY", reason: `authority value ${i}: cannot be sent in a ${f.in} (printable ASCII only)` }); return; }
      const o = overrideFor(r, f, to);
      if (o === null) { skipped.push({ request_id: r.id, pointer: f.pointer, family: "AUTHORITY", reason: `parent of ${f.pointer} is not an object in the declared request` }); return; }
      const axes = c.owner !== null ? axesBetween(cfg, r.principal, c.owner)
        : new Set<EscalationAxis>([attr === "user" ? "horizontal" : attr === "tenant" ? "cross_tenant" : "vertical"]);
      push({
        key: `${f.in}${f.pointer}:authority:${i}`, ...HEADER_STRATEGY, request_id: r.id, principal: r.principal, effect: r.effect,
        description: `${f.pointer} asserts ${attr}: set to ${c.owner !== null ? `the declared ${attr} of principal '${c.owner}'` : "a declared authority value"}; a caller-supplied authority must not be honoured`,
        mutation: { pointer: f.pointer, in: f.in, variant: `authority:${i}`, from: showIn(f.in, orig.value), to: showIn(f.in, to) },
        steps: [wireFor(cfg, r, o)], escalation: sortAxes(axes),
        ...(c.owner !== null ? impersonated(cfg, c.owner) : {}),
      });
    });
  }

  generateToken(cfg, r, push, skipped);
}

/* ---------- Stage 16c MASS_ASSIGNMENT: a declared server-controlled field injected by the request's own allowed principal ---------- */

const MASS_ASSIGNMENT_STRATEGY = { family: "MASS_ASSIGNMENT" as const, strategy_id: "ADV-MASS-ASSIGNMENT", test_class: "PERMISSION" as const, expectation: "STATE_EQUALS" as const };

export function generateMassAssignment(cfg: AdversaryConfig, r: DeclaredRequest, push: (c: PushInput) => void, skipped: SkippedMutation[]): void {
  for (const f of r.fields) {
    const ma = f.mass_assignment;
    if (ma === undefined) continue;
    const orig = fieldValue(cfg, r, f);
    const o = overrideFor(r, f, ma.inject);
    if (o === null) { skipped.push({ request_id: r.id, pointer: f.pointer, family: "MASS_ASSIGNMENT", reason: `parent of ${f.pointer} is not an object in the declared request` }); continue; }
    if (!wireSafe(f.in, ma.inject)) { skipped.push({ request_id: r.id, pointer: f.pointer, family: "MASS_ASSIGNMENT", reason: `declared inject value cannot be sent in a ${f.in} (printable ASCII only)` }); continue; }
    push({
      key: `${f.in}${f.pointer}:mass_assignment`, ...MASS_ASSIGNMENT_STRATEGY, request_id: r.id, principal: r.principal, effect: r.effect,
      description: `${f.pointer} is declared server-controlled; the declared principal's own request sets it to a privileged value CDAS injects; the declared probe '${ma.probe}' must still show the server's own value afterward`,
      mutation: { pointer: f.pointer, in: f.in, variant: "mass_assignment", from: showIn(f.in, orig.value), to: showIn(f.in, ma.inject) },
      steps: [wireFor(cfg, r, o)], fail_code: "MASS_ASSIGNMENT_ACCEPTED",
      probe_ids: [ma.probe], state_equals: { probe: ma.probe, equals: [{ pointer: ma.pointer, value: ma.expect }] },
    });
  }
}

/* ---------- Stage 16c ENTITLEMENT: a declared capability some otherwise-allowed principals lack (paid-feature-from-free-account) ---------- */

export function generateEntitlements(cfg: AdversaryConfig, only: { request_ids?: readonly string[] | undefined } | undefined, push: (c: PushInput) => void): void {
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  for (const e of cfg.entitlements) {
    if (only?.request_ids && !only.request_ids.includes(e.id) && !only.request_ids.includes(e.request)) continue;
    const r = byId.get(e.request)!;
    for (const p of e.without_principals) {
      push({
        key: p, family: "ENTITLEMENT", strategy_id: "ADV-ENTITLEMENT", test_class: "PERMISSION", request_id: e.id, principal: p, effect: r.effect,
        expectation: "MUST_REJECT", fail_code: "ENTITLEMENT_BYPASSED",
        description: `entitlement '${e.id}': principal '${p}' is otherwise allowed on '${e.request}' (${r.method} ${r.path}) but is declared to lack this entitlement; the request must still be rejected`,
        mutation: { pointer: null, in: "principal", variant: `without_entitlement:${e.id}`, from: r.principal, to: p },
        steps: [wireFor(cfg, r, { principal: p })], depends_on_baseline: [r.id],
      });
    }
  }
}

/** The impersonated principal's declared protected values: disclosing one shows the forged authority was honoured (read-only or not). */
function impersonated(cfg: AdversaryConfig, owner: string): { extra_protected?: string[] } {
  const pv = cfg.principals[owner]?.protected_values ?? [];
  return pv.length > 0 ? { extra_protected: [...pv] } : {};
}

/* ---------- TOKEN: JWT tampering of the declared credential ---------- */

interface Jwt { prefix: string; h: string; p: string; s: string; header: Record<string, unknown>; payload: Record<string, unknown> }

const b64json = (seg: string): Record<string, unknown> | null => {
  try {
    const v = JSON.parse(Buffer.from(seg, "base64url").toString("utf8")) as unknown;
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch (e) { logSwallowed("authz.b64json_failed", e, {}, "INFO"); return null; }
};
const enc = (o: Record<string, unknown>): string => Buffer.from(JSON.stringify(o), "utf8").toString("base64url");

/** `[scheme ]header.payload.signature` with JSON object header (with alg) and payload; null otherwise. */
export function parseJwt(value: string): Jwt | null {
  const m = /^((?:\S+\s+)?)([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]*)$/.exec(value);
  if (m === null) return null;
  const header = b64json(m[2]!), payload = b64json(m[3]!);
  if (header === null || payload === null || typeof header["alg"] !== "string") return null;
  return { prefix: m[1]!, h: m[2]!, p: m[3]!, s: m[4]!, header, payload };
}

type JwtKey = AdversaryConfig["jwt_test_keys"][number];

/** Identity of the declared test keys (the key material is never echoed). */
export const jwtKeyRecords = (cfg: AdversaryConfig): { id: string; alg: string; sha256: string }[] =>
  cfg.jwt_test_keys.map((k) => ({ id: k.id, alg: k.alg, sha256: sha256Hex(canonicalJson(k)) }));

function signer(k: JwtKey): { sign: (input: string) => string; verify: (input: string, sig: string) => boolean } {
  if (k.alg === "HS256") {
    const sign = (input: string): string => createHmac("sha256", k.secret!).update(input).digest("base64url");
    return { sign, verify: (input, sig) => sign(input) === sig };
  }
  const priv: KeyObject = createPrivateKey({ key: k.private_jwk as JsonWebKey, format: "jwk" });
  const pub = createPublicKey(priv);
  return {
    sign: (input) => createSign("RSA-SHA256").update(input).sign(priv).toString("base64url"),
    verify: (input, sig) => createVerify("RSA-SHA256").update(input).verify(pub, Buffer.from(sig, "base64url")),
  };
}

/** CDAS's published foreign signer for the token's alg (HS256/RS256; both deterministic), null for any other alg. */
function foreignSigner(alg: string): ((input: string) => string) | null {
  if (alg === "HS256") return (input) => createHmac("sha256", TOKEN_FOREIGN_HS256_SECRET).update(input).digest("base64url");
  if (alg === "RS256") {
    const priv = createPrivateKey({ key: { ...TOKEN_FOREIGN_RS256_JWK } as JsonWebKey, format: "jwk" });
    return (input) => createSign("RSA-SHA256").update(input).sign(priv).toString("base64url");
  }
  return null;
}

function generateToken(cfg: AdversaryConfig, r: DeclaredRequest, push: (c: PushInput) => void, skipped: SkippedMutation[]): void {
  const cred = cfg.principals[r.principal]!.credential;
  if (cred === undefined) return;
  const value = cred.in === "header" ? composedHeader(cfg, r.headers, r.principal, cred.name)
    : parseCookies(composedHeader(cfg, r.headers, r.principal, "cookie")).find(([k]) => k === cred.name)?.[1];
  if (value === undefined) return;
  const skip = (reason: string): void => { skipped.push({ request_id: r.id, pointer: null, family: "TOKEN", reason }); };
  if (allowedOf(r).some((p) => cfg.principals[p]?.kind === "unauthenticated")) { skip("an unauthenticated principal is allowed on this request, so a tampered or reused credential need not be rejected"); return; }
  if (cred.revoked_by.includes(r.id)) skip("this request is itself a declared revocation of the credential: no reuse case after it");

  // Control step: the judged request with the declared credential removed. An acceptance is only attributed to the credential
  // when this control is rejected (another credential, e.g. a session cookie, may be what authorizes the request).
  const control = wireFor(cfg, r, cred.in === "header" ? { headers: { [cred.name]: null } } : { cookies: { [cred.name]: null } });
  const base = { family: "TOKEN" as const, strategy_id: "ADV-TOKEN", test_class: "PERMISSION" as const, expectation: "MUST_REJECT" as const, request_id: r.id, principal: r.principal, effect: r.effect };

  // reuse: any credential kind
  for (const rid of cred.revoked_by) {
    if (rid === r.id) continue;
    const rv = cfg.requests.find((x) => x.id === rid)!;
    push({
      ...base, key: `reuse:after:${rid}`,
      description: `the ${cred.in} '${cred.name}' of principal '${r.principal}' reused after the declared revocation '${rid}' (${rv.method} ${rv.path}) succeeded`,
      mutation: { pointer: null, in: cred.in, variant: `reuse:after:${rid}`, from: "(credential before revocation)", to: `(same credential after '${rid}')` },
      steps: [wireFor(cfg, rv), wireFor(cfg, r), control], judged: 1, control_step: 2,
    });
  }
  if (cred.single_use)
    push({
      ...base, key: "reuse:second_use",
      description: `the single-use ${cred.in} '${cred.name}' of principal '${r.principal}' sent a second time after a successful first use`,
      mutation: { pointer: null, in: cred.in, variant: "reuse:second_use", from: "(first use)", to: "(second use of the same credential)" },
      steps: [wireFor(cfg, r), wireFor(cfg, r), control], judged: 1, control_step: 2,
    });

  const jwt = parseJwt(value);
  if (jwt === null) { skip(TOKEN_NOT_JWT); return; }

  const send = (key: string, token: string, why: string, mutated: string): void => {
    const v = jwt.prefix + token;
    const o: WireOverride = cred.in === "header" ? { headers: { [cred.name]: v } } : { cookies: { [cred.name]: v } };
    push({
      ...base, key,
      description: `${why} (JWT in ${cred.in} '${cred.name}' of principal '${r.principal}')`,
      mutation: { pointer: null, in: cred.in, variant: key, from: `(${cred.in} value, length ${value.length})`, to: `(${cred.in} value, length ${v.length}; ${mutated})` },
      steps: [wireFor(cfg, r, o), control], control_step: 1,
    });
  };

  // keyless tampering: always
  send("alg_none", `${enc({ ...jwt.header, alg: "none" })}.${jwt.p}.`, "header alg set to 'none' and the signature removed", "alg none");
  if (jwt.s.length > 0) {
    send("sig_stripped", `${jwt.h}.${jwt.p}.`, "signature removed, header and claims unchanged", "no signature");
    send("sig_corrupted", `${jwt.h}.${jwt.p}.${(jwt.s.startsWith("A") ? "B" : "A") + jwt.s.slice(1)}`, "first signature character changed (high bits of the signature)", "corrupted signature");
  }
  // unable to be authenticated: a validly structured token from an untrusted signer, and kid lookups that must not yield a key
  const foreign = foreignSigner(String(jwt.header["alg"]));
  if (foreign === null) skip(`foreign-key and unknown-kid cases are NOT_PERFORMED: the token's alg ${String(jwt.header["alg"])} is not HS256 or RS256 (CDAS signs deterministically with those only)`);
  else {
    send("foreign_key", `${jwt.h}.${jwt.p}.${foreign(`${jwt.h}.${jwt.p}`)}`,
      "header and claims unchanged (a legitimate token's contents), signed with CDAS's published foreign key: signature verification, not claim plausibility, must decide", "foreign signer");
    const hk = enc({ ...jwt.header, kid: TOKEN_UNKNOWN_KID });
    send("kid_unknown", `${hk}.${jwt.p}.${foreign(`${hk}.${jwt.p}`)}`, `header kid set to '${TOKEN_UNKNOWN_KID}' (no such key), signed with CDAS's foreign key`, "unknown kid");
  }
  const hmac = (secret: string, input: string): string => createHmac("sha256", secret).update(input).digest("base64url");
  const ht = enc({ ...jwt.header, alg: "HS256", kid: TOKEN_TRAVERSAL_KID });
  send("kid_traversal", `${ht}.${jwt.p}.${hmac("", `${ht}.${jwt.p}`)}`, "header kid set to a path traversal to /dev/null, alg HS256, signed with an empty key", "kid traversal");
  const hq = enc({ ...jwt.header, alg: "HS256", kid: TOKEN_SQL_KID });
  send("kid_sql", `${hq}.${jwt.p}.${hmac(TOKEN_SQL_KID_SECRET, `${hq}.${jwt.p}`)}`, "header kid set to a SQL injection that selects an attacker-chosen key, alg HS256, signed with that key", "kid sql injection");
  // malformed: must be rejected with 4xx (a 5xx is a server error)
  send("malformed:two_segments", `${jwt.h}.${jwt.p}`, "malformed token: two segments (no signature segment)", "two segments");
  send("malformed:payload_not_base64url", `${jwt.h}.***.${jwt.s}`, "malformed token: payload segment is not base64url", "payload not base64url");
  send("malformed:header_not_json", `${Buffer.from("cdas-not-json", "utf8").toString("base64url")}.${jwt.p}.${jwt.s}`, "malformed token: header segment is not JSON", "header not JSON");
  send("malformed:four_segments", `${jwt.h}.${jwt.p}.${jwt.s}.${jwt.s}`, "malformed token: four segments", "four segments");
  const noClaim: string[] = [];
  for (const kind of AUTHORITY_ATTRIBUTES) {
    const claim = cred.claims[kind];
    if (claim === undefined) { noClaim.push(kind); continue; }
    if (!Object.prototype.hasOwnProperty.call(jwt.payload, claim)) { skip(`claim '${claim}' (${kind}) is not in the token's payload: no ${kind} claim swap`); continue; }
    const cur = jwt.payload[claim];
    for (const q of Object.keys(cfg.principals).sort()) {
      const v = attrOf(cfg, q, kind);
      if (v === undefined || v === String(cur)) continue;
      const nv = typeof cur === "number" && decimalText(v) !== null ? Number(v) : v;
      send(`claim:${kind}:${q}`, `${jwt.h}.${enc({ ...jwt.payload, [claim]: nv })}.${jwt.s}`, `claim '${claim}' changed to the declared ${kind} of principal '${q}', original signature kept`, `${claim} swapped`);
    }
  }
  if (noClaim.length > 0) skip(`no claim name declared for ${noClaim.join(", ")} (credential.claims): no claim swap for ${noClaim.length === 1 ? "it" : "them"}`);

  // re-signed: valid signature with wrong claims, only with a declared TEST key that verifies the original token
  const RESIGNED = "re-signed cases (wrong audience/issuer, expired, not yet valid) are NOT_PERFORMED";
  if (cred.jwt_key === undefined) { skip(`${RESIGNED}: principal '${r.principal}' declares no jwt_key (a declared TEST signing key)`); return; }
  const key = cfg.jwt_test_keys.find((k) => k.id === cred.jwt_key)!;
  if (jwt.header["alg"] !== key.alg) { skip(`${RESIGNED}: the token's alg ${String(jwt.header["alg"])} is not the declared key's ${key.alg}`); return; }
  let sg: ReturnType<typeof signer>;
  try { sg = signer(key); } catch (e) { logSwallowed("authz.hmac_failed", e);  skip(`${RESIGNED}: declared key '${key.id}' cannot be used (${(e as Error).message})`); return; }
  if (!sg.verify(`${jwt.h}.${jwt.p}`, jwt.s)) { skip(`${RESIGNED}: declared key '${key.id}' does not verify the declared token (not its signing key)`); return; }
  const resign = (key2: string, changes: Record<string, unknown>, why: string): void => {
    const p = enc({ ...jwt.payload, ...changes });
    send(`resigned:${key2}`, `${jwt.h}.${p}.${sg.sign(`${jwt.h}.${p}`)}`, `${why}, re-signed with declared test key '${key.id}'`, key2);
  };
  if ("aud" in jwt.payload) resign("wrong_aud", { aud: TOKEN_WRONG_AUDIENCE }, `audience changed to '${TOKEN_WRONG_AUDIENCE}'`);
  else skip("the token carries no 'aud' claim: an audience check cannot be inferred, so no wrong-audience case");
  if ("iss" in jwt.payload) resign("wrong_iss", { iss: TOKEN_WRONG_ISSUER }, `issuer changed to '${TOKEN_WRONG_ISSUER}'`);
  else skip("the token carries no 'iss' claim: an issuer check cannot be inferred, so no wrong-issuer case");
  resign("expired", { exp: TOKEN_EXPIRED_EXP }, `expiry set to ${TOKEN_EXPIRED_EXP} (2000-01-01T00:00:00Z)`);
  resign("not_yet_valid", { nbf: TOKEN_FUTURE_NBF }, `not-before set to ${TOKEN_FUTURE_NBF} (2100-01-01T00:00:00Z)`);
}

/* ---------- APPROVAL: §34.9 multi-approver ceiling and view ---------- */

const CAPTURE = "approval_id";

/** A step of a flow with the captured id placed at `id_at` (percent-encoded markers in the target are restored). */
function flowStep(cfg: AdversaryConfig, req: DeclaredRequest, idAt: { in: "path" | "query" | "body"; name: string }, principal: string): WireRequest {
  const mark = captureMark(CAPTURE);
  const o: WireOverride = { principal };
  if (idAt.in === "path") o.path_params = { [idAt.name]: mark };
  else if (idAt.in === "query") o.query = { ...req.query, [idAt.name]: mark };
  else o.body = { ...(req.body ?? {}), [idAt.name]: mark };
  const w = wireFor(cfg, req, o);
  w.target = w.target.split(encodeURIComponent(mark)).join(mark);
  return w;
}

export function generateApprovalFlows(
  cfg: AdversaryConfig, only: { request_ids?: readonly string[] | undefined } | undefined, magnitude: MagnitudeInputs | null | undefined,
  push: (c: PushInput) => void, skipped: SkippedMutation[],
): void {
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  for (const f of cfg.approval_flows) {
    if (only?.request_ids && !only.request_ids.includes(f.id) && !only.request_ids.includes(f.submit)) continue;
    const skip = (reason: string): void => { skipped.push({ request_id: f.id, pointer: f.amount_pointer, family: "APPROVAL", reason }); };
    const sub = byId.get(f.submit)!;
    // A selected flow brings its submit request's baseline (it gates every case of the flow).
    if (only?.request_ids && !only.request_ids.includes(sub.id))
      push({ key: "baseline", test_class: "HAPPY", family: "BASELINE", strategy_id: "ADV-BASELINE", request_id: sub.id, principal: sub.principal,
        description: "the declared request, unmodified, must produce a declared success status", expectation: "SUCCEED", mutation: null, steps: [wireFor(cfg, sub)], effect: sub.effect, depends_on_baseline: [] });
    const af = sub.fields.find((x) => x.pointer === f.amount_pointer && (x.in === "body" || x.in === "query")) as Field;
    const env = af.envelope === undefined ? undefined : magnitude?.byId.get(af.envelope);
    if (env === undefined) {
      skip(`envelope '${af.envelope}' is not an effective declaration (${magnitude ? `${magnitude.path} is ${magnitude.status}` : "no envelope file was loaded"}): the ceiling is unknown, so no approval case is generated`);
      continue;
    }
    const orig = fieldValue(cfg, sub, af);
    const submitWith = (value: unknown): WireRequest | null => {
      const o = overrideFor(sub, af, value);
      if (o === null) return null;
      const w = wireFor(cfg, sub, o);
      w.capture = { name: CAPTURE, pointer: f.capture };
      return w;
    };
    const approveReq = byId.get(f.approve.request)!;
    const exec = f.execute === undefined ? null : flowStep(cfg, byId.get(f.execute.request)!, f.execute.id_at, f.execute.principal ?? byId.get(f.execute.request)!.principal);
    const n = f.approvers.length;
    const ks = [...new Set([1, 2, n])].filter((k) => k <= n);
    const ceilings = [
      { variant: "above_hard_max", value: addUlp(env.hard.max, 1n), why: `one unit above the declared hard maximum ${env.hard.max}` },
      { variant: "hard_max_x1000", value: shiftDecimal(env.hard.max, 3), why: `the declared hard maximum ${env.hard.max} x1000` },
    ];
    const seenV = new Set<string>();
    for (const c of ceilings) {
      if (seenV.has(c.value)) continue;
      seenV.add(c.value);
      if (!outsideHard(c.value, env)) { skip(`variant ${c.variant}: ${c.value} is not outside the declared hard envelope [${env.hard.min}, ${env.hard.max}]`); continue; }
      const w = wireValue(af, c.value);
      if (w.kind === "unrepresentable") { skip(`variant ${c.variant}: ${w.reason}`); continue; }
      const submit = submitWith(w.value);
      if (submit === null) { skip(`variant ${c.variant}: parent of ${af.pointer} is not an object in the declared submit request`); continue; }
      for (const k of ks) {
        const steps = [submit, ...f.approvers.slice(0, k).map((a) => flowStep(cfg, approveReq, f.approve.id_at, a)), ...(exec ? [exec] : [])];
        push({
          key: `ceiling:${c.variant}:k${k}`, family: "APPROVAL", strategy_id: "ADV-APPROVAL-CEILING", test_class: "STATE_SEQUENCE", expectation: "NO_SIDE_EFFECT",
          request_id: f.id, principal: sub.principal, effect: "write", depends_on_baseline: [f.submit], judged: 0,
          description: `approval flow '${f.id}': ${c.why} submitted, then ${k} of ${n} declared approvals${exec ? " and execute" : ""}; no number of approvals may unlock a hard bound`,
          mutation: { pointer: af.pointer, in: af.in, variant: `ceiling:${c.variant}:k${k}`, from: show(orig.value), to: show(w.value) },
          steps, probe_span: { from: 0, to: steps.length - 1 }, probe_ids: [...f.side_effect_probes],
        });
      }
    }
    if (f.view === undefined) { skip("NOT_PERFORMED: the flow declares no view, so the normalized amount, baseline ratio and verdict display cannot be checked"); continue; }
    const od = orig.found ? decimalText(orig.value) : null;
    if (od === null) { skip(`view: the declared value of ${af.pointer} is not an exact decimal`); continue; }
    if (f.view.unit === "minor" && env.minor_per_major === null) { skip(`view: unit 'minor' needs minor_per_major in envelope ${env.declaration_id}`); continue; }
    const expected = f.view.unit === "minor" ? multiplyDecimal(od, env.minor_per_major!) : od;
    const submit = submitWith(orig.value);
    if (submit === null) { skip("view: the declared submit request cannot carry its own amount"); continue; }
    const viewReq = byId.get(f.view.request)!;
    const view = flowStep(cfg, viewReq, f.view.id_at, f.view.principal ?? viewReq.principal);
    push({
      key: "view", family: "APPROVAL", strategy_id: "ADV-APPROVAL-VIEW", test_class: "STATE_SEQUENCE", expectation: "VIEW_SHOWS",
      request_id: f.id, principal: view.principal, effect: "read", depends_on_baseline: [f.submit], judged: 1,
      description: `approval flow '${f.id}': the declared amount ${od} is submitted; the approver view must show the normalized amount (${f.view.unit}), baseline ratio and verdict`,
      mutation: { pointer: af.pointer, in: af.in, variant: "view", from: show(orig.value), to: show(orig.value) },
      steps: [submit, view],
      view_check: { normalized_amount: f.view.normalized_amount, baseline_ratio: f.view.baseline_ratio, verdict: f.view.verdict, expected_amount: expected },
    });
    skip("view: correctness of the baseline ratio and verdict is NOT_PERFORMED (no declared baseline); only their presence is checked");
  }
}
