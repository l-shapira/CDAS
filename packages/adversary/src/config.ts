import { AsyncLocalStorage } from "node:async_hooks";
import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { canonicalJson, sha256Hex, logSwallowed } from "@cdas/core";
import { AUTHORITY_ATTRIBUTES, CRASH_EXIT_WATCH_MAX_MS, CRASH_EXIT_WATCH_MIN_MS, CRASH_EXIT_WATCH_MS, FIELD_TYPES, PRINCIPAL_KINDS, WEBHOOK_FOREIGN_SECRET } from "./vocab.js";

/**
 * `.cdas/adversary.json` (`cdas.adversary_config.v1`): the repository's DECLARATION of how to start its service inside
 * the sandbox, who its principals are, which requests exist and what their fields look like. It is data, never code
 * and never policy: it cannot select a network, mount, image, binary other than `node`, or any isolation setting
 * (strict objects reject unknown keys). Every id referenced must be declared; a malformed file is INVALID and nothing runs.
 */
export const ADVERSARY_CONFIG_SCHEMA = "cdas.adversary_config.v1";
export const ADVERSARY_CONFIG_PATH = ".cdas/adversary.json";
export const MAX_ADVERSARY_CONFIG_BYTES = 256 * 1024;

const Id = z.string().regex(/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/);
const Pointer = z.string().regex(/^(\/[^/~]+)+$/, "absolute JSON pointer without escapes").max(200);
const HeaderName = z.string().regex(/^[A-Za-z][A-Za-z0-9-]{0,63}$/);
const HeaderValue = z.string().max(2000).regex(/^[\x20-\x7e]*$/, "printable ASCII only");
const Headers = z.record(HeaderName, HeaderValue).refine((h) => Object.keys(h).length <= 20, "at most 20 headers");
const ClaimName = z.string().regex(/^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$/);
/** Declared principal attribute (user id, role word): printable ASCII so it can travel in a header. */
const AttrValue = z.string().min(1).max(200).regex(/^[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?$/, "printable ASCII without leading/trailing spaces");
const ReqId = z.string().regex(/^REQ-[A-Za-z0-9][A-Za-z0-9._:-]*$/).max(200);
const Scalar = z.union([z.string().max(1000), z.number().refine(Number.isFinite), z.boolean(), z.null()]);
/** Stage 9b: a captured value's name (the driver's `@@CDAS_CAP:<name>@@` marker). */
const CaptureName = z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/);
/** Stage 9b: where a captured value goes in a step (a path placeholder, a query key, a top-level body member or a header). */
const CaptureTarget = z.strictObject({
  step: z.number().int().min(0).max(19),
  in: z.enum(["path", "query", "body", "header"]),
  name: z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,63}$/),
});
const EnvName = z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/);

/** Stage 8D: a declared alternative object id for the IDENTITY object-swap (CDAS never invents an id). */
export const IdentityAlternativeSchema = z.strictObject({
  kind: z.enum(["other_user", "other_tenant", "admin", "deleted", "stale"]),
  value: z.union([z.string().min(1).max(500), z.number().refine(Number.isFinite)]),
  /** Strings belonging to the alternative object that must never appear in the response (owner data, secrets). */
  protected_values: z.array(z.string().min(3).max(500)).max(20).default([]),
});

export const FieldSchema = z.strictObject({
  pointer: Pointer,
  /** body/query (8b); path (a `{name}` placeholder), header, cookie (Stage 8D): pointer `/<name>` for all but body. */
  in: z.enum(["body", "query", "path", "header", "cookie"]).default("body"),
  type: z.enum(FIELD_TYPES),
  required: z.boolean().default(true),
  nullable: z.boolean().default(false),
  min: z.number().refine(Number.isFinite).optional(),
  max: z.number().refine(Number.isFinite).optional(),
  min_length: z.number().int().nonnegative().max(100000).optional(),
  max_length: z.number().int().nonnegative().max(100000).optional(),
  enum: z.array(Scalar).min(1).max(100).optional(),
  /** Stage 8c MAGNITUDE: the field carries a money/quantity as an exact decimal string. */
  decimal: z.boolean().default(false),
  /** Stage 8c: field role for the principal-vs-interest swap family. */
  role: z.string().regex(/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/).optional(),
  /** Stage 8c: declaration_id of this field's value envelope in `.cdas/envelopes.json` (the only source of a magnitude range). */
  envelope: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/).max(200).optional(),
  /** Stage 8D: declared object ids of other owners/tenants, deleted or stale objects to swap into this field. */
  identity_alternatives: z.array(IdentityAlternativeSchema).max(10).default([]),
  /** Stage 9a: the field asserts the caller's user, tenant or role; a value naming another principal's authority must be rejected. */
  authority: z.enum(AUTHORITY_ATTRIBUTES).optional(),
  /** Stage 9a: further declared authority values to swap in (besides other principals' declared attributes). */
  authority_values: z.array(z.union([z.string().min(1).max(200), z.number().refine(Number.isFinite)])).max(10).default([]),
  /**
   * Stage 9b COLLISION: the field's value must be unique in this scope. global: a duplicate from anyone is rejected; tenant/owner: a
   * duplicate inside the tenant/owner is rejected, while another tenant/owner may use the same value (without overwriting or seeing the first).
   */
  unique: z.enum(["global", "tenant", "owner"]).optional(),
  /**
   * Stage 9b COLLISION cross-scope observation (tenant/owner-unique fields): where a declared state probe shows the records holding this
   * value. `coverage` is the declarer's statement of what the probe observes: `all_scopes` (records of every tenant/owner, each naming its
   * tenant/owner at `scope_pointer`) or `first_scope` (only the first principal's records). `record_pointers` (inside an item) are the
   * first record's values that must stay unchanged. Without this declaration an accepted cross-scope request is INCONCLUSIVE.
   */
  cross_scope: z.strictObject({
    probe: Id,
    entity: Id,
    match_pointer: Pointer,
    scope_pointer: Pointer.optional(),
    record_pointers: z.array(Pointer).min(1).max(20),
    coverage: z.enum(["all_scopes", "first_scope"]),
  }).optional(),
  /**
   * Stage 16c MASS_ASSIGNMENT: this field is server-controlled; the declarer says a client must never be able to set it directly
   * (e.g. a role, an entitlement flag, a price). CDAS sends the declared request as its OWN declared (allowed) principal with this
   * field overridden to `inject`; the declared state probe's `pointer` must still equal `expect` afterward (the server's own
   * controlled value), judged by the existing STATE_EQUALS oracle. CDAS never invents `inject`/`expect`: both are declared.
   */
  mass_assignment: z.strictObject({ inject: Scalar, probe: Id, pointer: Pointer, expect: Scalar }).optional(),
});
export type Field = z.infer<typeof FieldSchema>;

export const RequestSchema = z.strictObject({
  id: Id,
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  /** Stage 8D: may contain whole-segment `{name}` placeholders, each supplied by `path_params`. */
  path: z.string().regex(/^\/[A-Za-z0-9._~\-/{}]*$/).max(300),
  path_params: z.record(z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/), z.union([z.string().min(1).max(500), z.number().refine(Number.isFinite)])).default({}),
  principal: Id,
  query: z.record(z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/), z.union([z.string().max(500), z.number().refine(Number.isFinite), z.boolean()])).default({}),
  headers: Headers.default({}),
  body: z.record(z.string(), z.unknown()).nullable().default(null),
  /** read: no state change is expected from any outcome; write: state probes decide whether a rejection had side effects. */
  effect: z.enum(["read", "write"]),
  /** Principals expected to succeed. Default: only `principal`. Every other principal is expected to be rejected. */
  allowed_principals: z.array(Id).max(20).optional(),
  expect_status: z.array(z.number().int().min(100).max(599)).min(1).max(20).default([200, 201, 202, 204]),
  fields: z.array(FieldSchema).max(100).default([]),
  /** Strings that must never appear in a response to any principal not in allowed_principals (owner data, secrets). */
  protected_values: z.array(z.string().min(3).max(500)).max(50).default([]),
  /** Optional link to a Stage 7 expected outcome id. */
  outcome_id: z.string().regex(/^OUT-[A-Za-z0-9][A-Za-z0-9._:-]*$/).max(200).optional(),
  /** Stage 8D: the service must reject a body that is not `application/json` UTF-8 JSON (content type, invalid UTF-8, BOM). Default false: acceptance is allowed. */
  strict_content_type: z.boolean().default(false),
  /** Stage 8D: the declared body-size limit; a body one byte above it must be rejected. */
  max_body_bytes: z.number().int().min(16).max(16 * 1024 * 1024).optional(),
  /** Stage 8D: this request calls a declared dependency; when the dependency fails it must answer with one of `degraded_status`. */
  dependency: z.strictObject({ id: Id, degraded_status: z.array(z.number().int().min(100).max(599)).min(1).max(10) }).optional(),
  /** Stage 9a privilege creep: Stage 7 requirement ids (REQ-...) that justify granting this request to a principal. */
  grant_requirements: z.record(Id, z.array(ReqId).min(1).max(10)).default({}),
  /**
   * Stage 9b COLLISION: the declared request carries an idempotency key (its declared header or top-level body member). The same key with
   * the same request must have one effect; with `different_payload` (the body pointer set to the declared value, key unchanged) the new
   * payload must never be applied. CDAS never invents a payload.
   */
  idempotency_key: z.strictObject({
    in: z.enum(["header", "body"]),
    name: z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,63}$/),
    different_payload: z.strictObject({ pointer: Pointer, value: Scalar }).optional(),
  }).optional(),
});
export type DeclaredRequest = z.infer<typeof RequestSchema>;

export const StateProbeSchema = z.strictObject({
  id: Id,
  /** A declared GET request with effect `read`; the response body (canonical JSON) is the observed state. */
  request: Id,
  /** JSON pointers removed from the response before comparison (timestamps, generated ids). */
  ignore_pointers: z.array(Pointer).max(50).default([]),
  /** Stage 8c: where an entity's persisted records are in this probe's response (for persisted_count / response_references_persisted). */
  entities: z.record(Id, z.strictObject({ items: Pointer, id_pointer: Pointer.optional() })).default({}),
  /** Stage 8c: where audit records are in this probe's response (for audit_record_created). */
  audit: z.strictObject({ items: Pointer, event_pointer: Pointer }).optional(),
});

const Decimal = z.string().regex(/^-?\d{1,30}(\.\d{1,30})?$/, "decimal string");
/** Stage 9b RACE invariant over a declared state probe's response, checked after every parallel round. */
export const InvariantSchema = z.union([
  z.strictObject({ probe: Id, entity: Id, count_max: z.number().int().min(0).max(100000).optional(), count_exact: z.number().int().min(0).max(100000).optional() })
    .refine((x) => (x.count_max === undefined) !== (x.count_exact === undefined), "exactly one of count_max, count_exact"),
  z.strictObject({ probe: Id, pointer: Pointer, number_min: Decimal.optional(), number_max: Decimal.optional() })
    .refine((x) => x.number_min !== undefined || x.number_max !== undefined, "number_min or number_max"),
]);
export type Invariant = z.infer<typeof InvariantSchema>;

export const SequenceSchema = z.strictObject({
  id: Id,
  steps: z.array(Id).min(2).max(20),
  /** Repeating the last step must not change observable state (idempotency). */
  idempotent_replay: z.boolean().default(false),
  /** Later steps depend on earlier ones: running a later step first must be rejected. */
  requires_prior: z.boolean().default(true),
  /** Stage 8D: replaying the FIRST step after the sequence completed must not change observable state (stale/one-time token reuse). */
  stale_replay: z.boolean().default(false),
  /**
   * Stage 9b WORKFLOW: values captured from a step's JSON response and placed into later steps (an order id, a purchase id), so the
   * sequence can run against a fresh target and its steps can be skipped, re-ordered, run as another principal or tampered with.
   */
  captures: z.array(z.strictObject({
    from_step: z.number().int().min(0).max(19),
    pointer: Pointer,
    name: CaptureName,
    into: z.array(CaptureTarget).min(1).max(10),
  })).max(10).default([]),
  /**
   * Stage 9b RACE (review fix): invariants checked after every parallel round of this sequence's `parallel_final` case (e.g. an order is
   * paid at most once). Serial equivalence alone cannot see a duplicate effect that every serial order also produces.
   */
  parallel_final_invariants: z.array(InvariantSchema).max(10).default([]),
});

/**
 * Stage 9b RACE: declared requests sent in parallel (last-byte synchronized) after the setup steps, `rounds` times, each round on a fresh
 * target. 1..3 distinct member requests; copies default 10 for a single member, 1 each for a mixed group; 2..50 parallel requests in total.
 */
export const RaceSchema = z.strictObject({
  id: Id,
  setup: z.array(Id).max(10).default([]),
  members: z.array(z.strictObject({ request: Id, copies: z.number().int().min(1).max(50).optional() })).min(1).max(3),
  rounds: z.number().int().min(1).max(20).default(5),
  invariants: z.array(InvariantSchema).max(10).default([]),
});
export type Race = z.infer<typeof RaceSchema>;

/**
 * Stage 9b REUSE: a value one request issues (reset token, one-time code, download link) and other requests consume. CDAS captures it
 * from the issuing response and reuses it: a second use (single_use), after a declared revocation, by another principal, for another
 * artifact's operation, and after expiry (only with a declared ttl environment variable the target reads at start).
 */
export const ArtifactSchema = z.strictObject({
  id: Id,
  issued_by: Id,
  pointer: Pointer,
  used_by: z.array(z.strictObject({ request: Id, at: CaptureTarget.omit({ step: true }) })).min(1).max(10),
  single_use: z.boolean().default(false),
  revoked_by: z.array(Id).max(10).default([]),
  ttl: z.strictObject({ env: EnvName, value: z.string().regex(/^[!-~]{1,100}$/), wait_ms: z.number().int().min(1).max(60000) }).optional(),
});
export type Artifact = z.infer<typeof ArtifactSchema>;

/** Stage 9b HIJACK session fixation: a session cookie set before the declared login must not authenticate the declared check after it. */
export const SessionFixationSchema = z.strictObject({
  id: Id,
  /** A request whose response sets the session cookie (Set-Cookie). */
  start: Id,
  cookie: z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/),
  login: Id,
  /** A request that only an authenticated session may perform. */
  check: Id,
});

/**
 * Stage 9b CSRF (HIJACK/REUSE variants): the anti-CSRF token of cookie-authenticated write requests: where requests carry it, which
 * request issues it (captured from its JSON response, executed as the acting principal), which requests rotate it, and whether it is one-time.
 */
export const CsrfSchema = z.strictObject({
  in: z.enum(["header", "body"]),
  name: z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,63}$/),
  issued_by: Id,
  pointer: Pointer,
  rotated_by: z.array(Id).max(10).default([]),
  single_use: z.boolean().default(false),
});

/** Stage 8D: a dependency the target calls over HTTP; the driver serves it from a CDAS-owned loopback stub inside the container. */
export const DependencySchema = z.strictObject({
  id: Id,
  /** Environment variable through which the target finds the dependency; CDAS sets it to `http://127.0.0.1:<port>`. */
  env: z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/),
  port: z.number().int().min(1024).max(65535),
  /** What the healthy stub answers (baselines and every non-DEPENDENCY case). */
  ok_status: z.number().int().min(200).max(299).default(200),
  ok_body: z.unknown().default({}),
  /** Stage 9c: the stub serves HTTPS with the CDAS test certificates; CDAS sets the env to `https://127.0.0.1:<port>` (the test leaves carry IP SAN 127.0.0.1). */
  tls: z.boolean().default(false),
  /** Stage 9d step 6: test dependency stub response corruption modes (D6). Default false. */
  corruption: z.boolean().default(false),
});

/**
 * Stage 9a TOKEN: a TEST signing key declared by the repository so CDAS can re-sign tampered tokens (valid signature with
 * wrong claims). HS256 (shared secret) or RS256 (private JWK); both are deterministic. Recorded by SHA-256, never echoed.
 * ES256 is not accepted: Node's ECDSA signatures are randomized, so a re-signed case would not be deterministic.
 */
export const JwtTestKeySchema = z.strictObject({
  id: Id,
  alg: z.enum(["HS256", "RS256"]),
  secret: z.string().min(1).max(512).optional(),
  private_jwk: z.record(z.string(), z.string().max(4096)).optional(),
});

const IdTarget = z.strictObject({ in: z.enum(["path", "query", "body"]), name: z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/) });
const FlowStep = z.strictObject({
  request: Id,
  /** Where the id captured from the submit response goes (a path placeholder, a query key or a top-level body member). */
  id_at: IdTarget,
  /** Default: the request's declared principal. */
  principal: Id.optional(),
});

/**
 * Stage 9a (doc §34.9 multi-approver): a declared approval workflow. CDAS submits a value above the declared hard ceiling
 * and drives 1, 2 and N approvals (then execute); the declared side-effect probes must never change. With a declared
 * view, an in-envelope submission must show the normalized amount, baseline ratio and verdict.
 */
export const ApprovalFlowSchema = z.strictObject({
  id: Id,
  submit: Id,
  /** Pointer of the submit request's declared decimal field (with an envelope) that carries the amount. */
  amount_pointer: Pointer,
  /** Pointer into the submit response body holding the created approval/transaction id. */
  capture: Pointer,
  approve: FlowStep.omit({ principal: true }),
  /** Distinct principals that approve, in order (approval k uses approvers[k-1]). */
  approvers: z.array(Id).min(2).max(10),
  execute: FlowStep.optional(),
  /** State probes whose change means the value-moving side effect happened (pending records must not be in them). */
  side_effect_probes: z.array(Id).min(1).max(20),
  view: FlowStep.extend({
    normalized_amount: Pointer, baseline_ratio: Pointer, verdict: Pointer,
    /** The unit of normalized_amount: the field's (major) unit, or minor units (x minor_per_major of the envelope). */
    unit: z.enum(["major", "minor"]).default("major"),
  }).optional(),
});
export type ApprovalFlow = z.infer<typeof ApprovalFlowSchema>;

/**
 * Stage 9c WEBHOOK signature schemes (closed set). github: `X-Hub-Signature-256: sha256=<hex HMAC(body)>` (delivery id in the unsigned
 * `X-GitHub-Delivery`); stripe: `Stripe-Signature: t=<ts>,v1=<hex HMAC(ts.body)>`; standard_webhooks (Svix): `webhook-id`,
 * `webhook-timestamp`, `webhook-signature: v1,<base64 HMAC(id.ts.body)>` with a `whsec_<base64>` secret; hmac_sha256: the declared template.
 */
const ToleranceS = z.number().int().min(1).max(86400);
export const WebhookSchemeSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("github") }),
  z.strictObject({ kind: z.literal("stripe"), tolerance_s: ToleranceS.default(300) }),
  z.strictObject({ kind: z.literal("standard_webhooks"), tolerance_s: ToleranceS.default(300) }),
  z.strictObject({
    kind: z.literal("hmac_sha256"),
    header: HeaderName,
    prefix: z.string().max(32).regex(/^[\x21-\x7e]*$/, "printable ASCII without spaces").default(""),
    encoding: z.enum(["hex", "base64"]).default("hex"),
    /** What is signed: the raw body, `<ts>.<body>` or `<id>.<ts>.<body>`. */
    signed: z.enum(["body", "ts.body", "id.ts.body"]),
    timestamp_header: HeaderName.optional(),
    id_header: HeaderName.optional(),
    tolerance_s: ToleranceS.optional(),
  }),
]);
export type WebhookScheme = z.infer<typeof WebhookSchemeSchema>;

/** Stage 9c: where a delivery carries a value (a body member by pointer, or a header `/<Name>`). */
const WebhookLocation = z.strictObject({ in: z.enum(["body", "header"]), pointer: Pointer });

/**
 * Stage 9c WEBHOOK: a declared webhook receiver. `request` is a declared POST with a JSON body (the valid delivery); CDAS signs it with the
 * declared TEST secret at send time (timestamps must be current). The secret is recorded by SHA-256 only and never echoed.
 */
export const WebhookSchema = z.strictObject({
  id: Id,
  request: Id,
  scheme: WebhookSchemeSchema,
  secret: z.string().min(1).max(512),
  /** The delivery's event id (duplicate/replay cases keep it); the scheme's own id header counts as one too. */
  event_id: WebhookLocation.optional(),
  /** The delivery's event type (wrong-event-type cases replace it with each unsupported value). */
  event_type: WebhookLocation.optional(),
  /** Declared event type values the receiver does not handle: each, validly signed, must have no effect. Needs event_type. */
  unsupported_event_types: z.array(z.string().min(1).max(200).regex(/^[\x20-\x7e]*$/, "printable ASCII only")).max(10).default([]),
  /** Body pointers of members the receiver requires: each removed (validly re-signed) must be rejected with no effect. */
  required_members: z.array(Pointer).max(20).default([]),
  /** A declared issuer header and a value the receiver must not accept ("wrong issuer" is declared only). */
  issuer: z.strictObject({ header: HeaderName, wrong_value: HeaderValue.min(1) }).optional(),
});
export type Webhook = z.infer<typeof WebhookSchema>;

/**
 * Stage 9c WEBHOOK out-of-order: two declared webhooks (deliveries) that must arrive in order `first`, `second`. CDAS delivers them
 * reversed (second, then first). reject: the early `second` must get 4xx with no state change; no_effect: the late `first` must not
 * change state; final_state: after both, the declared probe's pointers must equal the declared values.
 */
export const WebhookOrderSchema = z.strictObject({
  id: Id,
  first: Id,
  second: Id,
  when_reversed: z.enum(["reject", "no_effect", "final_state"]),
  final_state: z.strictObject({ probe: Id, equals: z.array(z.strictObject({ pointer: Pointer, value: Scalar })).min(1).max(20) }).optional(),
});

/** Stage 9c: a lexical webhook candidate the repository declares NOT to be a webhook (NOT_APPLICABLE; rejected when evidence contradicts it). */
export const NotWebhookSchema = z.strictObject({
  endpoint: z.string().regex(/^EP-[0-9a-f]{16}$/),
  method: z.string().regex(/^[A-Z]{3,7}$|^\*$/),
  path: z.string().min(1).max(300),
  reason: z.string().min(10).max(500),
  evidence: z.string().min(1).max(500),
});

/**
 * Stage 9c TRANSPORT: the declared channel-integrity expectations (T1). tls_at app: the target serves TLS itself (target.tls true; the
 * driver does not verify the app's own certificate); proxy: a trusted proxy terminates TLS and adds the declared headers.
 */
export const TransportSchema = z.strictObject({
  tls_at: z.enum(["app", "proxy"]),
  /** What the trusted proxy adds (a shared-secret header, an X-Forwarded-For value); X-Forwarded-Proto without them is untrusted. */
  proxy: z.strictObject({ headers: Headers.refine((h) => Object.keys(h).length >= 1, "at least one header") }).optional(),
  hsts: z.strictObject({
    request: Id,
    min_max_age: z.number().int().min(1).max(63072000),
    include_subdomains: z.boolean().default(false),
  }).optional(),
  redirect: z.strictObject({
    request: Id,
    statuses: z.array(z.number().int().min(300).max(399)).min(1).max(5).default([301, 302, 307, 308]),
    /** tls_at app: the plain-HTTP port the target also listens on (else the HTTP->HTTPS redirect is NOT_PERFORMED). */
    http_port: z.number().int().min(1024).max(65535).optional(),
  }).optional(),
  session_cookies: z.array(z.strictObject({
    name: z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/),
    /** A declared request whose response sets the cookie. */
    set_by: Id,
    secure: z.boolean().default(true),
    http_only: z.boolean().default(true),
    same_site: z.enum(["Strict", "Lax", "None"]).optional(),
  })).max(10).default([]),
  /** Outbound TLS: a declared request that calls a TLS dependency; CDAS serves bad certificates and the target must refuse each. */
  outbound: z.array(z.strictObject({ dependency: Id, request: Id })).max(5).default([]),
});
export type Transport = z.infer<typeof TransportSchema>;

/** Stage 9c BUFFER: a declared integer value (number when safe, else a decimal string). */
const IntValue = z.union([z.number().int().refine(Number.isSafeInteger, "safe integer"), z.string().regex(/^-?\d{1,20}$/)]);
const FieldName = z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/);
export type BinaryField =
  | { kind: "uint" | "int"; name: string; width: 1 | 2 | 4 | 8; endian: "be" | "le"; value: number | string; max?: number | string | undefined }
  | { kind: "bytes"; name: string; length_from?: string | undefined; value_hex: string }
  | { kind: "struct"; name: string; length_from?: string | undefined; fields: BinaryField[] };
export const BinaryFieldSchema: z.ZodType<BinaryField> = z.lazy(() => z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.enum(["uint", "int"]), name: FieldName,
    width: z.union([z.literal(1), z.literal(2), z.literal(4), z.literal(8)]),
    endian: z.enum(["be", "le"]).default("be"),
    value: IntValue,
    /** The declared limit of this value (a length field's maximum). */
    max: IntValue.optional(),
  }),
  z.strictObject({ kind: z.literal("bytes"), name: FieldName, length_from: FieldName.optional(), value_hex: z.string().regex(/^([0-9a-fA-F]{2}){0,4096}$/) }),
  z.strictObject({ kind: z.literal("struct"), name: FieldName, length_from: FieldName.optional(), fields: z.array(BinaryFieldSchema).min(1).max(50) }),
]) as unknown as z.ZodType<BinaryField>);

/**
 * Stage 9c BUFFER binary layout (B1): authoritative for the declared request's body; CDAS never infers a layout from samples. A
 * `length_from` names an EARLIER integer field (anywhere before it) whose declared value equals this field's encoded byte length.
 */
export const BinaryFormatSchema = z.strictObject({
  id: Id,
  request: Id,
  content_type: z.string().regex(/^[a-z]+\/[A-Za-z0-9.+-]+$/).max(100),
  fields: z.array(BinaryFieldSchema).min(1).max(50),
  /** Above a declared max: reject (4xx, no effect) or accept_bounded (non-5xx, the declared max honoured, no crash). */
  over_limit: z.enum(["reject", "accept_bounded"]).default("reject"),
});
export type BinaryFormat = z.infer<typeof BinaryFormatSchema>;

/** Stage 9c BUFFER JSON lengths (B1): a body member declaring the count of a body array (count vs actual, cardinality boundaries). */
export const JsonLengthSchema = z.strictObject({
  request: Id,
  count_pointer: Pointer,
  of_pointer: Pointer,
  max: z.number().int().min(1).max(100000),
});

/**
 * Stage 9d step 5: the optional `crash` block (restart replay, CRASH-012/015/016/018). Declarations of WHERE recovery is observed; they never
 * excuse a FAIL, and CDAS never invents a request, a probe or a crash point. CRASH-013/014/017 reuse the 9a/9b/9c declarations instead.
 * - durable_probes (CRASH-012): `setup` requests (each must succeed) create state; the declared `probes` must show the same state after a
 *   CDAS kill and restart (keeping /tmp) as before it.
 * - authz_changes (CRASH-015): `check` succeeds, `change` (logout, demotion, revocation) succeeds, `check` is rejected (4xx); after a CDAS
 *   kill and restart `check` must still be rejected.
 * - atomic_requests (CRASH-016/018): the request's declared dependency call is the crash point (the target is killed when it calls the
 *   stub); after restart the `probes` must show the untouched state or the state of one completed run on a fresh target (reference).
 *   With a declared idempotency_key the same request is also retried after the restart (CRASH-016).
 * - exit_watch_ms: the explicit delayed-exit observation window (default CRASH_EXIT_WATCH_MS).
 */
export const CrashBlockSchema = z.strictObject({
  durable_probes: z.array(z.strictObject({ id: Id, setup: z.array(Id).min(1).max(10), probes: z.array(Id).min(1).max(20) })).max(20).default([]),
  authz_changes: z.array(z.strictObject({ id: Id, setup: z.array(Id).max(10).default([]), check: Id, change: Id })).max(20).default([]),
  atomic_requests: z.array(z.strictObject({ id: Id, setup: z.array(Id).max(10).default([]), request: Id, probes: z.array(Id).min(1).max(20) })).max(20).default([]),
  exit_watch_ms: z.number().int().min(CRASH_EXIT_WATCH_MIN_MS).max(CRASH_EXIT_WATCH_MAX_MS).default(CRASH_EXIT_WATCH_MS),
});
export type CrashBlock = z.infer<typeof CrashBlockSchema>;

/**
 * Stage 9d step 6: the optional `corruption` block (D5: persisted-state and input corruption).
 * - persisted_state: declared state files persisted across restarts; if empty, defaults to /tmp fallback files.
 * - uploads: declared upload requests and file input specifications.
 * - startup_files: declared config or input files read by the target during startup.
 */
export const CorruptionBlockSchema = z.strictObject({
  persisted_state: z.array(z.strictObject({
    id: Id,
    setup: z.array(Id).min(1).max(10),
    files: z.array(z.string().min(1).max(300)).max(20).default([]),
    fallback_tmp: z.boolean().default(true),
    probes: z.array(Id).min(1).max(20),
  })).max(20).default([]),
  uploads: z.array(z.strictObject({
    id: Id,
    request: Id,
    field_name: z.string().min(1).max(100),
    filename: z.string().min(1).max(200).default("cdas_upload.bin"),
    content_type: z.string().min(1).max(100).default("application/octet-stream"),
  })).max(20).default([]),
  startup_files: z.array(z.strictObject({
    id: Id,
    path: z.string().min(1).max(300),
    critical: z.boolean().default(true),
  })).max(20).default([]),
});
export type CorruptionBlock = z.infer<typeof CorruptionBlockSchema>;

/**
 * Stage 9e: the optional `offline_licenses` block.
 * Declares trusted public keys, offline revocation lists, and journal state paths
 * for air-gapped cryptographic verification.
 */
export const OfflineKeySchema = z.strictObject({
  kid: Id,
  crv: z.literal("Ed25519"),
  public_jwk: z.strictObject({
    kty: z.literal("OKP"),
    crv: z.literal("Ed25519"),
    x: z.string().min(1).max(200),
  }),
  status: z.enum(["ACTIVE", "RETIRED", "REVOKED"]).default("ACTIVE"),
  valid_from: z.number().int().min(0).optional(),
  valid_until: z.number().int().min(0).optional(),
});
export type OfflineKey = z.infer<typeof OfflineKeySchema>;

export const OfflineLicenseBlockSchema = z.strictObject({
  trusted_keys: z.array(OfflineKeySchema).min(1).max(10),
  revoked_license_ids: z.array(z.string().min(1).max(100)).max(500).default([]),
  journal_path: z.string().min(1).max(300).optional(),
});
export type OfflineLicenseBlock = z.infer<typeof OfflineLicenseBlockSchema>;

export interface AdversaryBudgets {
  outer_ceiling_ms: number;
  per_group_ms: number;
  max_cases: number;
  request_timeout_ms: number;
  startup_timeout_ms: number;
  cleanup_grace_ms: number;
}

export const DEFAULT_BUDGETS: Readonly<AdversaryBudgets> = Object.freeze({
  outer_ceiling_ms: 600_000,
  per_group_ms: 120_000,
  max_cases: 500,
  request_timeout_ms: 10_000,
  startup_timeout_ms: 30_000,
  cleanup_grace_ms: 5_000,
});

export const BudgetsSchema = z.strictObject({
  outer_ceiling_ms: z.number().int().min(1000).max(86_400_000).optional(),
  per_group_ms: z.number().int().min(500).max(3_600_000).optional(),
  max_cases: z.number().int().min(1).max(10_000).optional(),
  request_timeout_ms: z.number().int().min(100).max(600_000).optional(),
  startup_timeout_ms: z.number().int().min(500).max(600_000).optional(),
  cleanup_grace_ms: z.number().int().min(0).max(600_000).optional(),
});
export type BudgetsConfig = z.infer<typeof BudgetsSchema>;

export interface ResolvedBudgets {
  budgets: AdversaryBudgets;
  defaulted: string[];
  error?: string;
}

export function resolveBudgets(rawBudgets?: unknown): ResolvedBudgets {
  const defaulted: string[] = [];
  if (rawBudgets === undefined || rawBudgets === null) {
    for (const key of Object.keys(DEFAULT_BUDGETS) as (keyof AdversaryBudgets)[]) {
      defaulted.push(`defaulted: ${key}`);
    }
    const budgets = { ...DEFAULT_BUDGETS };
    return { budgets, defaulted };
  }

  if (typeof rawBudgets !== "object" || Array.isArray(rawBudgets)) {
    return {
      budgets: { ...DEFAULT_BUDGETS },
      defaulted,
      error: "CONFIG_INVALID_BUDGET: budgets must be an object",
    };
  }

  const parsed = BudgetsSchema.safeParse(rawBudgets);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const path = issue?.path.join(".") || "budgets";
    return {
      budgets: { ...DEFAULT_BUDGETS },
      defaulted,
      error: `CONFIG_INVALID_BUDGET: invalid budget value at ${path}: ${issue?.message}`,
    };
  }

  const b = parsed.data;
  const budgets: AdversaryBudgets = {
    outer_ceiling_ms: b.outer_ceiling_ms !== undefined ? b.outer_ceiling_ms : (defaulted.push("defaulted: outer_ceiling_ms"), DEFAULT_BUDGETS.outer_ceiling_ms),
    per_group_ms: b.per_group_ms !== undefined ? b.per_group_ms : (defaulted.push("defaulted: per_group_ms"), DEFAULT_BUDGETS.per_group_ms),
    max_cases: b.max_cases !== undefined ? b.max_cases : (defaulted.push("defaulted: max_cases"), DEFAULT_BUDGETS.max_cases),
    request_timeout_ms: b.request_timeout_ms !== undefined ? b.request_timeout_ms : (defaulted.push("defaulted: request_timeout_ms"), DEFAULT_BUDGETS.request_timeout_ms),
    startup_timeout_ms: b.startup_timeout_ms !== undefined ? b.startup_timeout_ms : (defaulted.push("defaulted: startup_timeout_ms"), DEFAULT_BUDGETS.startup_timeout_ms),
    cleanup_grace_ms: b.cleanup_grace_ms !== undefined ? b.cleanup_grace_ms : (defaulted.push("defaulted: cleanup_grace_ms"), DEFAULT_BUDGETS.cleanup_grace_ms),
  };

  return { budgets, defaulted };
}



export const AdversaryConfigSchema = z.strictObject({
  schema: z.literal(ADVERSARY_CONFIG_SCHEMA),
  target: z.strictObject({
    /** Fixed to `node <relative script> [plain args]`: the only executable the sandbox image is asked to start. */
    start: z.array(z.string().regex(/^[A-Za-z0-9._/:=@-]{1,200}$/)).min(2).max(10),
    port: z.number().int().min(1024).max(65535),
    ready_path: z.string().regex(/^\/[A-Za-z0-9._~\-/]*$/).max(300).default("/"),
    startup_timeout_ms: z.number().int().min(500).max(60000).default(15000),
    request_timeout_ms: z.number().int().min(200).max(30000).default(5000),
    /** Pointer into a JSON error body that carries the application error code (recorded as evidence, never as oracle). */
    error_code_pointer: Pointer.optional(),
    /** Stage 9c: the target serves HTTPS itself (requires transport.tls_at app); the driver does not verify the app's own certificate. */
    tls: z.boolean().default(false),
  }),
  principals: z.record(Id, z.strictObject({
    kind: z.enum(PRINCIPAL_KINDS),
    tenant: Id.optional(),
    headers: Headers.default({}),
    /** Stage 8D: where this principal's credential is (a header, or a cookie inside its Cookie header); target of CREDENTIAL tampering. */
    credential: z.strictObject({
      in: z.enum(["header", "cookie"]), name: z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/),
      /** Stage 9a TOKEN: claim names carrying the user/tenant/role inside a JWT credential (default user: "sub"). */
      claims: z.strictObject({ user: ClaimName.default("sub"), tenant: ClaimName.optional(), role: ClaimName.optional() }).default({ user: "sub" }),
      /** Stage 9a TOKEN: id of a declared TEST signing key (`jwt_test_keys`) that verifies this principal's JWT; enables re-signed cases. */
      jwt_key: Id.optional(),
      /**
       * Stage 9a TOKEN reuse: declared requests of THIS principal (logout, revocation, key rotation) after which this credential
       * must no longer be accepted. Any credential kind (JWT or not).
       */
      revoked_by: z.array(Id).max(10).default([]),
      /** Stage 9a TOKEN reuse: the credential is one-time: its second use must be rejected. */
      single_use: z.boolean().default(false),
      /**
       * Stage 9b HIJACK binding: header names (among this principal's headers) the credential is bound to (device id, client
       * fingerprint). The credential sent with another principal's values for them must be rejected.
       */
      bound_to: z.array(HeaderName).max(10).default([]),
    }).optional(),
    /** Stage 9a: the principal's declared user id, tenant and role (the ONLY values forged authority cases use). */
    subject: AttrValue.optional(),
    role: AttrValue.optional(),
    /**
     * Stage 9a AUTHORITY: strings only this principal may see (its own records, secrets). Checked in every AUTHORITY case that
     * asserts this principal's subject/tenant/role (forged header, authority field): appearing in that response is FAIL.
     */
    protected_values: z.array(z.string().min(3).max(500)).max(20).default([]),
  })).refine((p) => Object.keys(p).length >= 1 && Object.keys(p).length <= 20, "1..20 principals"),
  requests: z.array(RequestSchema).min(1).max(200),
  state_probes: z.array(StateProbeSchema).max(50).default([]),
  sequences: z.array(SequenceSchema).max(50).default([]),
  dependencies: z.array(DependencySchema).max(5).default([]),
  jwt_test_keys: z.array(JwtTestKeySchema).max(5).default([]),
  approval_flows: z.array(ApprovalFlowSchema).max(20).default([]),
  /** Stage 9b declarations (all optional). */
  races: z.array(RaceSchema).max(20).default([]),
  artifacts: z.array(ArtifactSchema).max(20).default([]),
  session_fixation: z.array(SessionFixationSchema).max(10).default([]),
  /**
   * Stage 16c ENTITLEMENT: a declared capability only some principals hold (a paid plan/tier). `request` is gated by it;
   * `without_principals` lists declared, OTHERWISE-allowed principals who lack it (free-tier accounts). CDAS sends `request`
   * as each: the same acceptance rule as AUTHORITY/IDENTITY applies (must be rejected; an acceptance is FAIL regardless of
   * state change, since being served the gated response is itself the violation).
   */
  entitlements: z.array(z.strictObject({ id: Id, request: Id, without_principals: z.array(Id).min(1).max(20) })).max(20).default([]),
  csrf: CsrfSchema.optional(),
  /** Stage 9c declarations (all optional). */
  webhooks: z.array(WebhookSchema).max(20).default([]),
  webhook_orders: z.array(WebhookOrderSchema).max(10).default([]),
  not_webhooks: z.array(NotWebhookSchema).max(50).default([]),
  transport: TransportSchema.optional(),
  binary_formats: z.array(BinaryFormatSchema).max(10).default([]),
  json_lengths: z.array(JsonLengthSchema).max(20).default([]),
  /** Stage 9d step 5 restart replay declarations (optional). */
  crash: CrashBlockSchema.optional(),
  /** Stage 9d step 6 file & state corruption declarations (optional). */
  corruption: CorruptionBlockSchema.optional(),
  /** Stage 9e offline / air-gapped license declarations (optional). */
  offline_licenses: OfflineLicenseBlockSchema.optional(),
  limits: z.strictObject({ max_cases: z.number().int().min(1).max(2000).default(500) }).default({ max_cases: 500 }),
  budgets: BudgetsSchema.optional(),
});

export type AdversaryConfig = z.infer<typeof AdversaryConfigSchema>;

/** NOT_APPLICABLE is a result-level status used when code derivation found no runnable target; the file loader itself never returns it. */
export type AdversaryConfigStatus = "CONFIGURED" | "MISSING" | "UNREADABLE" | "INVALID" | "NOT_APPLICABLE";
export interface LoadedAdversaryConfig {
  schema: "cdas.adversary_config_load.v1";
  status: AdversaryConfigStatus;
  path: string;
  file_sha256: string | null;
  config: AdversaryConfig | null;
  problems: string[];
  budgets?: AdversaryBudgets;
  budgets_defaulted?: string[];
  /** Set when there is no `.cdas/adversary.json` and CDAS derived the declaration from the code (see `withDerivedDeclaration`). */
  origin?: "DERIVED_FROM_CODE";
  derived?: DerivedRuntime;
}

/**
 * How a declaration CDAS derived from the code is run: the sandbox image (and its Stage 15 permit when it is a cdas_build environment
 * image), and folders from the CDAS cache mounted into the workspace (a .NET app cdas_build published). Never read from the repository.
 */
export interface DerivedRuntime {
  service: string;
  sandbox: { image: string; memory_mb: number; pids: number; environmentPermit?: object } | null;
  externalDirs: { from: string; to: string }[];
  notes: string[];
}

export interface DerivedDeclaration { root: string; config: unknown; runtime: DerivedRuntime }

const derivedScope = new AsyncLocalStorage<DerivedDeclaration>();

/**
 * Runs `fn` with a declaration CDAS derived from the code for `root`. Inside it, a missing `.cdas/adversary.json` at that root loads as
 * this declaration (origin DERIVED_FROM_CODE). A declaration the repository supplies always wins.
 */
export function withDerivedDeclaration<T>(d: DerivedDeclaration, fn: () => Promise<T>): Promise<T> {
  return derivedScope.run(d, fn);
}

const dup = (ids: string[]): string[] => ids.filter((x, i) => ids.indexOf(x) !== i);

/** Environment names a dependency may not take (they would change how node or the target starts). */
const RESERVED_ENV = /^(PATH|HOME|TMPDIR|PORT|HOST|NODE_.*|NPM_.*|LD_.*|UV_.*)$/;

/** `{name}` placeholders of a declared path, in order. */
export const pathPlaceholders = (path: string): string[] => [...path.matchAll(/\{([^/{}]*)\}/g)].map((m) => m[1]!);

/** Header value by case-insensitive name from principal + request headers (request wins). */
export function composedHeader(c: AdversaryConfig, requestHeaders: Record<string, string>, principal: string, name: string): string | undefined {
  const all: Record<string, string> = { ...c.principals[principal]?.headers, ...requestHeaders };
  const k = Object.keys(all).reverse().find((h) => h.toLowerCase() === name.toLowerCase());
  return k === undefined ? undefined : all[k];
}

/** Parsed `name=value` pairs of a Cookie header, in order. */
export function parseCookies(h: string | undefined): [string, string][] {
  if (h === undefined) return [];
  return h.split(";").map((x) => x.trim()).filter((x) => x.length > 0).map((x): [string, string] => {
    const i = x.indexOf("=");
    return i < 0 ? [x, ""] : [x.slice(0, i), x.slice(i + 1)];
  });
}

/** Cross-reference checks the strict schema cannot express. Returns problems (empty when consistent). */
export function crossCheck(c: AdversaryConfig): string[] {
  const p: string[] = [];
  const exe = c.target.start[0]!;
  const script = c.target.start[1]!;
  if (exe === "node") {
    if (!/\.(c|m)?js$/.test(script) || script.startsWith("/") || script.includes("..") || script.includes("//") || script.startsWith("-"))
      p.push(`target.start[1] must be a root-relative .js/.mjs/.cjs script without '..', got '${script}'`);
    for (const a of c.target.start.slice(2))
      if (a.startsWith("--require") || a.startsWith("--import") || a.startsWith("-r") || a.startsWith("--eval") || a === "-e" || a === "-p" || a.startsWith("--inspect"))
        p.push(`target.start argument '${a}' is not allowed (it would load or evaluate code outside the declared script)`);
  } else if (exe === "dotnet") {
    if (!/\.dll$/.test(script) || script.startsWith("/") || script.includes("..") || script.includes("//") || script.startsWith("-"))
      p.push(`target.start[1] for dotnet must be a root-relative .dll assembly without '..', got '${script}'`);
    for (const a of c.target.start.slice(2))
      if (a.startsWith("--additionalprobingpath") || a.startsWith("--depsfile") || a.startsWith("--runtimeconfig") || a.startsWith("-d") || a.startsWith("-- diagnostic"))
        p.push(`target.start argument '${a}' is not allowed for dotnet`);
  } else if (exe === "python3") {
    if (!/\.py$/.test(script) || script.startsWith("/") || script.includes("..") || script.includes("//") || script.startsWith("-"))
      p.push(`target.start[1] for python3 must be a root-relative .py script without '..', got '${script}'`);
    for (const a of c.target.start.slice(2))
      if (a === "-c" || a === "-m" || a.startsWith("-W") || a.startsWith("-X"))
        p.push(`target.start argument '${a}' is not allowed for python3`);
  } else if (/^\.\/[A-Za-z0-9._/-]+$/.test(exe) && !exe.includes("..") && !exe.includes("//")) {
    for (const a of c.target.start.slice(1))
      if (a.includes("..")) p.push(`target.start argument '${a}' is not allowed`);
  } else {
    p.push(`target.start[0] must be 'node', 'dotnet', 'python3', or './<binary>' (got '${exe}'): no other executable is started`);
  }
  for (const d of dup(c.requests.map((r) => r.id))) p.push(`duplicate request id '${d}'`);
  const byId = new Map(c.requests.map((r) => [r.id, r]));
  const principals = new Set(Object.keys(c.principals));
  for (const r of c.requests) {
    if (!principals.has(r.principal)) p.push(`request '${r.id}': unknown principal '${r.principal}'`);
    for (const a of r.allowed_principals ?? []) if (!principals.has(a)) p.push(`request '${r.id}': unknown allowed principal '${a}'`);
    if (r.method === "GET" && r.body !== null) p.push(`request '${r.id}': GET must not declare a body`);
    const holes = pathPlaceholders(r.path);
    if (!/^(\/([A-Za-z0-9._~-]*|\{[A-Za-z][A-Za-z0-9_]{0,63}\}))*$/.test(r.path)) p.push(`request '${r.id}': '{name}' placeholders must be whole path segments`);
    for (const h of holes) if (!(h in r.path_params)) p.push(`request '${r.id}': path placeholder '{${h}}' has no declared value in path_params`);
    for (const d of dup(holes)) p.push(`request '${r.id}': duplicate path placeholder '{${d}}'`);
    for (const k of Object.keys(r.path_params)) if (!holes.includes(k)) p.push(`request '${r.id}': path_params '${k}' is not a placeholder of the path`);
    if (r.max_body_bytes !== undefined && r.body === null) p.push(`request '${r.id}': max_body_bytes is declared but the request declares no body`);
    if (r.strict_content_type && r.body === null) p.push(`request '${r.id}': strict_content_type is declared but the request declares no body`);
    if (r.dependency !== undefined && !c.dependencies.some((d) => d.id === r.dependency!.id)) p.push(`request '${r.id}': unknown dependency '${r.dependency.id}'`);
    for (const f of r.fields) {
      if (f.in !== "body" && f.pointer.split("/").length !== 2) p.push(`request '${r.id}': ${f.in} field pointer must be '/<name>', got '${f.pointer}'`);
      if (f.in === "path" && !holes.includes(f.pointer.slice(1))) p.push(`request '${r.id}': path field '${f.pointer}' is not a placeholder of the path`);
      if ((f.in === "path" || f.in === "header" || f.in === "cookie") && (f.type === "object" || f.type === "array")) p.push(`request '${r.id}': ${f.in} field '${f.pointer}' cannot be of type ${f.type}`);
      if ((f.in === "path" || f.in === "header" || f.in === "cookie") && f.decimal) p.push(`request '${r.id}': ${f.in} field '${f.pointer}' cannot be declared decimal (magnitude needs a body or query field)`);
      if (f.in === "body" && r.body === null) p.push(`request '${r.id}': field '${f.pointer}' is in body but the request declares no body`);
      if (f.min !== undefined && f.max !== undefined && f.min > f.max) p.push(`request '${r.id}': field '${f.pointer}' has min > max`);
      if (f.decimal && f.type !== "string" && f.type !== "integer" && f.type !== "number") p.push(`request '${r.id}': decimal field '${f.pointer}' must be of type string, integer or number`);
      if (f.envelope !== undefined && !f.decimal) p.push(`request '${r.id}': field '${f.pointer}' names an envelope but is not declared decimal`);
      if (f.role !== undefined && !f.decimal) p.push(`request '${r.id}': field '${f.pointer}' declares a role but is not declared decimal`);
      if (f.authority !== undefined && f.type !== "string" && f.type !== "integer" && f.type !== "number") p.push(`request '${r.id}': authority field '${f.pointer}' must be of type string, integer or number`);
      if (f.authority_values.length > 0 && f.authority === undefined) p.push(`request '${r.id}': field '${f.pointer}' declares authority_values but no authority`);
      if (f.mass_assignment !== undefined) {
        const ma = f.mass_assignment;
        if (r.effect !== "write") p.push(`request '${r.id}': mass_assignment field '${f.pointer}' on a request without effect 'write'`);
        if (JSON.stringify(ma.inject) === JSON.stringify(ma.expect)) p.push(`request '${r.id}': mass_assignment field '${f.pointer}' declares inject equal to expect (the case would be vacuous)`);
      }
    }
    for (const [who, reqs] of Object.entries(r.grant_requirements)) {
      if (!principals.has(who)) p.push(`request '${r.id}': grant_requirements names unknown principal '${who}'`);
      else if (!(r.allowed_principals ?? [r.principal]).includes(who)) p.push(`request '${r.id}': grant_requirements names '${who}', which is not an allowed principal of the request`);
      for (const d of dup(reqs)) p.push(`request '${r.id}': grant_requirements '${who}' repeats '${d}'`);
    }
  }
  for (const d of dup(c.jwt_test_keys.map((k) => k.id))) p.push(`duplicate jwt_test_keys id '${d}'`);
  for (const k of c.jwt_test_keys) {
    if (k.alg === "HS256" && (k.secret === undefined || k.private_jwk !== undefined)) p.push(`jwt_test_keys '${k.id}': HS256 needs 'secret' and no 'private_jwk'`);
    if (k.alg === "RS256" && (k.private_jwk === undefined || k.secret !== undefined || k.private_jwk.kty !== "RSA" || k.private_jwk.d === undefined))
      p.push(`jwt_test_keys '${k.id}': RS256 needs a private RSA 'private_jwk' (kty RSA with d) and no 'secret'`);
  }
  const probeIds = new Set(c.state_probes.map((s) => s.id));
  const flowIds = c.approval_flows.map((f) => f.id);
  for (const d of dup(flowIds)) p.push(`duplicate approval flow id '${d}'`);
  for (const f of c.approval_flows) {
    if (byId.has(f.id) || c.sequences.some((s) => s.id === f.id)) p.push(`approval flow '${f.id}': id is also a request or sequence id`);
    const sub = byId.get(f.submit);
    if (!sub) p.push(`approval flow '${f.id}': unknown submit request '${f.submit}'`);
    else {
      if (sub.effect !== "write") p.push(`approval flow '${f.id}': submit request '${f.submit}' must have effect 'write'`);
      const af = sub.fields.find((x) => x.pointer === f.amount_pointer && (x.in === "body" || x.in === "query"));
      if (!af || !af.decimal || af.envelope === undefined) p.push(`approval flow '${f.id}': amount_pointer '${f.amount_pointer}' must be a declared decimal body/query field of '${f.submit}' that names an envelope`);
    }
    const steps: [string, { request: string; id_at: { in: string; name: string }; principal?: string | undefined } | undefined][] = [["approve", f.approve], ["execute", f.execute], ["view", f.view]];
    for (const [what, st] of steps) {
      if (st === undefined) continue;
      const r = byId.get(st.request);
      if (!r) { p.push(`approval flow '${f.id}': unknown ${what} request '${st.request}'`); continue; }
      if (st.id_at.in === "path" && !pathPlaceholders(r.path).includes(st.id_at.name)) p.push(`approval flow '${f.id}': ${what} id_at path '{${st.id_at.name}}' is not a placeholder of '${r.path}'`);
      if (st.id_at.in === "body" && r.body === null) p.push(`approval flow '${f.id}': ${what} id_at is in the body but '${st.request}' declares no body`);
      if (st.principal !== undefined && !principals.has(st.principal)) p.push(`approval flow '${f.id}': unknown ${what} principal '${st.principal}'`);
    }
    if (f.view !== undefined && byId.get(f.view.request)?.effect !== "read") p.push(`approval flow '${f.id}': view request '${f.view.request}' must have effect 'read'`);
    for (const a of f.approvers) if (!principals.has(a)) p.push(`approval flow '${f.id}': unknown approver '${a}'`);
    for (const d of dup(f.approvers)) p.push(`approval flow '${f.id}': approver '${d}' is listed twice (approvals must come from distinct principals)`);
    for (const s of f.side_effect_probes) if (!probeIds.has(s)) p.push(`approval flow '${f.id}': unknown side-effect probe '${s}'`);
  }
  for (const d of dup(c.state_probes.map((s) => s.id))) p.push(`duplicate state probe id '${d}'`);
  for (const s of c.state_probes) {
    const r = byId.get(s.request);
    if (!r) p.push(`state probe '${s.id}': unknown request '${s.request}'`);
    else if (r.method !== "GET" || r.effect !== "read") p.push(`state probe '${s.id}': request '${s.request}' must be a GET with effect 'read'`);
    for (const d of dup(s.ignore_pointers)) p.push(`state probe '${s.id}': duplicate ignore_pointer '${d}'`);
  }
  for (const d of dup(c.sequences.map((s) => s.id))) p.push(`duplicate sequence id '${d}'`);
  for (const s of c.sequences) for (const st of s.steps) if (!byId.has(st)) p.push(`sequence '${s.id}': unknown request '${st}'`);
  for (const [name, pr] of Object.entries(c.principals)) {
    if (pr.credential === undefined) continue;
    const cr = pr.credential;
    const h = composedHeader(c, {}, name, cr.in === "header" ? cr.name : "cookie");
    if (cr.in === "header" && h === undefined) p.push(`principal '${name}': credential header '${cr.name}' is not one of its headers`);
    if (cr.in === "cookie" && !parseCookies(h).some(([k]) => k === cr.name)) p.push(`principal '${name}': credential cookie '${cr.name}' is not in its Cookie header`);
    if (pr.kind === "unauthenticated") p.push(`principal '${name}': an unauthenticated principal cannot declare a credential`);
    if (cr.jwt_key !== undefined && !c.jwt_test_keys.some((k) => k.id === cr.jwt_key)) p.push(`principal '${name}': unknown jwt_key '${cr.jwt_key}'`);
    for (const d of dup(cr.revoked_by)) p.push(`principal '${name}': revoked_by repeats '${d}'`);
    for (const id of cr.revoked_by) {
      const rv = byId.get(id);
      if (!rv) p.push(`principal '${name}': unknown revoked_by request '${id}'`);
      else if (rv.principal !== name) p.push(`principal '${name}': revoked_by request '${id}' is declared for principal '${rv.principal}' (it must revoke this principal's own credential)`);
    }
  }
  check9b(c, byId, p);
  check9c(c, byId, p);
  check9dCrash(c, byId, p);
  for (const d of dup(c.dependencies.map((x) => x.id))) p.push(`duplicate dependency id '${d}'`);
  for (const d of dup(c.dependencies.map((x) => x.env))) p.push(`duplicate dependency env '${d}'`);
  for (const d of dup([c.target.port, ...c.dependencies.map((x) => x.port)].map(String))) p.push(`port ${d} is used twice (the target and each dependency need distinct loopback ports)`);
  for (const d of c.dependencies) if (RESERVED_ENV.test(d.env)) p.push(`dependency '${d.id}': env '${d.env}' is reserved (it would change how node or the target starts)`);
  return p;
}

/** Stage 9d step 5 & 6: ids of the crash and corruption blocks' declarations. */
export const crashIds = (c: AdversaryConfig): string[] => [
  ...(c.crash === undefined ? [] : [...c.crash.durable_probes.map((x) => x.id), ...c.crash.authz_changes.map((x) => x.id), ...c.crash.atomic_requests.map((x) => x.id)]),
  ...(c.corruption === undefined ? [] : [...c.corruption.persisted_state.map((x) => x.id), ...c.corruption.uploads.map((x) => x.id), ...c.corruption.startup_files.map((x) => x.id)]),
];

/** Stage 9d step 5 cross-reference checks of the crash block. */
function check9dCrash(c: AdversaryConfig, byId: Map<string, DeclaredRequest>, p: string[]): void {
  const cb = c.crash;
  if (cb !== undefined) {
    const probeIds = new Set(c.state_probes.map((s) => s.id));
    const reqs = (what: string, ids: readonly string[]): void => { for (const id of ids) if (!byId.has(id)) p.push(`crash ${what}: unknown request '${id}'`); };
    const probes = (what: string, ids: readonly string[]): void => {
      for (const id of ids) if (!probeIds.has(id)) p.push(`crash ${what}: unknown state probe '${id}'`);
      for (const d of dup([...ids])) p.push(`crash ${what}: state probe '${d}' is listed twice`);
    };
    for (const d of cb.durable_probes) {
      reqs(`durable_probes '${d.id}' setup`, d.setup);
      probes(`durable_probes '${d.id}'`, d.probes);
      if (!d.setup.some((id) => byId.get(id)?.effect === "write")) p.push(`crash durable_probes '${d.id}': no setup request has effect 'write', so no durable state is created before the crash point`);
    }
    for (const a of cb.authz_changes) {
      reqs(`authz_changes '${a.id}'`, [...a.setup, a.check, a.change]);
      if (a.check === a.change) p.push(`crash authz_changes '${a.id}': check and change must be different requests`);
    }
    for (const a of cb.atomic_requests) {
      reqs(`atomic_requests '${a.id}'`, [...a.setup, a.request]);
      probes(`atomic_requests '${a.id}'`, a.probes);
      const r = byId.get(a.request);
      if (r !== undefined && r.effect !== "write") p.push(`crash atomic_requests '${a.id}': request '${a.request}' must have effect 'write'`);
      if (r !== undefined && r.dependency === undefined) p.push(`crash atomic_requests '${a.id}': request '${a.request}' declares no dependency, so there is no crash point inside the request (CDAS kills the target only when it calls a declared dependency stub)`);
    }
  }

  // Stage 9d step 6: corruption block cross-checks (persisted_state, uploads, startup_files)
  const co = c.corruption;
  if (co !== undefined) {
    const probeIds = new Set(c.state_probes.map((s) => s.id));
    for (const ps of co.persisted_state) {
      for (const id of ps.setup) if (!byId.has(id)) p.push(`corruption persisted_state '${ps.id}': unknown setup request '${id}'`);
      for (const pr of ps.probes) if (!probeIds.has(pr)) p.push(`corruption persisted_state '${ps.id}': unknown state probe '${pr}'`);
      if (ps.files.length === 0 && !ps.fallback_tmp) p.push(`corruption persisted_state '${ps.id}': no files declared and fallback_tmp is false (no corruption target)`);
    }
    for (const up of co.uploads) {
      const r = byId.get(up.request);
      if (r === undefined) p.push(`corruption upload '${up.id}': unknown request '${up.request}'`);
      else if (r.method === "GET") p.push(`corruption upload '${up.id}': GET request '${up.request}' cannot accept file uploads`);
    }
    for (const sf of co.startup_files) {
      if (sf.path.startsWith("/") || sf.path.includes("..")) p.push(`corruption startup_file '${sf.id}': path '${sf.path}' must be root-relative without '..'`);
    }
  }
}


/** Stage 9b: a capture target must exist in the receiving request (a path placeholder, or a body for a body member). */
function targetProblem(r: DeclaredRequest, at: { in: string; name: string }): string | null {
  if (at.in === "path" && !pathPlaceholders(r.path).includes(at.name)) return `path '{${at.name}}' is not a placeholder of '${r.path}'`;
  if (at.in === "body" && r.body === null) return `a body member, but '${r.id}' declares no body`;
  if ((at.in === "path" || at.in === "query" || at.in === "body") && !/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(at.name)) return `'${at.name}' is not a valid ${at.in} name`;
  return null;
}

/** The value at a declared pointer of a JSON value (no escapes). */
function at(v: unknown, pointer: string): { found: boolean; value: unknown } {
  let cur = v;
  for (const seg of pointer.split("/").slice(1)) {
    if (cur === null || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, seg)) return { found: false, value: undefined };
    cur = (cur as Record<string, unknown>)[seg];
  }
  return { found: true, value: cur };
}

/** Stage 9b cross-reference checks (sequence captures, races, idempotency keys, unique fields, artifacts, binding, fixation, CSRF). */
function check9b(c: AdversaryConfig, byId: Map<string, DeclaredRequest>, p: string[]): void {
  const probes = new Map(c.state_probes.map((s) => [s.id, s]));
  const caseIds = [...c.requests.map((r) => r.id), ...c.sequences.map((s) => s.id), ...c.approval_flows.map((f) => f.id),
    ...c.races.map((r) => r.id), ...c.artifacts.map((a) => a.id), ...c.session_fixation.map((f) => f.id),
    ...c.webhooks.map((w) => w.id), ...c.webhook_orders.map((o) => o.id), ...c.binary_formats.map((b) => b.id), ...c.entitlements.map((e) => e.id), ...crashIds(c)];
  for (const d of dup(caseIds)) p.push(`id '${d}' is declared more than once across requests, sequences, approval flows, races, artifacts, session_fixation, webhooks, webhook_orders, binary_formats, entitlements and crash declarations (case ids must be unambiguous)`);
  const reservedEnv = (e: string): boolean => RESERVED_ENV.test(e) || c.dependencies.some((d) => d.env === e);

  for (const s of c.sequences) {
    for (const inv of s.parallel_final_invariants) {
      const pr = probes.get(inv.probe);
      if (pr === undefined) { p.push(`sequence '${s.id}': parallel_final invariant names unknown state probe '${inv.probe}'`); continue; }
      if ("entity" in inv && pr.entities[inv.entity] === undefined) p.push(`sequence '${s.id}': state probe '${inv.probe}' declares no entity '${inv.entity}'`);
    }
    for (const d of dup(s.captures.map((x) => x.name))) p.push(`sequence '${s.id}': capture name '${d}' is used twice`);
    for (const cp of s.captures) {
      if (cp.from_step >= s.steps.length) { p.push(`sequence '${s.id}': capture '${cp.name}' from_step ${cp.from_step} is not a step`); continue; }
      for (const t of cp.into) {
        if (t.step <= cp.from_step || t.step >= s.steps.length) { p.push(`sequence '${s.id}': capture '${cp.name}' into step ${t.step} must be a later step of the sequence`); continue; }
        const r = byId.get(s.steps[t.step]!);
        if (r === undefined) continue;
        const why = targetProblem(r, t);
        if (why !== null) p.push(`sequence '${s.id}': capture '${cp.name}' into step ${t.step}: ${why}`);
      }
    }
  }

  for (const rc of c.races) {
    for (const id of [...rc.setup, ...rc.members.map((m) => m.request)]) if (!byId.has(id)) p.push(`race '${rc.id}': unknown request '${id}'`);
    for (const d of dup(rc.members.map((m) => m.request))) p.push(`race '${rc.id}': member request '${d}' is listed twice (use copies)`);
    const single = rc.members.length === 1;
    const total = rc.members.reduce((n, m) => n + (m.copies ?? (single ? 10 : 1)), 0);
    if (total < 2 || total > 50) p.push(`race '${rc.id}': ${total} parallel requests in total; 2..50 are allowed`);
    for (const inv of rc.invariants) {
      const pr = probes.get(inv.probe);
      if (pr === undefined) { p.push(`race '${rc.id}': invariant names unknown state probe '${inv.probe}'`); continue; }
      if ("entity" in inv && pr.entities[inv.entity] === undefined) p.push(`race '${rc.id}': state probe '${inv.probe}' declares no entity '${inv.entity}'`);
    }
  }

  for (const r of c.requests) {
    const k = r.idempotency_key;
    if (k !== undefined) {
      if (r.effect !== "write") p.push(`request '${r.id}': idempotency_key on a request without effect 'write'`);
      if (k.in === "header" && composedHeader(c, r.headers, r.principal, k.name) === undefined) p.push(`request '${r.id}': idempotency_key header '${k.name}' is not one of its headers`);
      if (k.in === "body" && (r.body === null || !Object.prototype.hasOwnProperty.call(r.body, k.name))) p.push(`request '${r.id}': idempotency_key body member '${k.name}' is not in the declared body`);
      const dp = k.different_payload;
      if (dp !== undefined) {
        const cur = r.body === null ? { found: false, value: undefined } : at(r.body, dp.pointer);
        if (!cur.found) p.push(`request '${r.id}': idempotency_key.different_payload pointer '${dp.pointer}' is not in the declared body`);
        else if (JSON.stringify(cur.value) === JSON.stringify(dp.value)) p.push(`request '${r.id}': idempotency_key.different_payload value equals the declared value (it must differ)`);
        if (k.in === "body" && dp.pointer === `/${k.name}`) p.push(`request '${r.id}': idempotency_key.different_payload must change the payload, not the key`);
      }
    }
    for (const f of r.fields) {
      if (f.unique !== undefined && r.effect !== "write") p.push(`request '${r.id}': unique field '${f.pointer}' on a request without effect 'write'`);
      if (f.mass_assignment !== undefined && !probes.has(f.mass_assignment.probe)) p.push(`request '${r.id}': mass_assignment field '${f.pointer}' names unknown state probe '${f.mass_assignment.probe}'`);
      const cs = f.cross_scope;
      if (cs === undefined) continue;
      if (f.unique !== "tenant" && f.unique !== "owner") p.push(`request '${r.id}': field '${f.pointer}' declares cross_scope without unique 'tenant' or 'owner'`);
      const pr = probes.get(cs.probe);
      if (pr === undefined) p.push(`request '${r.id}': field '${f.pointer}' cross_scope names unknown state probe '${cs.probe}'`);
      else if (pr.entities[cs.entity] === undefined) p.push(`request '${r.id}': field '${f.pointer}' cross_scope: state probe '${cs.probe}' declares no entity '${cs.entity}'`);
      if (cs.coverage === "all_scopes" && cs.scope_pointer === undefined)
        p.push(`request '${r.id}': field '${f.pointer}' cross_scope coverage 'all_scopes' needs scope_pointer (to tell the first record from the other principal's)`);
    }
  }

  for (const a of c.artifacts) {
    if (!byId.has(a.issued_by)) p.push(`artifact '${a.id}': unknown issued_by request '${a.issued_by}'`);
    for (const d of dup(a.used_by.map((u) => u.request))) p.push(`artifact '${a.id}': used_by repeats '${d}'`);
    for (const u of a.used_by) {
      const r = byId.get(u.request);
      if (r === undefined) { p.push(`artifact '${a.id}': unknown used_by request '${u.request}'`); continue; }
      const why = targetProblem(r, u.at);
      if (why !== null) p.push(`artifact '${a.id}': used_by '${u.request}': ${why}`);
    }
    for (const id of a.revoked_by) if (!byId.has(id)) p.push(`artifact '${a.id}': unknown revoked_by request '${id}'`);
    if (a.ttl !== undefined && reservedEnv(a.ttl.env)) p.push(`artifact '${a.id}': ttl env '${a.ttl.env}' is reserved (it would change how node, the target or a dependency starts)`);
  }

  const principalNames = new Set(Object.keys(c.principals));
  for (const d of dup(c.entitlements.map((e) => e.id))) p.push(`duplicate entitlement id '${d}'`);
  for (const e of c.entitlements) {
    const r = byId.get(e.request);
    if (r === undefined) { p.push(`entitlement '${e.id}': unknown request '${e.request}'`); continue; }
    for (const d of dup(e.without_principals)) p.push(`entitlement '${e.id}': without_principals repeats '${d}'`);
    const allowed = new Set(r.allowed_principals ?? [r.principal]);
    for (const wp of e.without_principals) {
      if (!principalNames.has(wp)) p.push(`entitlement '${e.id}': unknown principal '${wp}'`);
      else if (!allowed.has(wp)) p.push(`entitlement '${e.id}': without_principals '${wp}' is not an allowed principal of '${e.request}' (it is already expected to be rejected; declare the entitlement over an otherwise-allowed principal)`);
    }
  }

  for (const [name, pr] of Object.entries(c.principals)) {
    const bt = pr.credential?.bound_to ?? [];
    for (const d of dup(bt.map((h) => h.toLowerCase()))) p.push(`principal '${name}': bound_to repeats '${d}'`);
    for (const h of bt) {
      if (h.toLowerCase() === "cookie") { p.push(`principal '${name}': bound_to cannot name the Cookie header`); continue; }
      if (composedHeader(c, {}, name, h) === undefined) p.push(`principal '${name}': bound_to header '${h}' is not one of its headers`);
      if (pr.credential!.in === "header" && h.toLowerCase() === pr.credential!.name.toLowerCase()) p.push(`principal '${name}': bound_to '${h}' is the credential header itself`);
    }
  }

  for (const f of c.session_fixation)
    for (const [what, id] of [["start", f.start], ["login", f.login], ["check", f.check]] as const)
      if (!byId.has(id)) p.push(`session_fixation '${f.id}': unknown ${what} request '${id}'`);

  const cs = c.csrf;
  if (cs !== undefined) {
    if (!byId.has(cs.issued_by)) p.push(`csrf: unknown issued_by request '${cs.issued_by}'`);
    for (const id of cs.rotated_by) if (!byId.has(id)) p.push(`csrf: unknown rotated_by request '${id}'`);
    if (cs.in === "header" && cs.name.toLowerCase() === "cookie") p.push("csrf: the token cannot be carried in the Cookie header");
    if (!Object.values(c.principals).some((x) => x.credential?.in === "cookie")) p.push("csrf: no principal declares a cookie credential, so no request is exposed to cross-site request forgery");
  }
}

/** Stage 9c: the headers a webhook scheme puts on a delivery (CDAS sets them at send time; the declared request may not). */
export function webhookHeaders(s: WebhookScheme): { signature: string; timestamp: string | null; id: string | null; signs_ts: boolean; signs_id: boolean } {
  switch (s.kind) {
    case "github": return { signature: "X-Hub-Signature-256", timestamp: null, id: "X-GitHub-Delivery", signs_ts: false, signs_id: false };
    case "stripe": return { signature: "Stripe-Signature", timestamp: null, id: null, signs_ts: true, signs_id: false };
    case "standard_webhooks": return { signature: "webhook-signature", timestamp: "webhook-timestamp", id: "webhook-id", signs_ts: true, signs_id: true };
    case "hmac_sha256": return { signature: s.header, timestamp: s.timestamp_header ?? null, id: s.id_header ?? null, signs_ts: s.signed !== "body", signs_id: s.signed === "id.ts.body" };
  }
}

/** Stage 9c: the declared timestamp tolerance of a scheme that signs a timestamp (null: no timestamp is signed). */
export function webhookTolerance(s: WebhookScheme): number | null {
  if (s.kind === "stripe" || s.kind === "standard_webhooks") return s.tolerance_s;
  if (s.kind === "hmac_sha256" && s.signed !== "body") return s.tolerance_s ?? null;
  return null;
}

/** Stage 9c BUFFER: integer range of a declared width/signedness. */
export function intRange(kind: "uint" | "int", width: number): { min: bigint; max: bigint } {
  const bits = BigInt(width * 8);
  return kind === "uint" ? { min: 0n, max: (1n << bits) - 1n } : { min: -(1n << (bits - 1n)), max: (1n << (bits - 1n)) - 1n };
}

export type IntField = Extract<BinaryField, { kind: "uint" | "int" }>;
export const isIntField = (f: BinaryField): f is IntField => f.kind === "uint" || f.kind === "int";

/** Stage 9c BUFFER: the encoded byte length of a declared field with its declared values. */
export function encodedLength(f: BinaryField): number {
  if (isIntField(f)) return f.width;
  if (f.kind === "bytes") return f.value_hex.length / 2;
  return f.fields.reduce((n, x) => n + encodedLength(x), 0);
}

/** Stage 9c BUFFER: one integer in its declared width and byte order (two's complement for `int`); a value outside the range throws. */
export function encodeInt(kind: "uint" | "int", width: number, endian: "be" | "le", v: bigint): Buffer {
  const rg = intRange(kind, width);
  if (v < rg.min || v > rg.max) throw new Error(`${v} does not fit ${kind}${width * 8}`);
  let u = v < 0n ? (1n << BigInt(width * 8)) + v : v;
  const b = Buffer.alloc(width);
  for (let i = 0; i < width; i++) {
    b[endian === "le" ? i : width - 1 - i] = Number(u & 0xffn);
    u >>= 8n;
  }
  return b;
}

/** Stage 9c BUFFER: the body bytes of a declared layout (fields in order, structs inline, no padding). */
export function encodeFields(fs: readonly BinaryField[]): Buffer {
  return Buffer.concat(fs.map((f) => (isIntField(f) ? encodeInt(f.kind, f.width, f.endian, BigInt(f.value))
    : f.kind === "bytes" ? Buffer.from(f.value_hex, "hex") : encodeFields(f.fields))));
}

/** Stage 9c cross-reference checks (webhooks, webhook orders, not_webhooks, transport, TLS flags, binary formats, JSON lengths). */
function check9c(c: AdversaryConfig, byId: Map<string, DeclaredRequest>, p: string[]): void {
  const probes = new Map(c.state_probes.map((s) => [s.id, s]));
  const hooks = new Map(c.webhooks.map((w) => [w.id, w]));
  for (const d of dup(c.webhooks.map((w) => w.id))) p.push(`duplicate webhook id '${d}'`);
  for (const d of dup(c.webhooks.map((w) => w.request))) p.push(`request '${d}' is the request of two webhooks (one declared webhook per request)`);
  for (const w of c.webhooks) {
    const r = byId.get(w.request);
    if (r === undefined) { p.push(`webhook '${w.id}': unknown request '${w.request}'`); continue; }
    if (r.method !== "POST" || r.body === null) p.push(`webhook '${w.id}': request '${w.request}' must be a POST with a declared JSON body`);
    const s = w.scheme;
    if (s.kind === "hmac_sha256") {
      const ts = s.signed !== "body";
      if (ts && (s.timestamp_header === undefined || s.tolerance_s === undefined)) p.push(`webhook '${w.id}': hmac_sha256 signing '${s.signed}' needs timestamp_header and tolerance_s`);
      if (!ts && (s.timestamp_header !== undefined || s.tolerance_s !== undefined)) p.push(`webhook '${w.id}': hmac_sha256 signing 'body' cannot declare timestamp_header or tolerance_s (the timestamp would not be signed)`);
      if (s.signed === "id.ts.body" && s.id_header === undefined) p.push(`webhook '${w.id}': hmac_sha256 signing 'id.ts.body' needs id_header`);
    }
    if (s.kind === "standard_webhooks") {
      const m = /^whsec_([A-Za-z0-9+/]+={0,2})$/.exec(w.secret);
      if (m === null || Buffer.from(m[1]!, "base64").length === 0) p.push(`webhook '${w.id}': a standard_webhooks secret must be 'whsec_<base64>'`);
    }
    if (w.secret === WEBHOOK_FOREIGN_SECRET) p.push(`webhook '${w.id}': the secret is CDAS's published foreign secret (it would make wrong-secret cases valid)`);
    const hh = webhookHeaders(s);
    const own = [hh.signature, hh.timestamp, hh.id].filter((x): x is string => x !== null);
    for (const d of dup(own.map((x) => x.toLowerCase()))) p.push(`webhook '${w.id}': scheme header '${d}' is used for two purposes`);
    for (const h of own) if (composedHeader(c, r.headers, r.principal, h) !== undefined) p.push(`webhook '${w.id}': request '${w.request}' declares the scheme header '${h}' (CDAS sets it at send time)`);
    const loc = (what: "event_id" | "event_type", l: { in: "body" | "header"; pointer: string } | undefined): unknown => {
      if (l === undefined) return undefined;
      if (l.in === "body") {
        const v = r.body === null ? { found: false, value: undefined } : at(r.body, l.pointer);
        if (!v.found) p.push(`webhook '${w.id}': ${what} pointer '${l.pointer}' is not in the declared body`);
        return v.value;
      }
      const name = l.pointer.slice(1);
      if (!/^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(name)) { p.push(`webhook '${w.id}': ${what} header pointer must be '/<Header-Name>', got '${l.pointer}'`); return undefined; }
      if (what === "event_id" && hh.id !== null && name.toLowerCase() === hh.id.toLowerCase()) return undefined;
      const v = composedHeader(c, r.headers, r.principal, name);
      if (v === undefined) p.push(`webhook '${w.id}': ${what} header '${name}' is not one of the request's headers`);
      return v;
    };
    loc("event_id", w.event_id);
    const type = loc("event_type", w.event_type);
    if (w.unsupported_event_types.length > 0 && w.event_type === undefined) p.push(`webhook '${w.id}': unsupported_event_types needs event_type`);
    for (const t of w.unsupported_event_types) if (t === type) p.push(`webhook '${w.id}': unsupported event type '${t}' equals the declared event type`);
    for (const d of dup(w.unsupported_event_types)) p.push(`webhook '${w.id}': unsupported_event_types repeats '${d}'`);
    for (const d of dup(w.required_members)) p.push(`webhook '${w.id}': required_members repeats '${d}'`);
    for (const m of w.required_members) if (r.body === null || !at(r.body, m).found) p.push(`webhook '${w.id}': required member '${m}' is not in the declared body`);
    if (w.issuer !== undefined) {
      const v = composedHeader(c, r.headers, r.principal, w.issuer.header);
      if (v === undefined) p.push(`webhook '${w.id}': issuer header '${w.issuer.header}' is not one of the request's headers`);
      else if (v === w.issuer.wrong_value) p.push(`webhook '${w.id}': issuer wrong_value equals the declared issuer`);
    }
  }
  for (const o of c.webhook_orders) {
    for (const [what, id] of [["first", o.first], ["second", o.second]] as const) if (!hooks.has(id)) p.push(`webhook_order '${o.id}': unknown ${what} webhook '${id}'`);
    if (o.first === o.second) p.push(`webhook_order '${o.id}': first and second must be different webhooks`);
    if ((o.when_reversed === "final_state") !== (o.final_state !== undefined)) p.push(`webhook_order '${o.id}': final_state is declared exactly when when_reversed is 'final_state'`);
    if (o.final_state !== undefined && !probes.has(o.final_state.probe)) p.push(`webhook_order '${o.id}': unknown state probe '${o.final_state.probe}'`);
  }
  for (const d of dup(c.not_webhooks.map((n) => n.endpoint))) p.push(`not_webhooks lists endpoint '${d}' twice`);

  const t = c.transport;
  if (c.target.tls && t?.tls_at !== "app") p.push("target.tls needs transport.tls_at 'app' (the target serves TLS itself)");
  if (t !== undefined) {
    if (t.tls_at === "app" && !c.target.tls) p.push("transport.tls_at 'app' needs target.tls true (the driver must speak HTTPS to the target)");
    if (t.proxy !== undefined && t.tls_at !== "proxy") p.push("transport.proxy is declared but tls_at is not 'proxy'");
    if (t.redirect?.http_port !== undefined) {
      if (t.tls_at !== "app") p.push("transport.redirect.http_port applies only to tls_at 'app' (behind a proxy the redirect follows X-Forwarded-Proto)");
      if ([c.target.port, ...c.dependencies.map((d) => d.port)].includes(t.redirect.http_port)) p.push(`transport.redirect.http_port ${t.redirect.http_port} is already used by the target or a dependency`);
    }
    for (const [what, id] of [["hsts", t.hsts?.request], ["redirect", t.redirect?.request]] as const)
      if (id !== undefined && !byId.has(id)) p.push(`transport.${what}: unknown request '${id}'`);
    for (const d of dup(t.session_cookies.map((x) => x.name))) p.push(`transport.session_cookies repeats '${d}'`);
    for (const sc of t.session_cookies) {
      if (!byId.has(sc.set_by)) p.push(`transport.session_cookies '${sc.name}': unknown set_by request '${sc.set_by}'`);
      if (sc.same_site === "None" && !sc.secure) p.push(`transport.session_cookies '${sc.name}': SameSite=None requires secure (browsers reject it otherwise)`);
    }
    for (const d of dup(t.outbound.map((o) => o.dependency))) p.push(`transport.outbound repeats dependency '${d}'`);
    for (const o of t.outbound) {
      const dep = c.dependencies.find((d) => d.id === o.dependency);
      if (dep === undefined) p.push(`transport.outbound: unknown dependency '${o.dependency}'`);
      else if (!dep.tls) p.push(`transport.outbound: dependency '${o.dependency}' must declare tls true (the stub serves the certificates)`);
      const r = byId.get(o.request);
      if (r === undefined) p.push(`transport.outbound: unknown request '${o.request}'`);
      else if (r.dependency?.id !== o.dependency) p.push(`transport.outbound: request '${o.request}' does not declare dependency '${o.dependency}'`);
    }
  }

  for (const d of dup(c.binary_formats.map((b) => b.request))) p.push(`binary_formats: request '${d}' has two layouts`);
  for (const b of c.binary_formats) {
    const r = byId.get(b.request);
    if (r === undefined) p.push(`binary format '${b.id}': unknown request '${b.request}'`);
    else if (r.method === "GET" || r.body !== null) p.push(`binary format '${b.id}': request '${b.request}' must be a non-GET request without a declared JSON body (the layout is its body)`);
    const ints = new Map<string, IntField>();
    const names: string[] = [];
    const walk = (fs: BinaryField[]): void => {
      for (const f of fs) {
        names.push(f.name);
        if (isIntField(f)) {
          const rg = intRange(f.kind, f.width);
          const v = BigInt(f.value);
          if (v < rg.min || v > rg.max) p.push(`binary format '${b.id}': field '${f.name}' value ${v} does not fit ${f.kind}${f.width * 8}`);
          if (f.max !== undefined) {
            const mx = BigInt(f.max);
            if (mx < rg.min || mx > rg.max) p.push(`binary format '${b.id}': field '${f.name}' max ${mx} does not fit ${f.kind}${f.width * 8}`);
            if (v > mx) p.push(`binary format '${b.id}': field '${f.name}' value ${v} is above its declared max ${mx}`);
          }
          ints.set(f.name, f);
          continue;
        }
        if (f.length_from !== undefined) {
          const src = ints.get(f.length_from);
          if (src === undefined) p.push(`binary format '${b.id}': field '${f.name}' length_from '${f.length_from}' is not an earlier integer field`);
          else if (BigInt(src.value) !== BigInt(encodedLength(f))) p.push(`binary format '${b.id}': field '${f.name}' is ${encodedLength(f)} bytes but its length field '${f.length_from}' declares ${src.value}`);
        }
        if (f.kind === "struct") walk(f.fields);
      }
    };
    walk(b.fields);
    for (const d of dup(names)) p.push(`binary format '${b.id}': field name '${d}' is used twice (names are unique within a layout)`);
  }

  for (const d of dup(c.json_lengths.map((j) => `${j.request} ${j.count_pointer}`))) p.push(`json_lengths: '${d}' is declared twice`);
  for (const j of c.json_lengths) {
    const r = byId.get(j.request);
    if (r === undefined) { p.push(`json_lengths: unknown request '${j.request}'`); continue; }
    if (r.body === null) { p.push(`json_lengths: request '${j.request}' declares no body`); continue; }
    const n = at(r.body, j.count_pointer);
    const a = at(r.body, j.of_pointer);
    if (!n.found || typeof n.value !== "number" || !Number.isInteger(n.value)) p.push(`json_lengths: '${j.request}' count_pointer '${j.count_pointer}' is not an integer member of the declared body`);
    if (!a.found || !Array.isArray(a.value)) p.push(`json_lengths: '${j.request}' of_pointer '${j.of_pointer}' is not an array member of the declared body`);
    else {
      if (typeof n.value === "number" && n.value !== a.value.length) p.push(`json_lengths: '${j.request}' declared count ${n.value} differs from the declared array length ${a.value.length}`);
      if (a.value.length > j.max) p.push(`json_lengths: '${j.request}' declared array length ${a.value.length} is above max ${j.max}`);
    }
  }
}

export function compileAdversaryConfig(raw: unknown, path: string, sha: string | null): LoadedAdversaryConfig {
  const base = { schema: "cdas.adversary_config_load.v1" as const, path, file_sha256: sha };
  if (typeof raw === "object" && raw !== null && "budgets" in raw) {
    const bRes = resolveBudgets((raw as Record<string, unknown>).budgets);
    if (bRes.error) {
      return { ...base, status: "INVALID", config: null, problems: [bRes.error] };
    }
  }
  const parsed = AdversaryConfigSchema.safeParse(raw);
  if (!parsed.success) {
    const problems = parsed.error.issues.slice(0, 20).map((i) => {
      const p = i.path.join("/") || "(root)";
      if (i.path[0] === "budgets") return `CONFIG_INVALID_BUDGET: ${p}: ${i.message}`;
      return `${p}: ${i.message}`;
    });
    return { ...base, status: "INVALID", config: null, problems };
  }
  const problems = crossCheck(parsed.data);
  if (problems.length) return { ...base, status: "INVALID", config: null, problems };
  const bRes = resolveBudgets(parsed.data.budgets);
  return {
    ...base,
    status: "CONFIGURED",
    config: parsed.data,
    problems: [],
    budgets: bRes.budgets,
    budgets_defaulted: bRes.defaulted,
  };
}

/** Reads `<root>/.cdas/adversary.json` (never a symlink, size-capped). Never throws for file problems. */
export function loadAdversaryConfig(root: string): LoadedAdversaryConfig {
  const path = ADVERSARY_CONFIG_PATH;
  const abs = join(root, ".cdas", "adversary.json");
  const base = { schema: "cdas.adversary_config_load.v1" as const, path };
  let st;
  try { st = lstatSync(abs); } catch (e) { logSwallowed("config.load_adversary_config_failed", e, {}, "INFO");
    const d = derivedScope.getStore();
    if (d !== undefined && d.root === root) {
      const text = canonicalJson(d.config);
      const loaded = compileAdversaryConfig(JSON.parse(text), path, sha256Hex(text));
      return loaded.config === null ? { ...loaded, problems: [`declaration derived from code is invalid: ${loaded.problems.join("; ")}`] } : { ...loaded, origin: "DERIVED_FROM_CODE", derived: d.runtime };
    }
    return { ...base, status: "MISSING", file_sha256: null, config: null, problems: [`${path} not found`] };
  }
  if (st.isSymbolicLink() || !st.isFile()) return { ...base, status: "UNREADABLE", file_sha256: null, config: null, problems: [`${path} is not a regular file (symlinks are never followed)`] };
  if (st.size > MAX_ADVERSARY_CONFIG_BYTES) return { ...base, status: "INVALID", file_sha256: null, config: null, problems: [`${path} is ${st.size} bytes; the limit is ${MAX_ADVERSARY_CONFIG_BYTES}`] };
  let bytes: Buffer;
  try { bytes = readFileSync(abs); } catch (e) { logSwallowed("config.load_adversary_config_failed_2", e);  return { ...base, status: "UNREADABLE", file_sha256: null, config: null, problems: [`${path} cannot be read: ${(e as Error).message}`] }; }
  const sha = sha256Hex(bytes);
  let raw: unknown;
  try { raw = JSON.parse(bytes.toString("utf8").replace(/^\uFEFF/, "")); } catch (e) { logSwallowed("config.load_adversary_config_failed_3", e, {}, "INFO");  return { ...base, status: "INVALID", file_sha256: sha, config: null, problems: [`${path} is not valid JSON: ${(e as Error).message}`] }; }
  return compileAdversaryConfig(raw, path, sha);
}
