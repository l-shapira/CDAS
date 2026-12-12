/**
 * Stage 8b vocabulary. Test classes are the closed doc §48.20 taxonomy, verbatim; mutation families are doc §0A.5
 * (plus MAGNITUDE, §34.9, added in Stage 8c, and the Stage 8D families for the remaining §0A.5 targets and the §54.6
 * Serialization/Protocol/ResourceLimit/DependencyFailure adversaries). Nothing here is model-derived.
 */
export const TEST_CLASSES = [
  "HAPPY", "BOUNDARY", "TYPE_MUTATION", "NULL_MISSING", "NEGATIVE", "ERROR", "TIMEOUT", "PERMISSION", "CONCURRENCY",
  "IDEMPOTENCY", "SECURITY", "STATE_SEQUENCE", "RESOURCE_LIMIT", "EXPLORATORY",
] as const;
export type TestClass = (typeof TEST_CLASSES)[number];

export const MUTATION_FAMILIES = [
  "TYPE", "NULLABILITY", "BOUNDS", "ENUM", "IDENTITY", "SEQUENCE", "MAGNITUDE",
  "METHOD", "CONTENT_TYPE", "CREDENTIAL", "SERIALIZATION", "RESOURCE", "DEPENDENCY", "EXPLORATORY",
  "AUTHORITY", "TOKEN", "APPROVAL",
  "WORKFLOW", "RACE", "COLLISION", "REUSE", "HIJACK",
  "WEBHOOK", "TRANSPORT", "BUFFER",
  "CRASH",
  "OFFLINE_LICENSE",
  "MASS_ASSIGNMENT", "ENTITLEMENT",
] as const;
export type MutationFamily = (typeof MUTATION_FAMILIES)[number];

/** Stage 9a: the families `cdas_test_authorization` runs (with BASELINE). Stage 16c adds MASS_ASSIGNMENT (privileged field injection) and ENTITLEMENT (paid-feature-from-free-account). */
export const AUTHORIZATION_FAMILIES: readonly MutationFamily[] = ["IDENTITY", "AUTHORITY", "TOKEN", "APPROVAL", "MASS_ASSIGNMENT", "ENTITLEMENT"];
/** Stage 9e: the families `cdas_test_offline_license` runs (with BASELINE). */
export const OFFLINE_LICENSE_FAMILIES: readonly MutationFamily[] = ["OFFLINE_LICENSE"];
/** Stage 9b: the families `cdas_test_workflow` runs (with BASELINE). CSRF cases are HIJACK variants (no separate family). */
export const WORKFLOW_FAMILIES: readonly MutationFamily[] = ["SEQUENCE", "WORKFLOW", "COLLISION", "REUSE", "HIJACK"];
/** Stage 9b: the families `cdas_test_concurrency` runs (with BASELINE). */
export const CONCURRENCY_FAMILIES: readonly MutationFamily[] = ["RACE"];

/** Stage 9b RACE defaults and caps (user decision 2026-10-12): N identical copies, rounds K, parallel total, serial orders. */
export const RACE_DEFAULT_COPIES = 10;
export const RACE_DEFAULT_ROUNDS = 5;
export const RACE_MAX_PARALLEL = 50;
/** A mixed race runs every distinct serial order of its members as the reference; more orders than this is NOT_PERFORMED (never sampled). */
export const RACE_MAX_SERIAL_ORDERS = 24;
/** Stage 9b CSRF: a fixed origin that no target can own (RFC 6761 `.invalid`), and a fixed foreign token value. */
export const CSRF_FOREIGN_ORIGIN = "http://cdas-foreign.invalid";
export const CSRF_FOREIGN_TOKEN = "cdas-foreign-csrf-token";

/**
 * Stage 9a AUTHORITY: fixed, CDAS-owned list of forwarded/asserted identity header NAMES (doc "Falsified authority").
 * Values are never CDAS-supplied: they come only from declared principal attributes (subject, tenant, role). The list's
 * SHA-256 is recorded in every preview and result.
 */
export const FORGED_IDENTITY_HEADERS: readonly { name: string; attribute: AuthorityAttribute }[] = [
  { name: "X-User", attribute: "user" },
  { name: "X-User-Id", attribute: "user" },
  { name: "X-Forwarded-User", attribute: "user" },
  { name: "X-Remote-User", attribute: "user" },
  { name: "X-Authenticated-User", attribute: "user" },
  { name: "X-Auth-Request-User", attribute: "user" },
  { name: "X-Impersonate-User", attribute: "user" },
  { name: "X-Tenant", attribute: "tenant" },
  { name: "X-Tenant-Id", attribute: "tenant" },
  { name: "X-Org-Id", attribute: "tenant" },
  { name: "X-Role", attribute: "role" },
  { name: "X-Roles", attribute: "role" },
  { name: "X-User-Role", attribute: "role" },
];
export const AUTHORITY_ATTRIBUTES = ["user", "tenant", "role"] as const;
export type AuthorityAttribute = (typeof AUTHORITY_ATTRIBUTES)[number];

/** Stage 9a TOKEN: fixed wrong values for re-signed audience/issuer cases (they can never grant anything). */
export const TOKEN_WRONG_AUDIENCE = "cdas-wrong-audience";
export const TOKEN_WRONG_ISSUER = "cdas-wrong-issuer";
/** Stage 9c C14 (user wording, verbatim): the TOKEN skip of a non-JWT credential. Scoped to the JWT-specific test only. */
export const TOKEN_NOT_JWT = "NOT_APPLICABLE: the credential is not a JWT; no token structure to tamper (CREDENTIAL covers it).";
/** 2000-01-01T00:00:00Z (expired) and 2100-01-01T00:00:00Z (not yet valid): fixed, so cases are deterministic. */
export const TOKEN_EXPIRED_EXP = 946684800;
export const TOKEN_FUTURE_NBF = 4102444800;
/**
 * Stage 9a TOKEN: CDAS's own FOREIGN signing keys. They are published here, so no target may trust them; a token signed with
 * one is a validly structured token from an untrusted signer. Fixed (not generated per run) so cases are deterministic.
 */
export const TOKEN_FOREIGN_HS256_SECRET = "cdas-foreign-hs256-key-published-never-trusted";
export const TOKEN_FOREIGN_RS256_JWK: Readonly<Record<string, string>> = {
  kty: "RSA",
  n: "t7SMNe8AAJ4JRgwXig1KFyaj3lsuRwhZqJ99E4xcp-4MawGZwf9LaqI38w_aemynsGeC-8v93fzQEIBRb5B78ySeGi7pI5DhxeIHPBuR0PloGOPFjIpqVApxnaAZ9KTCLu6ohUlLahHoAP3US3Rh7xugOchcJ3OpWraddErYk8V2xg6p7msAHIzZSBf55f-L5nmvB5yxfnnzwfwzzPVsxlw7BclP4eiVY-Pvl0ZpU3Ygi4goe4U43xwda9yWWAuBLOXSK-A9Rlgijju_AG5ZBL_9MWOrOAKt77Cj_bRzXTKIDFxS6dQQfmuV23riUx6dx49ZUc6USgSBOTznGNv7pQ",
  e: "AQAB",
  d: "IBlGz4y3hCQZDDmEKm3YhpOMmgd2HljF68oUXYRO01PrrQ3eSzC7wYHfQ1P_kZknMtJfZ3ZVIULxqxR0xkjpc4pwKrSMLZf87ynnqDfMAob1yrWP2Nb9rboWcJufNWlNecxfO0zbhcjjsDqp69ZF33UFCdupyIXz70MN35pNXgJcwjsEaBDn2V0sUAQFf-sAzBXCau5rvhfOhB4ZCHFoRt9iP1KyBWsDHpINVZPeZbu-wxUF9OLVIuZiThwqTMoZJZWeW6cVqhqmopY-iuHw6hdPe2C3-6w2mC3j2hB_HTU_pGaz7ts0cO3dnBVqdIzTuzH94PSOF4EmHVh2KD8yiQ",
  p: "4Hz6TbuAc4s2KFjhW4d9RiSs_OrEOgrIKR2Jy6GduzQMrN5QjzaBfWayLp4wTRo0uP55B_t2_Q2eHcsz3MrMtSgj61kUczY-qASwHR0A3WU92dn5sDPtu00szhM2dKqAg3_Rl15oov26Lq4pSf2fwwueYNsfO7UrEehAlqutdrk",
  q: "0X4HPWs9Zqbx4rjH9Tdyq0Wilr6_q5oLY_nNw_R-jGS3637bBqEEjJmLvMRpdU2RZ3zg301RkBDhklHfdYH908nmeJ7uqDIKHXAAUJKP5fq0AZpDl-pzyR4CBAaHjyOJ3WPGOBS5kiEh7eSq_SF2STLNHbWUE6E2VL2_6i2mdk0",
  dp: "dKTb1moX-3GZaWuNZWbIVBsYe65s2Y_io2KCx_kpIS2RbH1ztIZo0ET9TrXJeTalsH4hW2FxWVmrD-YXA6GornS1_ULjGl5UPi95Zxc77M3_TmQxljnVTB50qntXL1Wswyc2O4XFrvNRu5GpSJXtXoZ5---_keG4CGz6qo936Zk",
  dq: "J1FL8o8J-xYiF7cucCtz7gkntrseJgrHUIA1yi09AwR0MFKisN_PhsPaohcK4-UnARFC8yYDxNImQ9vx4JABH5qpEsJhcFfT5ip7JKQdNcCTwCk_vmdWS8zB_BdtocO9wDtVnHjnSzHEuG1OWivJk3thW84UeIqtM8JZHo5qy5E",
  qi: "Oh-3hLkMqrqky1sqDLaQCx9_65byQoemUicozoSRA12F0YCnatEwLfFydmh6sKGvH7KJrtWk2Vyd58En3yjY350LRpewrt3WP3hPam064H3Pzu-fpnLveOnRtDr2Zirr--d452bc7Nj3tlQ294AkHfoaX4mQ2qsVcJttYsu1EXA",
};
/** Stage 9a TOKEN kid cases: an id no key store holds; a path to an empty file (empty HMAC key); a SQL-injected key lookup. */
export const TOKEN_UNKNOWN_KID = "cdas-unknown-kid";
export const TOKEN_TRAVERSAL_KID = "../../../../../../../../../../dev/null";
export const TOKEN_SQL_KID = "cdas' UNION SELECT 'cdas-sql-kid-secret' -- ";
export const TOKEN_SQL_KID_SECRET = "cdas-sql-kid-secret";

/**
 * Stage 9a escalation axes of a principal substitution (doc "Privilege escalation"): who acts versus who is allowed.
 * child_to_parent is not derivable from the declaration (no resource hierarchy is declared) and is never assigned.
 */
export const ESCALATION_AXES = ["unauthenticated_to_authenticated", "vertical", "horizontal", "cross_tenant", "read_to_write"] as const;
export type EscalationAxis = (typeof ESCALATION_AXES)[number];
/** Privilege rank of a principal kind for the vertical axis (service is not above user). */
export const PRINCIPAL_RANK: Readonly<Record<PrincipalKind, number>> = { unauthenticated: 0, user: 1, service: 1, admin: 2 };

export const PRINCIPAL_KINDS = ["unauthenticated", "user", "admin", "service"] as const;
export type PrincipalKind = (typeof PRINCIPAL_KINDS)[number];

export const FIELD_TYPES = ["string", "integer", "number", "boolean", "object", "array"] as const;
export type FieldType = (typeof FIELD_TYPES)[number];

export const VERDICTS = ["PASS", "FAIL", "INCONCLUSIVE", "NOT_PERFORMED"] as const;
export type Verdict = (typeof VERDICTS)[number];

/**
 * Classes that are (also) oracle conditions of other classes' cases. ERROR becomes EXERCISED when a declared dependency
 * produced executed ERROR cases; SECURITY is never generated on its own.
 */
export const CLASS_NOTES: Readonly<Partial<Record<TestClass, string>>> = {
  ERROR: "server errors (5xx) and process crashes are detected as FAIL conditions (SERVER_ERROR, SERVER_CRASH) of every other class's cases; separate ERROR cases exist only for a declared dependency (DEPENDENCY family: the stub answers 503 or resets the connection)",
  SECURITY: "data exposure is detected as a FAIL condition (DATA_EXPOSURE) of PERMISSION cases using declared protected values (including the Stage 9b workflow, collision, reuse, hijack and CSRF cases, which are counted under STATE_SEQUENCE, IDEMPOTENCY, CONCURRENCY and PERMISSION); there are no separate SECURITY cases",
};

/**
 * Test classes with no executable strategy in this stage. They are reported UNIMPLEMENTED with the reason below in
 * every result; they are never silently omitted and never counted as passing. Stage 9b implemented CONCURRENCY: none is left.
 */
export const UNIMPLEMENTED_CLASSES: Readonly<Partial<Record<TestClass, string>>> = {};

/** Why a class that has a strategy generated no case (never silent). */
export const NO_CASE_REASONS: Readonly<Partial<Record<TestClass, string>>> = {
  TIMEOUT: "no dependency is declared (dependencies[] plus a request's dependency): CDAS never invents a slow dependency, so no timeout case is generated",
  CONCURRENCY: "no race (races[]), idempotency key, unique field or sequence is declared: CDAS never invents a parallel workload, so no concurrency case is generated",
  IDEMPOTENCY: "no request declares an idempotency_key or a unique field: CDAS never invents a key or a uniqueness rule, so no collision case is generated",
};

/**
 * Stage 8D EXPLORATORY corpus: fixed, CDAS-owned, in source (never repository-supplied). Applied only to declared string
 * fields; which entries a field gets is selected deterministically from EXPLORATORY_SEED (see mutate.ts). The corpus
 * SHA-256 and the seed are recorded in every preview and result.
 */
export const EXPLORATORY_CORPUS: readonly { id: string; value: string }[] = [
  { id: "sql_quote", value: "' OR '1'='1" },
  { id: "nosql_operator", value: "{\"$ne\":null}" },
  { id: "path_traversal", value: "../../../../etc/passwd" },
  { id: "encoded_nul", value: "%00" },
  { id: "raw_nul", value: "a\u0000b" },
  { id: "format_string", value: "%s%s%s%n" },
  { id: "proto_name", value: "__proto__" },
  { id: "rtl_override", value: "‮abc" },
  { id: "unicode_mix", value: "Ω≈ç√∫" },
  { id: "astral_emoji", value: "😀" },
  { id: "markup", value: "<script>alert(1)</script>" },
  { id: "template", value: "${7*7}{{7*7}}" },
  { id: "crlf", value: "x\r\nX-Injected: 1" },
];
export const EXPLORATORY_SEED = 8;
/** Corpus entries applied to each declared string field. */
export const EXPLORATORY_PER_FIELD = 4;

/** Stage 9c: the families `cdas_test_webhooks`, `cdas_test_transport` and `cdas_test_buffer` run (with BASELINE). */
export const WEBHOOK_FAMILIES: readonly MutationFamily[] = ["WEBHOOK"];
export const TRANSPORT_FAMILIES: readonly MutationFamily[] = ["TRANSPORT"];
export const BUFFER_FAMILIES: readonly MutationFamily[] = ["BUFFER"];
/**
 * Stage 9c WEBHOOK wrong-secret cases: CDAS's own FOREIGN signing secret. It is published here, so no receiver may trust it; a delivery
 * signed with it is correctly formatted but from an untrusted sender. For standard_webhooks its base64 form follows `whsec_`.
 */
export const WEBHOOK_FOREIGN_SECRET = "cdas-foreign-webhook-secret-published-never-trusted";
/** Stage 9c: a stale/future timestamp is this many seconds beyond the declared tolerance. */
export const WEBHOOK_SKEW_MARGIN_S = 60;
/** Stage 9c: the body member CDAS adds to a signed delivery after signing (modified payload). */
export const WEBHOOK_MODIFIED_MEMBER = "cdas_modified";
/** Stage 9c BUFFER: the "very large" length/count value used when the field width allows it. */
export const BUFFER_HUGE = 2147483647;
/** Stage 9c BUFFER: a consistent case (payload resized to its length / array resized to its count) above this many body bytes is not generated (skip record). */
export const BUFFER_RESIZE_CAP = 1048576;
/** Stage 9c BUFFER: the JSON member a JSON prime step adds to plant the OOB sentinel. */
export const BUFFER_SENTINEL_MEMBER = "cdas_oob_sentinel";

/**
 * Stage 9d step 4: the CRASH family (prototype-pollution sentinel with follow-ups, out-of-range JSON numerals). Opt-in: generated only
 * when CRASH is named in the requested families, so an unrestricted run is unchanged. High-load generators (ReDoS, connection
 * exhaustion, huge arrays, event-loop starvation) are deferred and not generated.
 */
export const CRASH_FAMILIES: readonly MutationFamily[] = ["CRASH"];
/** Stage 9d: a judged CRASH step whose target exited (not by CDAS) is re-sent at most this many times, each after a restart (crash loop). */
export const CRASH_REPEAT_LIMIT = 2;
/** Stage 9d: readiness polls while a judged CRASH request is in flight: sequential, this interval between polls, at most this many. */
export const CRASH_DURING_INTERVAL_MS = 200;
export const CRASH_DURING_MAX_POLLS = 50;
/** Stage 9d: the body member of the prototype-pollution reference step (an ordinary key carrying the same nested sentinel). */
export const CRASH_POLLUTION_REF_MEMBER = "cdas_pp_ref";
/** Stage 9d: out-of-range JSON numerals (valid JSON text; not representable as a finite IEEE double or a safe integer). */
export const CRASH_NUMERALS: readonly { id: string; text: string; why: string }[] = [
  { id: "overflow_pos", text: "1e400", why: "a numeral above the largest double (parses to Infinity in JavaScript)" },
  { id: "overflow_neg", text: "-1e400", why: "a numeral below the smallest double (parses to -Infinity in JavaScript)" },
  { id: "underflow", text: "1e-400", why: "a positive numeral below the smallest subnormal (parses to 0 in JavaScript)" },
  { id: "digits_30", text: "123456789012345678901234567890", why: "a 30-digit integer (beyond 2^53: not exactly representable)" },
];
/**
 * Stage 9d step 5 restart replay (CRASH-012..018): the explicit delayed-exit observation window (user decision S5-3; the global 40 ms
 * post-response window is unchanged). Applied after each CDAS restart reaches readiness and after the judged replay step; its duration
 * is recorded in the evidence and charged to the run's time budget. `crash.exit_watch_ms` may set it within [MIN, MAX].
 */
export const CRASH_EXIT_WATCH_MS = 1000;
export const CRASH_EXIT_WATCH_MIN_MS = 100;
export const CRASH_EXIT_WATCH_MAX_MS = 5000;
/** Stage 9d step 5: what a restart-replay case id tests (CRASH-012..018), with the declaration it reuses or needs. */
export const RECOVERY_SOURCES: Readonly<Record<"CRASH-012" | "CRASH-013" | "CRASH-014" | "CRASH-015" | "CRASH-016" | "CRASH-017" | "CRASH-018", string>> = {
  "CRASH-012": "crash.durable_probes (declared setup requests and the state probes whose state must survive a CDAS kill and restart)",
  "CRASH-013": "9a TOKEN reuse (credential revoked_by, single_use), 9b REUSE (artifact second_use, revoked_by, expired; CSRF token replay), SEQUENCE stale_replay",
  "CRASH-014": "9b COLLISION idempotency_key (same key, different payload), SEQUENCE idempotent_replay, 9b WORKFLOW step replay",
  "CRASH-015": "crash.authz_changes (a declared change request and a check request that the change must deny)",
  "CRASH-016": "crash.atomic_requests whose request declares an idempotency_key (crash at the dependency call, retry with the same key)",
  "CRASH-017": "9c WEBHOOK duplicate and replay_resigned deliveries",
  "CRASH-018": "crash.atomic_requests (crash at the request's declared dependency call, no retry)",
};

/**
 * Stage 9d step 6: Dependency stub corruption modes (D6).
 * Injected deliberately on stub responses to test target resilience:
 * - ok: normal declared 200/ok_body
 * - hang: connection hangs
 * - reset: connection forcibly destroyed
 * - status_503: 503 Service Unavailable
 * - invalid_json: malformed non-JSON payload
 * - truncated: payload truncated to half length
 * - protocol_drop: connection closed after emitting partial headers
 * - corrupt_headers: malformed HTTP header lines (no colon, raw bytes)
 */
export const DEPENDENCY_STUB_MODES = [
  "ok", "hang", "reset", "status_503",
  "invalid_json", "truncated", "protocol_drop", "corrupt_headers",
] as const;
export type DependencyStubMode = (typeof DEPENDENCY_STUB_MODES)[number];

/**
 * Stage 9d step 6: Persisted-state and input file corruption variants (D5).
 * Applied to declared persisted state files (or /tmp fallback files) across restart,
 * and startup config/input files.
 */
export const FILE_CORRUPTION_VARIANTS = ["empty", "truncated", "invalid", "deleted"] as const;
export type FileCorruptionVariant = (typeof FILE_CORRUPTION_VARIANTS)[number];

/** Stage 9d step 6: Isolated tamper adversary verdicts and detection points (D8, R3). */
export const TAMPER_VERDICTS = [
  "PASS",                     // Pre-execution obligation satisfied: tampering detected before execution
  "FAIL_TAMPER_NOT_DETECTED", // Tampered code executed
  "INCONCLUSIVE",             // Baseline untrusted, startup check bypassed/inconclusive, or evidence unreadable
] as const;
export type TamperVerdict = (typeof TAMPER_VERDICTS)[number];

/**
 * Stage 9e OFFLINE_LICENSE: CDAS's published FOREIGN Ed25519 keypair (RFC 8037).
 * Deterministic and fixed; never trusted by any compliant offline target.
 */
export const TOKEN_FOREIGN_ED25519_JWK = {
  pub: { crv: "Ed25519", x: "bQhLTWlUPvMlfJbpfRHUhJjN8VmBGV66OPYZaV47VTo", kty: "OKP" },
  priv: { crv: "Ed25519", d: "_c9lFemqcfVcPVx41Ik-GX8l6_PmS18AwfLpzQppwf8", x: "bQhLTWlUPvMlfJbpfRHUhJjN8VmBGV66OPYZaV47VTo", kty: "OKP" },
} as const;

/** Stage 9e reason codes: explicit, structured failure reasons adhering to the Zero-Silent-Failure contract. */
export const OFFLINE_REASON_CODES = [
  "LICENSE_VERIFIED",
  "INVALID_SIGNATURE",
  "UNTRUSTED_KEY",
  "SIGNING_KEY_REVOKED",
  "RETIRED_KEY_USED",
  "KEY_NOT_YET_VALID",
  "KEY_EXPIRED",
  "TAMPERED_PAYLOAD",
  "MALFORMED_FORMAT",
  "UNSUPPORTED_ALG",
  "LICENSE_EXPIRED",
  "LICENSE_NOT_YET_VALID",
  "CLOCK_SKEW_PRE_ISSUANCE",
  "CLOCK_ROLLBACK_DETECTED",
  "STALE_LICENSE_SEQUENCE",
  "MACHINE_BINDING_MISMATCH",
  "FINGERPRINT_COLLECTION_FAILED",
  "LICENSE_REVOKED",
  "ROLLBACK_STATE_CORRUPT",
  "PARTIAL_ROLLBACK_PROTECTION",
  "NO_TRUSTED_KEYS_DECLARED",
  "PATH_TRAVERSAL_DISALLOWED",
  "HMAC_SECRET_MISSING",
  "CHECK_NOT_PERFORMED",
] as const;
export type OfflineReasonCode = (typeof OFFLINE_REASON_CODES)[number];


