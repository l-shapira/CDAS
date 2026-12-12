import { hashJson } from "@cdas/core";

/**
 * Stage 6 dataflow vocabularies. All lists are CDAS-owned, versioned and hashed (`flowRulesHash`). Every one is a
 * candidate vocabulary in the §34.9 sense: a name match is evidence of a *kind* of construct, never proof. They are
 * matched on identifier words (`identifierWords`), so `approvedByManager` and `is_approved` both contain "approved".
 */

export const FLOW_RULES = Object.freeze({
  version: 1,
  /** Words that mark a condition as "an approval / override decides this" (doc §34.9: approval is not a magnitude control). */
  approval_words: ["approved", "approval", "approvals", "approver", "override", "overridden", "force", "forced", "bypass", "skip", "waive", "waived", "supervisor", "manager"],
  /** Words of a request property that identifies something (an account, a customer, a reference) rather than an amount. */
  identifier_words: ["id", "ids", "uuid", "guid", "account", "acct", "iban", "routing", "reference", "ref", "sku", "code", "token", "key", "phone", "zip", "postal", "email", "user", "customer", "name", "number", "no", "num"],
  /** Words of a middleware / call that look like authentication or authorization (static indicator only). */
  auth_words: ["auth", "authenticate", "authenticated", "authorize", "authorized", "authorization", "authz", "jwt", "passport", "guard", "guards", "permission", "permissions", "role", "roles", "acl", "session", "login", "protect", "protected", "requireuser", "owner", "ownership", "scope", "scopes", "csrf"],
  /** Last segment of a call that validates its argument against a schema (bounds not statically evaluated in Stage 6). */
  validator_calls: ["parse", "safeparse", "validate", "validatesync", "validateasync", "assertvalid", "check", "validateorreject"],
  /** Last segment of an assertion-style call whose first argument is a condition that must hold afterwards. */
  assert_calls: ["assert", "invariant", "ok"],
  /** Calls that keep the value (coercion) rather than derive a new magnitude. */
  coercions: ["Number", "parseFloat", "parseInt", "String", "BigInt", "Decimal", "toNumber", "toString", "toFixed", "valueOf", "trim", "abs"],
  /** Request object channels and the names they are reached through. */
  channels: ["body", "query", "params", "headers", "cookies", "rawBody", "files", "file", "signedCookies"],
  /** Decorator name → channel (NestJS-style parameter decorators). */
  decorators: { Body: "body", Query: "query", Param: "params", Headers: "headers", Cookies: "cookies", Req: "request", Request: "request", Payload: "message", MessageBody: "message", Ctx: "request" },
});

export const flowRulesHash = (): string => hashJson(FLOW_RULES);
