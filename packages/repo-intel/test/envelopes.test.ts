import { describe, expect, it } from "vitest";
import { ENVELOPE_SCHEMA, SpecRequestSchema } from "@cdas/findings";
import {
  CDAS_POLICY_SCHEMA, defaultPolicy, loadEnvelopes, loadPolicy, PolicyError,
  type DeclarationErrorCode, type EnvelopeLoad, type LoadedPolicy,
} from "../src/index.js";
import { decl, envelope, file, resolver } from "./decl.js";

const P = defaultPolicy();
const load = (...ds: unknown[]): EnvelopeLoad => loadEnvelopes(file(...ds), P, resolver());

/** Every invalid case blocks the whole file and nothing from it becomes effective. */
function blocks(l: EnvelopeLoad, code: DeclarationErrorCode, msg?: RegExp): void {
  expect(l.status).toBe("BLOCKED");
  expect(l.effective).toEqual([]);
  expect(l.declarations).toEqual([]);
  expect(l.errors.map((e) => e.code)).toContain(code);
  if (msg) expect(l.errors.filter((e) => e.code === code).map((e) => e.message).join("\n")).toMatch(msg);
}

const ceilingPolicy = (over: Record<string, unknown> = {}, version = 2): LoadedPolicy => loadPolicy({
  ...defaultPolicy().policy, policy_version: version,
  ceilings: [{ ceiling_id: "CDAS-USD-MAX", category: "money", unit: "USD", scale: "major", minor_per_major: null, min: "0", max: "10000", non_overridable: true, reason: "operator ceiling", ...over }],
}, "test:policy");

describe("valid declarations (cdas.envelope_declaration.v1 wrapping unchanged cdas.value_envelope.v1)", () => {
  it("accepts a complete declaration and makes it effective", () => {
    const l = load(decl());
    expect(l.status).toBe("VALID");
    expect(l.errors).toEqual([]);
    expect(l.effective.map((d) => d.declaration_id)).toEqual(["ENV-ORDER-TOTAL"]);
    expect(l.effective[0]!.envelope.schema).toBe(ENVELOPE_SCHEMA);
    expect(l.lines["ENV-ORDER-TOTAL"]).toBeGreaterThan(1);
  });
  it("an absent file is ABSENT (explicit), never an empty valid set", () => {
    const l = loadEnvelopes(null, P, resolver());
    expect(l.status).toBe("ABSENT");
    expect(l.effective).toEqual([]);
  });
  it("keeps requiredness and nullability independent", () => {
    const opt = decl({
      required: false, nullable: true, type_mappings: { csharp: "decimal?", typescript: "Decimal | null" },
      invalid_input: { ...(decl().invalid_input as object), missing: { action: "ACCEPT_ABSENT", error_code: null, side_effect: null }, null: { action: "ACCEPT_NULL", error_code: null, side_effect: null } },
    });
    expect(load(opt).status).toBe("VALID");
    const reqNullable = decl({
      nullable: true, type_mappings: { csharp: "decimal?" },
      invalid_input: { ...(decl().invalid_input as object), null: { action: "ACCEPT_NULL", error_code: null, side_effect: null } },
    });
    expect(load(reqNullable).status).toBe("VALID");
    const optNotNull = decl({
      required: false,
      invalid_input: { ...(decl().invalid_input as object), missing: { action: "ACCEPT_ABSENT", error_code: null, side_effect: null } },
    });
    expect(load(optNotNull).status).toBe("VALID");
  });
  it("accepts language-neutral logical types with per-language mappings", () => {
    const qty = decl({
      declaration_id: "ENV-QTY", category: "count", logical_type: { kind: "integer", bits: 64, signed: true },
      selector: { kind: "symbol", path: "src/orders.ts", symbol: "Line.quantity" },
      type_mappings: { csharp: "long", cpp: "std::int64_t", typescript: "bigint", javascript: "bigint" },
      envelope: envelope({ envelope_id: "ENV-QTY", quantity: { name: "quantity", unit: "item", scale: "major", minor_per_major: null }, applies_to: [{ field: "Line.quantity", sink: null }], hard: { min: "1", max: "1000" }, plausible: [] }),
    });
    const list = decl({
      declaration_id: "ENV-PRICES", logical_type: { kind: "list", element: { kind: "decimal_string", precision: 12, scale: 2 } },
      selector: { kind: "symbol", path: "src/orders.ts", symbol: "Order.prices" },
      type_mappings: { typescript: "string[]", csharp: "List<string>", cpp: "std::vector<std::string>" },
      collection: { max_items: 100, max_length: 16 },
      envelope: envelope({ envelope_id: "ENV-PRICES", applies_to: [{ field: "Order.prices", sink: null }] }),
    });
    const l = load(decl(), qty, list);
    expect(l.errors).toEqual([]);
    expect(l.effective.map((d) => d.declaration_id).sort()).toEqual(["ENV-ORDER-TOTAL", "ENV-PRICES", "ENV-QTY"]);
  });
});

describe("strict validation blocks (never ignored, never treated as empty)", () => {
  it("malformed JSON", () => blocks(loadEnvelopes("{ not json", P, resolver()), "MALFORMED_JSON"));
  it("unknown file / declaration / envelope schema versions", () => {
    blocks(loadEnvelopes(JSON.stringify({ schema: "cdas.envelope_file.v2", declarations: [] }), P, resolver()), "UNKNOWN_FILE_SCHEMA");
    blocks(load(decl({ schema: "cdas.envelope_declaration.v2" })), "UNKNOWN_DECLARATION_SCHEMA");
    blocks(load(decl({ envelope: envelope({ schema: "cdas.value_envelope.v2" }) })), "ENVELOPE_INVALID");
  });
  it("unknown keys at every level", () => {
    blocks(loadEnvelopes(JSON.stringify({ schema: "cdas.envelope_file.v1", declarations: [], extra: 1 }), P, resolver()), "FILE_INVALID");
    blocks(load(decl({ comment: "x" })), "DECLARATION_INVALID", /comment/);
    blocks(load(decl({ envelope: envelope({ currency_hint: "USD" }) })), "ENVELOPE_INVALID", /currency_hint: unknown key/);
    blocks(load(decl({ envelope: envelope({ quantity: { name: "t", unit: "USD", scale: "major", minor_per_major: null, precision: 2 } }) })), "ENVELOPE_INVALID", /quantity\.precision: unknown key/);
  });
  it.each(["declaration_version", "selector", "category", "logical_type", "nullable", "required", "collection", "invalid_input", "references", "type_mappings"])(
    "missing metadata: %s", (k) => {
      const d = decl();
      delete d[k];
      blocks(load(d), "DECLARATION_INVALID", new RegExp(k));
    });
  it("duplicate declaration ids", () => blocks(load(decl(), decl()), "DUPLICATE_DECLARATION_ID"));
  it("one invalid declaration blocks the whole file (no partial use)", () => {
    const l = load(decl(), decl({ declaration_id: "ENV-OTHER", category: "vibes" }));
    blocks(l, "UNKNOWN_CATEGORY");
  });
  it("unknown categories and unsupported types", () => {
    blocks(load(decl({ category: "vibes" })), "UNKNOWN_CATEGORY");
    blocks(load(decl({ logical_type: { kind: "float", bits: 64 } })), "DECLARATION_INVALID");
    blocks(load(decl({ category: "count", logical_type: { kind: "decimal", precision: 10, scale: 2 } })), "UNSUPPORTED_TYPE");
    blocks(load(decl({ logical_type: { kind: "decimal", precision: 2, scale: 4 } })), "UNSUPPORTED_TYPE");
    blocks(load(decl({ envelope: envelope({ quantity: { name: "t", unit: "dollars", scale: "major", minor_per_major: null } }) })), "CATEGORY_UNIT_MISMATCH");
  });
  it("type mappings: binary floats, unknown names, width/signedness, list shape", () => {
    blocks(load(decl({ type_mappings: { csharp: "double" } })), "BINARY_FLOAT_MAPPING");
    blocks(load(decl({ type_mappings: { typescript: "number" } })), "BINARY_FLOAT_MAPPING");
    blocks(load(decl({ type_mappings: { cpp: "Money" } })), "UNSUPPORTED_TYPE_MAPPING");
    blocks(load(decl({ type_mappings: { csharp: "int" } })), "TYPE_MAPPING_CONFLICT");
    blocks(load(decl({ type_mappings: { csharp: "decimal[]" } })), "TYPE_MAPPING_CONFLICT");
    blocks(load(decl({ type_mappings: { java: "BigDecimal" } })), "DECLARATION_INVALID");
    const int64 = { logical_type: { kind: "integer", bits: 64, signed: true }, envelope: envelope({ hard: { min: "0", max: "100" }, plausible: [] }) };
    blocks(load(decl({ ...int64, type_mappings: { typescript: "number" } })), "TYPE_MAPPING_CONFLICT", /32-bit/);
    blocks(load(decl({ ...int64, type_mappings: { cpp: "uint64_t" } })), "TYPE_MAPPING_CONFLICT", /unsigned/);
    blocks(load(decl({ logical_type: { kind: "decimal", precision: 30, scale: 2 } })), "TYPE_MAPPING_CONFLICT", /28/);
  });
  it("contradictory requiredness and nullability", () => {
    const ii = decl().invalid_input as Record<string, unknown>;
    blocks(load(decl({ invalid_input: { ...ii, missing: { action: "ACCEPT_ABSENT", error_code: null, side_effect: null } } })), "CONTRADICTORY_REQUIREDNESS");
    blocks(load(decl({ required: false })), "CONTRADICTORY_REQUIREDNESS");
    blocks(load(decl({ nullable: true })), "CONTRADICTORY_NULLABILITY");
    blocks(load(decl({ type_mappings: { csharp: "decimal?" } })), "CONTRADICTORY_NULLABILITY");
  });
  it("collection limits: required where applicable, invalid where not, never invented", () => {
    const ds = { logical_type: { kind: "decimal_string", precision: 12, scale: 2 }, type_mappings: { typescript: "string" } };
    blocks(load(decl(ds)), "MISSING_COLLECTION_LIMITS", /max_length/);
    expect(load(decl({ ...ds, collection: { max_length: 16 } })).status).toBe("VALID");
    blocks(load(decl({ logical_type: { kind: "list", element: { kind: "decimal", precision: 12, scale: 2 } }, type_mappings: {}, collection: {} })), "MISSING_COLLECTION_LIMITS", /max_items/);
    blocks(load(decl({ collection: { max_items: 5 } })), "INVALID_COLLECTION_LIMITS");
    blocks(load(decl({ ...ds, collection: { max_length: 0 } })), "DECLARATION_INVALID");
    blocks(load(decl({ ...ds, collection: { max_length: 16, max_payload_bytes: 4 } })), "INVALID_COLLECTION_LIMITS");
  });
  it("invalid-input behavior must be defined and testable", () => {
    const ii = decl().invalid_input as Record<string, unknown>;
    blocks(load(decl({ invalid_input: { ...ii, malformed: { action: "ACCEPT_NULL", error_code: null, side_effect: null } } })), "INVALID_INPUT_BEHAVIOR");
    blocks(load(decl({ invalid_input: { ...ii, out_of_range: { action: "REJECT", error_code: null, side_effect: "NONE" } } })), "INVALID_INPUT_BEHAVIOR", /error_code/);
    blocks(load(decl({ invalid_input: { ...ii, out_of_range: { action: "ESCALATE", error_code: "X", side_effect: "NONE" } } })), "INVALID_INPUT_BEHAVIOR", /escalation/);
    const missingOne = { ...ii };
    delete missingOne.wrong_type;
    blocks(load(decl({ invalid_input: missingOne })), "DECLARATION_INVALID", /wrong_type/);
  });
  it("references: required and resolvable", () => {
    blocks(load(decl({ references: [] })), "DECLARATION_INVALID", /references/);
    blocks(load(decl({ references: [{ kind: "test", id: "T-1", path: "test/missing.test.ts", pointer: null }] })), "REFERENCE_UNRESOLVED");
    blocks(load(decl({ references: [{ kind: "api_schema", id: "OAS", path: "openapi.json", pointer: "/components/schemas/Nope" }] })), "REFERENCE_UNRESOLVED");
    blocks(load(decl({ references: [{ kind: "requirement", id: "R", path: "../outside.md", pointer: null }] })), "DECLARATION_INVALID");
  });
  it("wrapper bounds conflicting with the inner envelope", () => {
    blocks(load(decl({ logical_type: { kind: "decimal", precision: 6, scale: 2 } })), "BOUNDS_CONFLICT", /hard\.max 50000/);
    blocks(load(decl({ envelope: envelope({ hard: { min: "0", max: "0.001" }, plausible: [] }) })), "BOUNDS_CONFLICT", /fractional/);
    blocks(load(decl({ logical_type: { kind: "integer", bits: 8, signed: false }, type_mappings: {}, envelope: envelope({ hard: { min: "0", max: "300" }, plausible: [] }) })), "BOUNDS_CONFLICT", /8-bit/);
    blocks(load(decl({ logical_type: { kind: "decimal_string", precision: 12, scale: 2 }, type_mappings: {}, collection: { max_length: 3 } })), "BOUNDS_CONFLICT", /max_length/);
    blocks(load(decl({ envelope: envelope({ hard: { min: "10", max: "1" }, plausible: [] }) })), "ENVELOPE_INVALID");
  });
  it("ambiguous or mismatched selectors", () => {
    blocks(load(decl({ selector: { kind: "symbol", path: "src/orders.ts", symbol: "Order.*" } })), "DECLARATION_INVALID");
    blocks(load(decl({ selector: { kind: "symbol", path: "src/orders.ts", symbol: "Invoice.total" } })), "SELECTOR_ENVELOPE_MISMATCH");
    blocks(load(decl({ selector: { kind: "openapi", path: "openapi.json", pointer: "/components/schemas/Order/properties/total" } })), "SELECTOR_UNRESOLVED");
  });
  it("attempts to disable or bypass CDAS constraints", () => {
    blocks(load(decl({ override_ceiling: true })), "CDAS_CONSTRAINT_OVERRIDE_ATTEMPT");
    blocks(load(decl({ envelope: envelope({ bypass: true }) })), "CDAS_CONSTRAINT_OVERRIDE_ATTEMPT");
  });
});

describe("CDAS policy authority (non-overridable ceilings)", () => {
  it("a repository envelope above a CDAS ceiling raises a blocking POLICY request, preserving both sides", () => {
    const pol = ceilingPolicy();
    const l = loadEnvelopes(file(decl()), pol, resolver());
    expect(l.status).toBe("VALID");
    expect(l.effective).toEqual([]);
    expect(l.conflicts).toHaveLength(1);
    const c = l.conflicts[0]!;
    expect(c.reasons.join()).toMatch(/hard\.max 50000 major exceeds CDAS ceiling max 10000/);
    expect(c.repository).toMatchObject({ provenance: ".cdas/envelopes.json#ENV-ORDER-TOTAL", declaration_version: 1, hard: { max: "50000" } });
    expect(c.cdas).toMatchObject({ provenance: "test:policy", policy_version: 2, ceiling: { max: "10000" } });
    expect(SpecRequestSchema.parse(c.request)).toMatchObject({ kind: "POLICY", status: "OPEN" });
    expect(c.request.question).toMatch(/will not pick either value/);
  });
  it("tighter repository limits are accepted", () => {
    const l = loadEnvelopes(file(decl({ envelope: envelope({ hard: { min: "0", max: "5000" } }) })), ceilingPolicy(), resolver());
    expect(l.conflicts).toEqual([]);
    expect(l.effective).toHaveLength(1);
  });
  it("compares across major/minor scales exactly, and refuses to compare when it cannot", () => {
    const cents = (max: string) => decl({
      logical_type: { kind: "integer", bits: 64, signed: true }, type_mappings: { csharp: "long" },
      envelope: envelope({ quantity: { name: "total", unit: "USD", scale: "minor", minor_per_major: 100 }, hard: { min: "0", max }, plausible: [] }),
    });
    expect(loadEnvelopes(file(cents("1000000")), ceilingPolicy(), resolver()).conflicts).toEqual([]);
    expect(loadEnvelopes(file(cents("1000001")), ceilingPolicy(), resolver()).conflicts).toHaveLength(1);
    const pol = ceilingPolicy({ scale: "minor", minor_per_major: 1000, max: "10000000" });
    expect(loadEnvelopes(file(cents("5")), pol, resolver()).conflicts[0]!.reasons[0]).toMatch(/cannot be compared/);
  });
  it("an escalation band above the ceiling is a conflict (approval cannot lift a ceiling)", () => {
    const d = decl({ envelope: envelope({ hard: { min: "0", max: "9000" }, plausible: [], escalation: { above: "20000", display: ["normalized_amount", "baseline_ratio", "envelope_verdict"] } }) });
    // escalation.above > hard.max is already invalid in v1; a band inside hard but above the ceiling is checked here:
    expect(loadEnvelopes(file(d), ceilingPolicy(), resolver()).status).toBe("BLOCKED");
    const d2 = decl({ envelope: envelope({ hard: { min: "0", max: "20000" }, plausible: [], escalation: { above: "15000", display: ["normalized_amount", "baseline_ratio", "envelope_verdict"] } }) });
    const l = loadEnvelopes(file(d2), ceilingPolicy(), resolver());
    expect(l.conflicts[0]!.reasons.join()).toMatch(/escalation\.above 15000/);
  });
  it("CDAS policy itself is strict; invalid policy is fatal, never a silent default", () => {
    expect(() => loadPolicy({ ...defaultPolicy().policy, ceilings: [{ ceiling_id: "X", category: "money", unit: "USD", scale: "major", minor_per_major: null, min: "0", max: "1", non_overridable: false, reason: "r" }] }, "p")).toThrow(PolicyError);
    expect(() => loadPolicy({ ...defaultPolicy().policy, extra: 1 }, "p")).toThrow(/Unrecognized key|unknown key/);
    expect(() => loadPolicy({ ...defaultPolicy().policy, schema: "cdas.policy.v2" }, "p")).toThrow(PolicyError);
    expect(defaultPolicy().policy.schema).toBe(CDAS_POLICY_SCHEMA);
    expect(defaultPolicy().policy.ceilings).toEqual([]);
  });
});

describe("canonical declaration-set hash", () => {
  it("is deterministic and formatting-independent for a valid file", () => {
    const a = load(decl());
    const b = loadEnvelopes(JSON.stringify(JSON.parse(file(decl()))), P, resolver());
    expect(a.declaration_set_hash).toBe(load(decl()).declaration_set_hash);
    expect(b.declaration_set_hash).toBe(a.declaration_set_hash);
  });
  it("changes with a declaration, its version, or the CDAS policy", () => {
    const a = load(decl()).declaration_set_hash;
    expect(load(decl({ declaration_version: 2 })).declaration_set_hash).not.toBe(a);
    expect(load(decl({ envelope: envelope({ hard: { min: "0", max: "40000" } }) })).declaration_set_hash).not.toBe(a);
    expect(loadEnvelopes(file(decl()), ceilingPolicy({ max: "100000" }), resolver()).declaration_set_hash).not.toBe(a);
    expect(loadEnvelopes(null, P, resolver()).declaration_set_hash).not.toBe(a);
  });
});
