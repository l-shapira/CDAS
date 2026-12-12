import { ENVELOPE_SCHEMA } from "@cdas/findings";
import { ENVELOPE_DECLARATION_SCHEMA, ENVELOPE_FILE_SCHEMA, type ReferenceResolver } from "../src/index.js";

/** A valid declaration for `Order.total` (money, USD, decimal(12,2)); tests mutate copies of it. */
export function decl(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: ENVELOPE_DECLARATION_SCHEMA,
    declaration_id: "ENV-ORDER-TOTAL",
    declaration_version: 1,
    selector: { kind: "symbol", path: "src/orders.ts", symbol: "Order.total" },
    category: "money",
    logical_type: { kind: "decimal", precision: 12, scale: 2 },
    type_mappings: { csharp: "decimal", typescript: "Decimal" },
    nullable: false,
    required: true,
    collection: null,
    invalid_input: {
      missing: { action: "REJECT", error_code: "ORDER_TOTAL_REQUIRED", side_effect: "NONE" },
      null: { action: "REJECT", error_code: "ORDER_TOTAL_NULL", side_effect: "NONE" },
      malformed: { action: "REJECT", error_code: "ORDER_TOTAL_MALFORMED", side_effect: "NONE" },
      out_of_range: { action: "REJECT", error_code: "ORDER_TOTAL_RANGE", side_effect: "NONE" },
      wrong_type: { action: "REJECT", error_code: "ORDER_TOTAL_TYPE", side_effect: "NONE" },
    },
    references: [{ kind: "requirement", id: "REQ-12", path: "docs/requirements.md", pointer: null }],
    envelope: envelope(),
    ...over,
  };
}

export function envelope(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema: ENVELOPE_SCHEMA,
    envelope_id: "ENV-ORDER-TOTAL",
    quantity: { name: "order total", unit: "USD", scale: "major", minor_per_major: null },
    applies_to: [{ field: "Order.total", sink: null }],
    hard: { min: "0", max: "50000" },
    plausible: [{ when: { category: "costume-jewelry" }, min: "1", max: "500" }],
    relative: [],
    escalation: null,
    declared_by: "pricing-owner",
    reason: "costume jewelry store",
    ...over,
  };
}

export const file = (...declarations: unknown[]): string =>
  JSON.stringify({ schema: ENVELOPE_FILE_SCHEMA, declarations }, null, 2);

/** Resolver over a fixed set of existing paths/pointers. */
export const resolver = (paths: string[] = ["docs/requirements.md", "openapi.json", "test/orders.test.ts"], pointers: string[] = []): ReferenceResolver =>
  (path, pointer) => (!paths.includes(path) ? `${path} is not a bound file` : pointer !== null && !pointers.includes(`${path}#${pointer}`) ? `${pointer} not found in ${path}` : null);
