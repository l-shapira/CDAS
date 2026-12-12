import { z } from "zod";

export const SCHEMA_VERSION = "cdas.status.v1";

export const StatusSchema = z.object({
  schema: z.literal(SCHEMA_VERSION),
  server: z.union([z.literal("cdas-codebase-deep-analysis-system"), z.literal("cdas")]),
  version: z.string(),
  stage: z.number().int().nonnegative(),
  deterministic_only: z.literal(true),
  tools: z.array(z.string()),
});
export type Status = z.infer<typeof StatusSchema>;

/** Export a zod schema as JSON Schema (doc §54.8: each tool has a deterministic JSON schema). */
export function toJsonSchema(schema: z.ZodType): Record<string, unknown> {
  return z.toJSONSchema(schema) as Record<string, unknown>;
}
