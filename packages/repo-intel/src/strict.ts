import type { z } from "zod";

/**
 * Strict parsing for repository-supplied declarations. zod objects strip unknown keys silently; for inputs we do not
 * control that would hide an unsupported field, so every key the schema dropped is reported and blocks.
 * Used for `cdas.value_envelope.v1`, which stays unchanged (user decision 2026-10-09).
 */

export type StrictResult<T> = { ok: true; value: T } | { ok: false; issues: string[] };

function extraKeys(input: unknown, parsed: unknown, path: string, out: string[]): void {
  if (Array.isArray(input) && Array.isArray(parsed)) {
    input.forEach((x, i) => extraKeys(x, parsed[i], `${path}[${i}]`, out));
    return;
  }
  if (input !== null && typeof input === "object" && parsed !== null && typeof parsed === "object" && !Array.isArray(input)) {
    for (const k of Object.keys(input).sort()) {
      if (!Object.prototype.hasOwnProperty.call(parsed, k)) out.push(`${path}.${k}: unknown key`);
      else extraKeys((input as Record<string, unknown>)[k], (parsed as Record<string, unknown>)[k], `${path}.${k}`, out);
    }
  }
}

export function strictParse<S extends z.ZodType>(schema: S, input: unknown, path = "$"): StrictResult<z.infer<S>> {
  const r = schema.safeParse(input);
  if (!r.success) {
    return { ok: false, issues: r.error.issues.map((i) => `${[path, ...i.path.map(String)].join(".")}: ${i.message}`).sort() };
  }
  const extras: string[] = [];
  extraKeys(input, r.data, path, extras);
  return extras.length ? { ok: false, issues: extras } : { ok: true, value: r.data };
}
