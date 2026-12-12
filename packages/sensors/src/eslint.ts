import { z } from "zod";
import { firstLine, processTrust, relPath } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { logSwallowed } from "@cdas/core";

/**
 * ESLint adapter (comparison row 3). Runs the reviewed repo's own ESLint and flat config.
 * Unlike AWS AI-DLC's linter sensor, a missing tool or config is NOT_PERFORMED, never PASS,
 * and a file ESLint did not analyze (ignored, unmatched, unparsable) is never counted as clean.
 */

export const EXECUTION_MODES = ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"] as const;

export const ESLINT_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: "cdas.node.eslint",
  version: "1",
  kind: "deterministic",
  description: "Lint every bound JS/TS file with the reviewed repo's own ESLint and flat config.",
  rule_ids: ["CDAS-NODE-LINT-001"],
  evidence_kind: "static",
  tool: { package: "eslint", bin: "eslint" },
  applies_to: { include: ["**/*.js", "**/*.mjs", "**/*.cjs", "**/*.jsx", "**/*.ts", "**/*.mts", "**/*.cts", "**/*.tsx"], exclude: [] },
  config: { any_of: ["eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts", "eslint.config.mts", "eslint.config.cts"] },
  allowed_modes: [...EXECUTION_MODES],
  required: true,
  timeout_ms: 300_000,
  max_output_bytes: 64 * 1024 * 1024,
  fail_on: "warning",
};

const Message = z.object({
  ruleId: z.string().nullable(),
  severity: z.union([z.literal(1), z.literal(2)]),
  message: z.string(),
  line: z.number().int().optional(),
  column: z.number().int().optional(),
  fatal: z.boolean().optional(),
});
const Output = z.array(z.object({
  filePath: z.string().min(1),
  messages: z.array(Message),
  suppressedMessages: z.array(Message).optional(),
  errorCount: z.number().int().nonnegative(),
  warningCount: z.number().int().nonnegative(),
  fatalErrorCount: z.number().int().nonnegative(),
}));

const pos = (n: number | undefined): number | null => (n !== undefined && n > 0 ? n : null);

export const eslintAdapter: SensorAdapter = {
  sensor_id: ESLINT_MANIFEST.sensor_id,
  batchable: true,
  // fail_on "warning" is enforced by ESLint itself (--max-warnings 0), recorded in argv, and cross-checked below.
  args: (m, config, targets) => ["--config", config, "--format", "json", ...(m.fail_on === "warning" ? ["--max-warnings", "0"] : []), "--", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("eslint", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    let json: unknown;
    try {
      json = JSON.parse(exec.stdout);
    } catch (e) { logSwallowed("eslint.interpret_failed", e, {}, "INFO");
      return { trust: [`malformed eslint output: stdout is not JSON (${Buffer.byteLength(exec.stdout)} bytes): ${firstLine(exec.stdout) || "empty"}`], coverage: [], observations: [] };
    }
    const parsed = Output.safeParse(json);
    if (!parsed.success)
      return { trust: [`malformed eslint output: ${parsed.error.issues[0]?.path.join(".") ?? ""} ${parsed.error.issues[0]?.message ?? ""}`.trim()], coverage: [], observations: [] };

    const coverage: string[] = [];
    const observations: Observation[] = [];
    const targets = new Set(input.targets);
    const seen = new Set<string>();
    let errorFiles = 0;
    let totalWarnings = 0;
    for (const r of parsed.data) {
      const rel = relPath(input.root, r.filePath);
      if (rel === null) { trust.push(`eslint reported a file outside the review root: ${r.filePath}`); continue; }
      if (seen.has(rel)) { trust.push(`eslint reported ${rel} twice`); continue; }
      seen.add(rel);
      if (!targets.has(rel)) { trust.push(`eslint reported a file that was not a target: ${rel}`); continue; }
      const errors = r.messages.filter((m) => m.severity === 2).length;
      const warnings = r.messages.length - errors;
      if (errors !== r.errorCount || warnings !== r.warningCount)
        trust.push(`eslint counts for ${rel} disagree with its messages (${r.errorCount}/${r.warningCount} vs ${errors}/${warnings})`);
      if (r.errorCount > 0) errorFiles++;
      totalWarnings += r.warningCount;
      for (const m of r.messages) {
        if (m.ruleId === null) {
          coverage.push(`${rel}: ${m.fatal ? "could not be analyzed" : "not analyzed"}: ${firstLine(m.message)}`);
          continue;
        }
        observations.push({ rule: m.ruleId, severity: m.severity === 2 ? "error" : "warning", message: m.message,
          location: { path: rel, line: pos(m.line), column: pos(m.column) } });
      }
      // Inline suppressions are recorded, never dropped.
      for (const m of r.suppressedMessages ?? [])
        observations.push({ rule: m.ruleId ?? "eslint", severity: "suppressed", message: m.message,
          location: { path: rel, line: pos(m.line), column: pos(m.column) } });
    }
    for (const t of input.targets) if (!seen.has(t)) trust.push(`eslint produced no result for target ${t}`);
    const shouldFail = errorFiles > 0 || (input.failOn === "warning" && totalWarnings > 0);
    if ((exec.exit_code === 1) !== shouldFail)
      trust.push(`eslint exit code ${exec.exit_code ?? "null"} is inconsistent with ${errorFiles} file(s) reporting errors and ${totalWarnings} warning(s) at fail_on=${input.failOn}`);
    return { trust, coverage, observations };
  },
};
