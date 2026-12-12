import { resolve } from "node:path";
import { EXECUTION_MODES } from "./eslint.js";
import { processTrust, relPath } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";

/**
 * TypeScript type-check adapter (comparison row 4): the reviewed repo's own `tsc --noEmit` on its tsconfig.
 * Unlike AWS AI-DLC's type-check sensor, a missing tsconfig or compiler is NOT_PERFORMED, never PASS.
 * `--listFiles` proves which files were compiled: bound targets the project does not compile are reported,
 * and any compiled file outside the bound subject (other than dependencies and the compiler's own libs)
 * is a scope breach. Not a substitute for C# analysis (Stage 5) or runtime validation.
 */

export const TSC_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: "cdas.node.tsc",
  version: "1",
  kind: "deterministic",
  description: "Type-check the bound TypeScript files with the reviewed repo's own compiler and tsconfig.json.",
  rule_ids: ["CDAS-NODE-TYPES-001"],
  evidence_kind: "static",
  tool: { package: "typescript", bin: "tsc" },
  applies_to: { include: ["**/*.ts", "**/*.mts", "**/*.cts", "**/*.tsx"], exclude: [] },
  config: { any_of: ["tsconfig.json"] },
  allowed_modes: [...EXECUTION_MODES],
  required: true,
  timeout_ms: 600_000,
  max_output_bytes: 64 * 1024 * 1024,
  fail_on: "warning",
};

const DIAG = /^(.+)\((\d+),(\d+)\): (error|warning|message) (TS\d+): (.*)$/;
const GLOBAL = /^(error|warning|message) (TS\d+): (.*)$/;
const ABSOLUTE = /^(?:[A-Za-z]:[\\/]|\/)/;

interface Diag { path: string | null; line: number | null; column: number | null; severity: string; code: string; message: string }

export const tscAdapter: SensorAdapter = {
  sensor_id: TSC_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, config) => ["--noEmit", "--pretty", "false", "--listFiles", "--project", config],
  interpret(exec, input): Interpretation {
    const trust = processTrust("tsc", exec, [0, 1, 2], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const diags: Diag[] = [];
    const listed: string[] = [];
    const unrecognized: number[] = [];
    exec.stdout.split(/\r?\n/).forEach((line, i) => {
      if (line.length === 0) return;
      const d = DIAG.exec(line);
      if (d) { diags.push({ path: d[1]!, line: Number(d[2]), column: Number(d[3]), severity: d[4]!, code: d[5]!, message: d[6]! }); return; }
      const g = GLOBAL.exec(line);
      if (g) { diags.push({ path: null, line: null, column: null, severity: g[1]!, code: g[2]!, message: g[3]! }); return; }
      const last = diags[diags.length - 1];
      if (/^\s+\S/.test(line) && last !== undefined && listed.length === 0) { last.message += `\n${line.trim()}`; return; }
      if (ABSOLUTE.test(line)) { listed.push(line); return; }
      unrecognized.push(i + 1);
    });
    if (unrecognized.length)
      trust.push(`malformed tsc output: ${unrecognized.length} unrecognized line(s), first at line ${unrecognized[0]}`);

    const coverage: string[] = [];
    const observations: Observation[] = [];
    for (const d of diags) {
      if (d.path === null) { coverage.push(`tsc configuration diagnostic ${d.code}: ${d.message}`); continue; }
      const rel = relPath(input.root, resolve(input.root, d.path));
      if (rel === null) { trust.push(`tsc reported a diagnostic outside the review root: ${d.path}`); continue; }
      observations.push({ rule: d.code, severity: d.severity === "error" ? "error" : "warning", message: d.message,
        location: { path: rel, line: d.line, column: d.column } });
    }
    if ((exec.exit_code !== 0) !== (diags.length > 0))
      trust.push(`tsc exit code ${exec.exit_code ?? "null"} is inconsistent with ${diags.length} diagnostic(s)`);

    const compiled = new Set<string>();
    const outside: string[] = [];
    for (const p of listed) {
      const abs = resolve(p);
      const rel = relPath(input.root, abs);
      if (rel !== null) {
        compiled.add(rel);
        if (!rel.startsWith("node_modules/") && !input.boundFiles.has(rel)) outside.push(rel);
      } else if (relPath(input.toolRealDir, abs) === null) outside.push(p);
    }
    if (outside.length)
      trust.push(`tsc compiled ${outside.length} file(s) outside the bound subject: ${outside.sort().join(", ")}`);
    const uncompiled = input.targets.filter((t) => !compiled.has(t));
    if (uncompiled.length)
      coverage.push(`${uncompiled.length} target(s) not compiled by the project: ${uncompiled.join(", ")}`);
    return { trust, coverage, observations };
  },
};
