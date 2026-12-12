import { hashJson } from "@cdas/core";
import { DEFERRED_SENSOR_SCHEMA, DeferredSensorSchema, type DeferredSensor } from "./dotnet.js";

/**
 * Stage 6 deferred sensors for Node/JS/TS (user decision 2026-10-10: static-only CDAS-owned analysis now; third-party
 * engines are registered, never acquired and never run before the Stage 8 sandbox). Each one would execute a rule
 * engine, a plugin loaded from the reviewed repository's configuration, or a CodeQL extractor/database build over the
 * reviewed repository, which is repository-supplied code. Their SARIF output can be ingested (`ingestSarif`) once a
 * sandboxed run produces it; imported SARIF is never admissible as a PASS.
 *
 * `typescript-eslint` and `tsc` are not duplicated here: they are the Stage 3 sensors `cdas.node.eslint` and
 * `cdas.node.tsc`, which are likewise refused until Stage 8.
 */

const jsSources = { include: ["**/*.{js,jsx,mjs,cjs,ts,tsx,mts,cts}"], exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"] };
const def = (sensor_id: string, description: string, rule_ids: string[], ecosystem: DeferredSensor["ecosystem"], pkg: string | null, required: boolean): DeferredSensor =>
  DeferredSensorSchema.parse({
    schema: DEFERRED_SENSOR_SCHEMA, sensor_id, kind: "deterministic", description, rule_ids, ecosystem, package: pkg,
    version: null, acquisition: "NOT_ACQUIRED", applies_to: jsSources, requires: "STAGE_8_SANDBOX", status: "NOT_PERFORMED", required,
  });

/** Registered, deferred Node/JS/TS sensors. Order is fixed (it is part of the registry hash). */
export const DEFERRED_NODE_SENSORS: readonly DeferredSensor[] = Object.freeze([
  def("cdas.node.eslint-plugin-security", "eslint-plugin-security rules (unsafe regex, child_process, eval, non-literal fs/require, object injection) over the reviewed sources.", ["CDAS-NODE-SEC-ESLINT"], "npm", "eslint-plugin-security", false),
  def("cdas.node.njsscan", "njsscan (Semgrep-based Node.js security scanner; its own rule set).", ["CDAS-NODE-SEC-NJSSCAN"], "pypi", "njsscan", false),
  def("cdas.node.semgrep", "Semgrep with CDAS-owned or license-safe (Category A) rules only; no repository-supplied rule file is loaded.", ["CDAS-NODE-SEC-SEMGREP"], "pypi", "semgrep", false),
  def("cdas.node.codeql", "CodeQL JavaScript/TypeScript database extraction and path-query results (SARIF with codeFlows) for cross-procedural taint.", ["CDAS-NODE-SEC-CODEQL"], "codeql", "codeql/javascript-queries", false),
]);

export const deferredNodeSensorsHash = (): string => hashJson(DEFERRED_NODE_SENSORS);
