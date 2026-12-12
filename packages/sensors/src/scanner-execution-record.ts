/**
 * CDAS Auditable Scanner Execution Record (cdas.scanner_execution_record.v1).
 *
 * Governed by Phase 5 of the Corrective Action Plan (failed.txt remediation).
 * Captures comprehensive execution provenance: tool identities, container containment,
 * dual-tier advisory receipts (front-line GHSA/OSV + secondary NIST), runtime stats,
 * secret redaction counters, and operator remediation guides when unperformed.
 */

import { hashJson } from "@cdas/core";
import type { OperatorRemediationGuide } from "@cdas/runner";
import type { CDAS_OUTCOME_STATUS } from "./stage11-vocab.js";

export const SCANNER_EXECUTION_RECORD_SCHEMA = "cdas.scanner_execution_record.v1" as const;

export interface AuditableScannerExecutionRecord {
  schema: typeof SCANNER_EXECUTION_RECORD_SCHEMA;
  recordId: string;
  toolId: string;
  toolName: string;
  pinnedVersion: string;
  imageDigest: string | null;
  targetRepository: string;
  targetRevision: string;
  appliedPolicyHash: string;
  advisoryReceiptHash?: string;
  databaseIdentity?: {
    dbName: string;
    versionDigest: string;
    freshnessTimestamp: string;
    isStale: boolean;
  };
  containment: {
    runner: "SANDBOX_DOCKER" | "UNSANDBOXED_REFUSED";
    containerId?: string;
    networkPolicy: "none" | "restricted" | "unauthorized";
    readOnlyRootFs: boolean;
    verifiedCleanup: boolean;
  };
  execution: {
    startedAt: string;
    completedAt: string;
    durationMs: number;
    exitCode: number;
    timedOut: boolean;
    outputValidated: boolean;
    outputSha256: string;
  };
  outcome: keyof typeof CDAS_OUTCOME_STATUS;
  reasonCode?: string;
  operatorRemediation?: OperatorRemediationGuide;
  findingsCount: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  normalizedFindingIds: string[];
  secretsRedactedCount: number;
  gateEffect: "BLOCKING" | "NON_BLOCKING" | "NEUTRAL";
  /** hashJson of every other field: a record relabelled (outcome, exit code, validation flag, ...) after creation no longer verifies. */
  recordSha256: string;
}

export function computeScannerRecordSha256(body: Omit<AuditableScannerExecutionRecord, "recordSha256">): string {
  const { targetRepository: _tr, execution, ...rest } = body;
  const { startedAt: _s, completedAt: _c, durationMs: _d, ...executionDeterministic } = execution;
  const deterministicBody = JSON.parse(JSON.stringify({
    ...rest,
    execution: executionDeterministic,
  }));
  return hashJson(deterministicBody);
}

export function createScannerExecutionRecord(
  params: Omit<AuditableScannerExecutionRecord, "schema" | "recordId" | "recordSha256">
): AuditableScannerExecutionRecord {
  const base = {
    schema: SCANNER_EXECUTION_RECORD_SCHEMA,
    ...params,
  };
  const recordId = hashJson({
    toolId: base.toolId,
    targetRev: base.targetRevision,
    appliedPolicy: base.appliedPolicyHash,
  });
  // Plain JSON first (absent optional fields dropped), so the hash is over exactly what a reader of the record sees.
  const body = JSON.parse(JSON.stringify({ ...base, recordId })) as Omit<AuditableScannerExecutionRecord, "recordSha256">;
  return { ...body, recordSha256: computeScannerRecordSha256(body) };
}

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * Problems that make a record unusable as evidence; empty when none. Any record: its hash must still match. A completed record
 * (PASS/FINDINGS) must also show sandboxed, network-less execution with verified cleanup, no timeout, validated output with a SHA-256,
 * and an exit code the tool's completion contract accepts (`completedExitCodes`; without one, PASS needs exit 0 and FINDINGS a non-negative code).
 */
export function scannerExecutionRecordProblems(r: AuditableScannerExecutionRecord, completedExitCodes?: readonly number[]): string[] {
  const p: string[] = [];
  const { recordSha256, ...body } = r as Partial<AuditableScannerExecutionRecord>;
  if (typeof recordSha256 !== "string" || !body.execution || recordSha256 !== computeScannerRecordSha256(JSON.parse(JSON.stringify(body)))) p.push("record hash does not match its content (altered after creation, or not created by createScannerExecutionRecord)");
  if (r.outcome !== "PASS" && r.outcome !== "FINDINGS") return p;
  const x = r.execution;
  if (!x.outputValidated) p.push(`${r.outcome} without validated output`);
  if (x.timedOut) p.push(`${r.outcome} although the run timed out`);
  if (!HEX64.test(x.outputSha256)) p.push(`${r.outcome} without an output SHA-256`);
  if (completedExitCodes !== undefined ? !completedExitCodes.includes(x.exitCode) : r.outcome === "PASS" ? x.exitCode !== 0 : x.exitCode < 0)
    p.push(`${r.outcome} with exit code ${x.exitCode}${completedExitCodes !== undefined ? ` (completed exits: ${completedExitCodes.join(", ")})` : ""}`);
  if (r.containment.runner !== "SANDBOX_DOCKER" || r.containment.networkPolicy !== "none") p.push(`${r.outcome} outside the network-less sandbox`);
  if (!r.containment.verifiedCleanup) p.push(`${r.outcome} without verified container cleanup`);
  return p;
}
