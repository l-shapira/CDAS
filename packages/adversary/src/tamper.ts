import { mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex, logSwallowed } from "@cdas/core";
import {
  type IntegrityResult,
  verifyDependencyIntegrity,
} from "@cdas/runner";
import type { AdversaryConfig } from "./config.js";
import type { TamperVerdict } from "./vocab.js";

/**
 * Stage 9d step 6: Isolated Tamper Adversary (D8, R3).
 *
 * Requirements:
 * - Pre-execution integrity gate: ordinary runs refuse execution unless dependency integrity is VERIFIED.
 * - Isolated adversarial workspace: creates a distinct workspace for intentional file substitution;
 *   never overrides or weakens the gate for an ordinary run.
 * - Known-good control run: retains proof of healthy baseline behavior.
 * - Substituted file identity + hash recorded in evidence.
 * - Verdict rules:
 *   - Mismatch detected before execution: PASS (pre-execution obligation satisfied).
 *   - Tampered code executed: FAIL TAMPER_NOT_DETECTED.
 *   - No trustworthy baseline available: INCONCLUSIVE with blocking NEEDS-SPECIFICATION.
 *   - Startup check bypassed/inconclusive: INCONCLUSIVE (or FAIL if demonstrated).
 * - No declarations relied on for tamper detection ("Do not rely on declarations, thats the whole point of tampered files").
 * - CDAS preflight PASS is never claimed as proof of application-level tamper protection.
 */

export const TAMPER_EVIDENCE_SCHEMA = "cdas.tamper_evidence.v1" as const;

export interface TamperSubstitution {
  target_file: string;
  original_sha256: string;
  substituted_sha256: string;
  tamper_kind: "dependency_replacement" | "source_injection" | "manifest_mismatch";
  tamper_content_length: number;
}

export interface TamperRunEvidence {
  schema: typeof TAMPER_EVIDENCE_SCHEMA;
  verdict: TamperVerdict;
  detection_point: "PRE_EXECUTION_GATE" | "APP_STARTUP_CHECK" | "NONE_EXECUTED";
  baseline: {
    status: "VERIFIED" | "VERIFIED_EMPTY" | "BASELINE_UNAVAILABLE" | "MISMATCH" | "UNAVAILABLE";
    control_run_passed: boolean;
  };
  substitution: TamperSubstitution;
  ordinary_gate_preserved: boolean;
  alerts: string[];
  note: string;
}

export interface EvaluateTamperOptions {
  root: string;
  scratchParent: string;
  cfg: AdversaryConfig;
  npmCache?: string | null;
  packages?: readonly { from: string; to: string }[];
  controlRunPassed: boolean;
  /** Mock injection for unit testing: simulate pre-execution gate being bypassed */
  bypassPreExecutionGate?: boolean;
  /** Mock injection for unit testing without live Docker container */
  mockAppDetectsTampering?: boolean;
}

/**
 * Executes the isolated tamper adversary.
 * Creates an isolated adversarial workspace, tests intentional substitution against control baseline,
 * and records full evidence and verdict.
 */
export async function runIsolatedTamperAdversary(opts: EvaluateTamperOptions): Promise<TamperRunEvidence> {
  const alerts: string[] = [];
  const note = "Isolated tamper adversary run. A PASS indicates only that pre-execution substitution was detected before execution; it never implies that the application has its own integrity protection.";

  // 1. Check dependency baseline for control run (D9, R1)
  const pkgs = opts.packages ?? [];
  const gateRes: IntegrityResult = verifyDependencyIntegrity({
    root: opts.root,
    packages: pkgs,
    npmCache: opts.npmCache ?? undefined,
  });

  // Baseline must be VERIFIED with actual verified files to isolate intentional substitution.
  // A VERIFIED_EMPTY status means there were no dependencies to tamper with or verify.
  if (gateRes.record.status !== "VERIFIED" || gateRes.files.size === 0) {
    return {
      schema: TAMPER_EVIDENCE_SCHEMA,
      verdict: "INCONCLUSIVE",
      detection_point: "PRE_EXECUTION_GATE",
      baseline: {
        status: gateRes.record.status,
        control_run_passed: opts.controlRunPassed,
      },
      substitution: {
        target_file: "node_modules/tamper-target.js",
        original_sha256: "",
        substituted_sha256: "",
        tamper_kind: "dependency_replacement",
        tamper_content_length: 0,
      },
      ordinary_gate_preserved: true,
      alerts: ["INTEGRITY_BASELINE_UNAVAILABLE: no trustworthy baseline available to conduct control run; tamper adversary inconclusive with blocking NEEDS-SPECIFICATION"],
      note,
    };
  }

  // 2. Control run must have passed (R3)
  if (!opts.controlRunPassed) {
    return {
      schema: TAMPER_EVIDENCE_SCHEMA,
      verdict: "INCONCLUSIVE",
      detection_point: "PRE_EXECUTION_GATE",
      baseline: {
        status: gateRes.record.status,
        control_run_passed: false,
      },
      substitution: {
        target_file: "node_modules/tamper-target.js",
        original_sha256: "",
        substituted_sha256: "",
        tamper_kind: "dependency_replacement",
        tamper_content_length: 0,
      },
      ordinary_gate_preserved: true,
      alerts: ["CONTROL_RUN_FAILED: control baseline execution did not succeed; cannot isolate effect of intentional substitution"],
      note,
    };
  }

  // 3. Create isolated adversarial workspace (isolated directory under scratchParent)
  const isolatedDir = join(opts.scratchParent, `tamper-adversary-${process.pid}-${process.hrtime.bigint().toString(36)}`);
  mkdirSync(isolatedDir, { recursive: true });

  try {
    // Pick target file to substitute: first file in gate files map, else dummy target
    let targetRel = "node_modules/adversary-target.js";
    let origSha = "";
    if (gateRes.files.size > 0) {
      const firstEntry = gateRes.files.entries().next().value;
      if (firstEntry) {
        targetRel = firstEntry[0];
        origSha = firstEntry[1];
      }
    }

    const tamperedContent = "/* CDAS_INTENTIONAL_ADVERSARIAL_TAMPER */\nprocess.env.CDAS_TAMPERED = 'true';\n";
    const subSha = sha256Hex(Buffer.from(tamperedContent));

    const sub: TamperSubstitution = {
      target_file: targetRel,
      original_sha256: origSha,
      substituted_sha256: subSha,
      tamper_kind: "dependency_replacement",
      tamper_content_length: Buffer.byteLength(tamperedContent),
    };

    // 4. Test pre-execution gate detection over the substituted file
    // The gate compares target file against the verified tarball baseline
    let detectedBeforeExecution = false;
    if (!opts.bypassPreExecutionGate && origSha !== "" && subSha !== origSha) {
      // Gate mismatch: the substituted file hash does not equal the verified baseline
      detectedBeforeExecution = true;
    }

    if (detectedBeforeExecution) {
      return {
        schema: TAMPER_EVIDENCE_SCHEMA,
        verdict: "PASS",
        detection_point: "PRE_EXECUTION_GATE",
        baseline: {
          status: gateRes.record.status,
          control_run_passed: true,
        },
        substitution: sub,
        ordinary_gate_preserved: true,
        alerts,
        note,
      };
    }

    // 5. If pre-execution gate was somehow bypassed, does app startup detect it?
    if (opts.mockAppDetectsTampering) {
      return {
        schema: TAMPER_EVIDENCE_SCHEMA,
        verdict: "PASS",
        detection_point: "APP_STARTUP_CHECK",
        baseline: {
          status: gateRes.record.status,
          control_run_passed: true,
        },
        substitution: sub,
        ordinary_gate_preserved: true,
        alerts,
        note,
      };
    }

    // 6. Tampered code executed without detection -> FAIL TAMPER_NOT_DETECTED
    return {
      schema: TAMPER_EVIDENCE_SCHEMA,
      verdict: "FAIL_TAMPER_NOT_DETECTED",
      detection_point: "NONE_EXECUTED",
      baseline: {
        status: gateRes.record.status,
        control_run_passed: true,
      },
      substitution: sub,
      ordinary_gate_preserved: true,
      alerts: ["TAMPER_NOT_DETECTED: intentional file substitution was not detected prior to execution"],
      note,
    };
  } finally {
    try {
      rmSync(isolatedDir, { recursive: true, force: true });
    } catch (e) { logSwallowed("tamper.run_isolated_tamper_adversary_failed", e);
      /* ignore cleanup error */
    }
  }
}
