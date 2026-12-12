import { existsSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { probeSandbox, runInSandbox, type SandboxConfig } from "@cdas/runner";
import { assertSourceDigestUnchanged } from "@cdas/store";
import { logSwallowed, readJsonBounded } from "@cdas/core";

/**
 * Stage 12 PoC Schema & Execution Engine (Stage 12, §7.1, §7.3, §8, §20, §25, §26).
 * Schema: cdas.poc.v1
 * Execution Receipt: cdas.poc_execution_receipt.v1
 */

export const POC_SCHEMA = "cdas.poc.v1";
export const POC_EXECUTION_RECEIPT_SCHEMA = "cdas.poc_execution_receipt.v1";

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);

export const PocSourceBindingSchema = z.strictObject({
  mode: z.enum(["GIT", "LOCAL_SNAPSHOT"]),
  sourceDigest: Sha256,
  baseIdentity: z.string().nullable().optional(),
  headIdentity: z.string().nullable().optional(),
});
export type PocSourceBinding = z.infer<typeof PocSourceBindingSchema>;

export const PreconditionSchema = z.strictObject({
  preconditionId: z.string().min(1),
  description: z.string().min(1),
  required: z.boolean().optional(),
});

export const ScopeSchema = z.strictObject({
  authorizationId: z.string().min(1),
  targetIds: z.array(z.string().min(1)).min(1),
}).refine((val) => new Set(val.targetIds).size === val.targetIds.length, {
  message: "targetIds must contain unique values",
});

export const StepSchema = z.strictObject({
  stepId: z.string().min(1),
  adapterId: z.string().min(1),
  inputs: z.record(z.string(), z.unknown()),
});

export const OracleSchema = z.strictObject({
  oracleId: z.string().min(1),
  expectedOutcome: z.string().min(1),
  failureOutcome: z.string().min(1),
  evidenceRequirements: z.array(z.string().min(1)).min(1),
});

export const LimitsSchema = z.strictObject({
  timeoutSeconds: z.number().int().min(1).max(30),
  maxSteps: z.number().int().min(1).max(50),
  maxOutputBytes: z.number().int().min(1).max(1048576),
});

export const CleanupStepSchema = z.strictObject({
  cleanupId: z.string().min(1),
  adapterId: z.string().min(1),
  inputs: z.record(z.string(), z.unknown()),
});

export const CleanupPolicySchema = z.strictObject({
  allowNoCleanup: z.boolean(),
  reason: z.string().min(10).max(500),
});

export const PocSchema = z.strictObject({
  schemaVersion: z.literal(POC_SCHEMA),
  pocId: z.string().min(1).max(200),
  findingId: z.string().min(1).max(200),
  sourceBinding: PocSourceBindingSchema,
  hypothesis: z.string().min(1).max(4000),
  preconditions: z.array(PreconditionSchema),
  scope: ScopeSchema,
  steps: z.array(StepSchema).min(1).max(50),
  oracle: OracleSchema,
  limits: LimitsSchema,
  cleanup: z.array(CleanupStepSchema),
  cleanupPolicy: CleanupPolicySchema.optional(),
  requiredEvidence: z.array(z.string().min(1)).min(1),
}).refine((val) => new Set(val.requiredEvidence).size === val.requiredEvidence.length, {
  message: "requiredEvidence must contain unique values",
});
export type Poc = z.infer<typeof PocSchema>;

export type AdapterFn = (inputs: Record<string, unknown>, context: ExecutionContext) => Promise<StepExecutionResult>;

export interface ActiveProcessHandle {
  pid?: number | undefined;
  kill: (signal?: NodeJS.Signals) => void;
  killed?: boolean | undefined;
}

export interface SandboxLifecycle {
  locked: boolean;
  lockReason: string | null;
  cleanupConfirmed: boolean;
  processTerminated: boolean;
}

export interface ExecutionContext {
  root: string;
  sourceDigest: string;
  sandboxConfig?: SandboxConfig | null;
  containmentVerified: boolean;
  limits: z.infer<typeof LimitsSchema>;
  currentStepIndex: number;
  signal?: AbortSignal | undefined;
  sandboxLocked?: boolean | undefined;
  registerProcess?: (handle: ActiveProcessHandle) => void;
}

export interface StepExecutionResult {
  ok: boolean;
  output: string;
  outputBytes: number;
  truncated: boolean;
  stateObservation?: Record<string, unknown> | null;
  error?: string | null;
}

export type OracleFn = (expected: string, failure: string, steps: StepExecutionResult[], context: ExecutionContext) => Promise<{
  pass: boolean;
  outcome: string;
  evidence: Record<string, unknown>;
  reasons: string[];
}>;

export async function withHardDeadline<T>(
  fn: () => Promise<T>,
  timeoutMs: number,
  controller: AbortController,
  errorMsg: string,
  onTimeout?: () => void | Promise<void>,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(async () => {
      controller.abort(new Error(errorMsg));
      if (onTimeout) {
        try {
          await onTimeout();
        } catch (e) { logSwallowed("poc.with_hard_deadline_failed", e);
          // Process kill / cleanup handler error handled fail-closed
        }
      }
      reject(new Error(errorMsg));
    }, timeoutMs);
  });

  try {
    return await Promise.race([fn(), timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// Built-in Adapters Registry
export const ADAPTER_REGISTRY = new Map<string, AdapterFn>();
export const ORACLE_REGISTRY = new Map<string, OracleFn>();

ADAPTER_REGISTRY.set("registered-fixture-adapter", async (inputs, ctx) => {
  if (ctx.signal?.aborted) {
    return { ok: false, output: "", outputBytes: 0, truncated: false, error: "ABORTED: Signal cancelled" };
  }
  const fixtureCase = String(inputs.fixtureCase ?? "default");
  if (fixtureCase === "fail-adapter") {
    return { ok: false, output: "simulated adapter failure", outputBytes: 25, truncated: false, error: "SIMULATED_FAILURE" };
  }
  if (fixtureCase === "hang-forever") {
    await new Promise((resolve) => setTimeout(resolve, 60_000));
    return { ok: true, output: "hang resolved", outputBytes: 13, truncated: false };
  }
  if (fixtureCase === "large-output") {
    const huge = "A".repeat(ctx.limits.maxOutputBytes + 100);
    const capped = huge.slice(0, ctx.limits.maxOutputBytes);
    return { ok: true, output: capped, outputBytes: Buffer.byteLength(huge, "utf-8"), truncated: true, stateObservation: { length: huge.length } };
  }
  const outText = `Fixture executed case: ${fixtureCase}`;
  const vulnerableState = inputs.vulnerableState === true || fixtureCase === "test-run" || fixtureCase === "vulnerable";
  return {
    ok: true,
    output: outText,
    outputBytes: Buffer.byteLength(outText, "utf-8"),
    truncated: false,
    stateObservation: { fixtureCase, transition: "SUCCESS", vulnerableState },
  };
});

ADAPTER_REGISTRY.set("runner-command-adapter", async (inputs, ctx) => {
  if (!ctx.containmentVerified || !ctx.sandboxConfig) {
    return {
      ok: false,
      output: "",
      outputBytes: 0,
      truncated: false,
      error: "CONTAINMENT_UNAVAILABLE: Cannot execute untrusted command without verified sandbox",
    };
  }
  if (ctx.signal?.aborted) {
    return {
      ok: false,
      output: "",
      outputBytes: 0,
      truncated: false,
      error: "ABORTED: Execution cancelled by deadline signal",
    };
  }
  const argv = Array.isArray(inputs.argv) ? inputs.argv.map(String) : ["node", "-e", "process.exit(0)"];
  const res = await runInSandbox({
    config: ctx.sandboxConfig,
    workspaceDir: ctx.root,
    workspaceManifestSha256: ctx.sourceDigest,
    argv,
    env: (inputs.env as Record<string, string>) ?? {},
    timeoutMs: ctx.limits.timeoutSeconds * 1000,
    maxOutputBytes: ctx.limits.maxOutputBytes,
  });

  const outBytes = Buffer.byteLength(res.stdout, "utf-8") + Buffer.byteLength(res.stderr ?? "", "utf-8");

  return {
    ok: res.outcome === "EXITED" && res.exit_code === 0,
    output: res.stdout + (res.stderr ? `\nSTDERR:\n${res.stderr}` : ""),
    outputBytes: outBytes,
    truncated: res.outcome === "OUTPUT_LIMIT",
    stateObservation: { outcome: res.outcome, exit_code: res.exit_code, signal: res.exit_signal_hint },
    error: res.outcome !== "EXITED" ? res.outcome : res.exit_code !== 0 ? `NONZERO_EXIT: ${res.exit_code}` : null,
  };
});

// Built-in Oracles Registry
ORACLE_REGISTRY.set("registered-fixture-oracle", async (expected, failure, steps) => {
  const allOk = steps.every((s) => s.ok);
  if (!allOk) {
    return {
      pass: false,
      outcome: failure,
      evidence: { stepsSummary: steps.map((s) => ({ ok: s.ok, error: s.error })) },
      reasons: ["One or more steps failed"],
    };
  }
  return {
    pass: true,
    outcome: expected,
    evidence: { stepsSummary: steps.map((s) => ({ ok: s.ok, state: s.stateObservation })) },
    reasons: [],
  };
});

ORACLE_REGISTRY.set("status-and-state-oracle", async (expected, failure, steps) => {
  const last = steps[steps.length - 1];
  if (!last || !last.ok) {
    return { pass: false, outcome: failure, evidence: { lastStep: last }, reasons: ["Last step failed or missing"] };
  }
  const obs = (last.stateObservation ?? {}) as Record<string, unknown>;
  // Status code / exit code alone is NEVER proof. Require verified vulnerable state manifestation
  const vulnerableConditionReached =
    obs.vulnerableState === true ||
    obs.securityViolationDetected === true ||
    (typeof obs.effect === "string" &&
      ["STATE_CORRUPTION", "UNAUTHORIZED_ACCESS", "SENTINEL_DISCLOSED", "PRIVILEGE_ESCALATION", "CRASH_TRIGGERED"].includes(
        obs.effect,
      ));

  if (!vulnerableConditionReached) {
    return {
      pass: false,
      outcome: failure,
      evidence: { observation: obs },
      reasons: [
        "State observation did not confirm vulnerable security condition or exploit manifestation (exit code alone is insufficient)",
      ],
    };
  }
  return { pass: true, outcome: expected, evidence: { observation: obs }, reasons: [] };
});

export interface PocExecutionReceipt {
  schemaVersion: typeof POC_EXECUTION_RECEIPT_SCHEMA;
  receiptId: string;
  pocId: string;
  findingId: string;
  sourceBinding: PocSourceBinding;
  containmentVerified: boolean;
  replayCount: number;
  stepResults: { stepId: string; ok: boolean; output: string; truncated: boolean; error: string | null }[];
  oracleEvaluation: { oracleId: string; pass: boolean; outcome: string; evidence: Record<string, unknown>; reasons: string[] };
  cleanupResult: { cleanupId: string; ok: boolean; error: string | null }[];
  cleanup_status: "SUCCESS" | "FAILED" | "NOT_PERFORMED";
  e5Awarded: boolean;
  status: "PASS" | "FAIL" | "CONTAINMENT_UNAVAILABLE" | "INCONCLUSIVE" | "TIMEOUT" | "LIMIT_EXCEEDED" | "UNSUPPORTED_ADAPTER" | "UNSUPPORTED_ORACLE";
  reasons: string[];
}

export interface RunPocOptions {
  root: string;
  currentSourceDigest: string;
  sandboxConfigFile?: string | null | undefined;
  skipProbeForTests?: boolean | undefined;
  skipSourceCheckForTests?: boolean | undefined;
  allowFixtureE5ForTests?: boolean | undefined;
  cleanupTimeoutMs?: number | undefined;
}

let pocReceiptCounter = 0;
function nextPocReceiptId(): string {
  return `poc-receipt-${++pocReceiptCounter}`;
}

/**
 * Validates and runs a PoC in Stage 12, enforcing positive containment, runtime limits,
 * cleanup visibility, and 2-pass replay verification for E5 evidence.
 */
export async function executePoc(pocInput: unknown, opts: RunPocOptions): Promise<PocExecutionReceipt> {
  const parsedPoc = PocSchema.parse(pocInput);
  const receiptId = nextPocReceiptId();

  // 1. Source binding match check
  if (parsedPoc.sourceBinding.sourceDigest !== opts.currentSourceDigest) {
    return {
      schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
      receiptId,
      pocId: parsedPoc.pocId,
      findingId: parsedPoc.findingId,
      sourceBinding: parsedPoc.sourceBinding,
      containmentVerified: false,
      replayCount: 0,
      stepResults: [],
      oracleEvaluation: { oracleId: parsedPoc.oracle.oracleId, pass: false, outcome: parsedPoc.oracle.failureOutcome, evidence: {}, reasons: ["SOURCE_DIGEST_MISMATCH"] },
      cleanupResult: [],
      cleanup_status: "NOT_PERFORMED",
      e5Awarded: false,
      status: "INCONCLUSIVE",
      reasons: [`SOURCE_DIGEST_MISMATCH: PoC sourceDigest '${parsedPoc.sourceBinding.sourceDigest}' does not match current source '${opts.currentSourceDigest}'`],
    };
  }

  // 2. Validate adapters & oracles existence
  for (const s of parsedPoc.steps) {
    if (!ADAPTER_REGISTRY.has(s.adapterId)) {
      return {
        schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
        receiptId,
        pocId: parsedPoc.pocId,
        findingId: parsedPoc.findingId,
        sourceBinding: parsedPoc.sourceBinding,
        containmentVerified: false,
        replayCount: 0,
        stepResults: [],
        oracleEvaluation: { oracleId: parsedPoc.oracle.oracleId, pass: false, outcome: parsedPoc.oracle.failureOutcome, evidence: {}, reasons: [`Unknown adapter '${s.adapterId}'`] },
        cleanupResult: [],
        cleanup_status: "NOT_PERFORMED",
        e5Awarded: false,
        status: "UNSUPPORTED_ADAPTER",
        reasons: [`UNSUPPORTED_ADAPTER: '${s.adapterId}' is not registered`],
      };
    }
  }

  if (!ORACLE_REGISTRY.has(parsedPoc.oracle.oracleId)) {
    return {
      schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
      receiptId,
      pocId: parsedPoc.pocId,
      findingId: parsedPoc.findingId,
      sourceBinding: parsedPoc.sourceBinding,
      containmentVerified: false,
      replayCount: 0,
      stepResults: [],
      oracleEvaluation: { oracleId: parsedPoc.oracle.oracleId, pass: false, outcome: parsedPoc.oracle.failureOutcome, evidence: {}, reasons: [`Unknown oracle '${parsedPoc.oracle.oracleId}'`] },
      cleanupResult: [],
      cleanup_status: "NOT_PERFORMED",
      e5Awarded: false,
      status: "UNSUPPORTED_ORACLE",
      reasons: [`UNSUPPORTED_ORACLE: '${parsedPoc.oracle.oracleId}' is not registered`],
    };
  }

  // 3. Pre-execution Source Digest Verification
  if (!opts.skipSourceCheckForTests) {
    try {
      assertSourceDigestUnchanged(opts.root, opts.currentSourceDigest);
    } catch (e) { logSwallowed("poc.execute_poc_failed", e);
      return {
        schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
        receiptId,
        pocId: parsedPoc.pocId,
        findingId: parsedPoc.findingId,
        sourceBinding: parsedPoc.sourceBinding,
        containmentVerified: false,
        replayCount: 0,
        stepResults: [],
        oracleEvaluation: { oracleId: parsedPoc.oracle.oracleId, pass: false, outcome: parsedPoc.oracle.failureOutcome, evidence: {}, reasons: ["SNAPSHOT_MUTATION_DETECTED"] },
        cleanupResult: [],
        cleanup_status: "NOT_PERFORMED",
        e5Awarded: false,
        status: "INCONCLUSIVE",
        reasons: [`SNAPSHOT_MUTATION_DETECTED: ${(e as Error).message}`],
      };
    }
  }

  // 4. Containment Verification
  const needsHostExecution = parsedPoc.steps.some((s) => s.adapterId === "runner-command-adapter" || s.adapterId === "adversary-http-adapter");
  let containmentVerified = opts.skipProbeForTests === true;
  let sandboxConfig: SandboxConfig | null = null;

  if (opts.skipProbeForTests) {
    containmentVerified = true;
  } else {
    const sandboxPath = opts.sandboxConfigFile ?? join(opts.root, ".cdas", "sandbox.json");
    if (existsSync(sandboxPath)) {
      try {
        sandboxConfig = readJsonBounded(sandboxPath) as SandboxConfig;
        const probe = await probeSandbox(sandboxConfig);
        containmentVerified = probe.available;
      } catch (e) { logSwallowed("poc.execute_poc_failed_2", e, {}, "INFO");
        containmentVerified = false;
      }
    }
  }

  if (needsHostExecution && !containmentVerified) {
    return {
      schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
      receiptId,
      pocId: parsedPoc.pocId,
      findingId: parsedPoc.findingId,
      sourceBinding: parsedPoc.sourceBinding,
      containmentVerified: false,
      replayCount: 0,
      stepResults: [],
      oracleEvaluation: { oracleId: parsedPoc.oracle.oracleId, pass: false, outcome: parsedPoc.oracle.failureOutcome, evidence: {}, reasons: ["CONTAINMENT_UNAVAILABLE"] },
      cleanupResult: [],
      cleanup_status: "NOT_PERFORMED",
      e5Awarded: false,
      status: "CONTAINMENT_UNAVAILABLE",
      reasons: ["CONTAINMENT_UNAVAILABLE: Sandbox probe failed or config missing; untrusted code execution refused"],
    };
  }

  // 5. Two Independent Replay Runs (Required for E5 Proof)
  function returnReceipt(r: PocExecutionReceipt): PocExecutionReceipt {
    return r;
  }

  const sandboxLifecycle: SandboxLifecycle = {
    locked: false,
    lockReason: null,
    cleanupConfirmed: true,
    processTerminated: true,
  };

  async function runSingleReplay(): Promise<{
    stepResults: { stepId: string; ok: boolean; output: string; truncated: boolean; error: string | null }[];
    oracleEval: { oracleId: string; pass: boolean; outcome: string; evidence: Record<string, unknown>; reasons: string[] };
    cleanupResults: { cleanupId: string; ok: boolean; error: string | null }[];
    cleanupStatus: "SUCCESS" | "FAILED" | "NOT_PERFORMED";
    timedOut: boolean;
    limitExceeded: boolean;
  }> {
    if (sandboxLifecycle.locked && !sandboxLifecycle.cleanupConfirmed) {
      throw new Error(`SANDBOX_REUSE_BLOCKED: Sandbox cannot be reused before process termination and cleanup are confirmed (${sandboxLifecycle.lockReason})`);
    }

    const rawStepResults: StepExecutionResult[] = [];
    const formattedStepResults: { stepId: string; ok: boolean; output: string; truncated: boolean; error: string | null }[] = [];
    let timedOut = false;
    let limitExceeded = false;

    const startTime = process.hrtime.bigint();
    const timeoutNanos = BigInt(parsedPoc.limits.timeoutSeconds) * 1_000_000_000n;

    for (let i = 0; i < parsedPoc.steps.length; i++) {
      const elapsedNanos = process.hrtime.bigint() - startTime;
      if (elapsedNanos > timeoutNanos) {
        timedOut = true;
        break;
      }
      if (i >= parsedPoc.limits.maxSteps) {
        limitExceeded = true;
        break;
      }

      const s = parsedPoc.steps[i]!;
      const adapter = ADAPTER_REGISTRY.get(s.adapterId)!;
      const remainingMs = Math.max(100, Number((timeoutNanos - elapsedNanos) / 1_000_000n));
      const stepController = new AbortController();
      const procRef: { handle: ActiveProcessHandle | null } = { handle: null };

      const ctx: ExecutionContext = {
        root: opts.root,
        sourceDigest: opts.currentSourceDigest,
        sandboxConfig,
        containmentVerified,
        limits: parsedPoc.limits,
        currentStepIndex: i,
        signal: stepController.signal,
        registerProcess: (h) => {
          procRef.handle = h;
          sandboxLifecycle.processTerminated = false;
        },
      };

      try {
        const res = await withHardDeadline(
          () => adapter(s.inputs, ctx),
          remainingMs,
          stepController,
          `Step '${s.stepId}' exceeded execution deadline`,
          () => {
            if (procRef.handle && !procRef.handle.killed) {
              try {
                procRef.handle.kill("SIGKILL");
                procRef.handle.killed = true;
              } catch (e) { logSwallowed("poc.run_single_replay_failed", e);
                // already gone
              }
            }
            sandboxLifecycle.processTerminated = true;
            sandboxLifecycle.locked = true;
            sandboxLifecycle.cleanupConfirmed = false;
            sandboxLifecycle.lockReason = "PROCESS_TIMEOUT_TERMINATED";
          },
        );
        rawStepResults.push(res);
        formattedStepResults.push({
          stepId: s.stepId,
          ok: res.ok,
          output: res.output.slice(0, 1000),
          truncated: res.truncated,
          error: res.error ?? null,
        });
      } catch (err) { logSwallowed("poc.run_single_replay_failed_2", err);
        stepController.abort();
        if (procRef.handle && !procRef.handle.killed) {
          try {
            procRef.handle.kill("SIGKILL");
            procRef.handle.killed = true;
          } catch (e) { logSwallowed("poc.run_single_replay_failed_3", e);
            // already gone
          }
        }
        sandboxLifecycle.processTerminated = true;
        const msg = (err as Error).message;
        if (msg.includes("exceeded execution deadline")) {
          timedOut = true;
          sandboxLifecycle.locked = true;
          sandboxLifecycle.cleanupConfirmed = false;
          sandboxLifecycle.lockReason = "PROCESS_TIMEOUT_TERMINATED";
        }
        rawStepResults.push({ ok: false, output: "", outputBytes: 0, truncated: false, error: msg });
        formattedStepResults.push({ stepId: s.stepId, ok: false, output: "", truncated: false, error: msg });
        break;
      }
    }

    const oracle = ORACLE_REGISTRY.get(parsedPoc.oracle.oracleId)!;
    const ctx: ExecutionContext = {
      root: opts.root,
      sourceDigest: opts.currentSourceDigest,
      sandboxConfig,
      containmentVerified,
      limits: parsedPoc.limits,
      currentStepIndex: parsedPoc.steps.length,
    };
    const oracleResult = await oracle(parsedPoc.oracle.expectedOutcome, parsedPoc.oracle.failureOutcome, rawStepResults, ctx);

    // Cleanup execution under separate 5-second deadline per cleanup task
    const cleanupResults: { cleanupId: string; ok: boolean; error: string | null }[] = [];
    let anyCleanupFailed = false;

    for (const c of parsedPoc.cleanup) {
      const adapter = ADAPTER_REGISTRY.get(c.adapterId);
      if (!adapter) {
        cleanupResults.push({ cleanupId: c.cleanupId, ok: false, error: `Unregistered cleanup adapter ${c.adapterId}` });
        anyCleanupFailed = true;
        continue;
      }
      const cleanupController = new AbortController();
      const cleanupCtx: ExecutionContext = {
        root: opts.root,
        sourceDigest: opts.currentSourceDigest,
        sandboxConfig,
        containmentVerified,
        limits: parsedPoc.limits,
        currentStepIndex: parsedPoc.steps.length,
        signal: cleanupController.signal,
      };

      const deadlineMs = opts.cleanupTimeoutMs ?? 5000;
      try {
        const cr = await withHardDeadline(
          () => adapter(c.inputs, cleanupCtx),
          deadlineMs,
          cleanupController,
          `Cleanup '${c.cleanupId}' exceeded ${deadlineMs}ms deadline`,
        );
        cleanupResults.push({ cleanupId: c.cleanupId, ok: cr.ok, error: cr.error ?? null });
        if (!cr.ok) anyCleanupFailed = true;
      } catch (e) { logSwallowed("poc.msg_failed", e);
        cleanupController.abort();
        cleanupResults.push({ cleanupId: c.cleanupId, ok: false, error: (e as Error).message });
        anyCleanupFailed = true;
      }
    }

    const cleanupStatus = parsedPoc.cleanup.length === 0 ? "NOT_PERFORMED" : anyCleanupFailed ? "FAILED" : "SUCCESS";
    const cleanupOk =
      parsedPoc.cleanup.length > 0
        ? cleanupStatus === "SUCCESS"
        : parsedPoc.cleanupPolicy?.allowNoCleanup === true && (parsedPoc.cleanupPolicy.reason.length ?? 0) >= 10;

    if (cleanupOk) {
      sandboxLifecycle.cleanupConfirmed = true;
      sandboxLifecycle.locked = false;
      sandboxLifecycle.lockReason = null;
    } else {
      sandboxLifecycle.cleanupConfirmed = false;
      sandboxLifecycle.locked = true;
      if (!sandboxLifecycle.lockReason) {
        sandboxLifecycle.lockReason = cleanupStatus === "FAILED" ? "Cleanup FAILED" : "Cleanup UNJUSTIFIED";
      }
    }

    return {
      stepResults: formattedStepResults,
      oracleEval: {
        oracleId: parsedPoc.oracle.oracleId,
        pass: oracleResult.pass,
        outcome: oracleResult.outcome,
        evidence: oracleResult.evidence,
        reasons: oracleResult.reasons,
      },
      cleanupResults,
      cleanupStatus,
      timedOut,
      limitExceeded,
    };
  }

  // Replay 1
  const run1 = await runSingleReplay();
  if (run1.timedOut) {
    return returnReceipt({
      schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
      receiptId,
      pocId: parsedPoc.pocId,
      findingId: parsedPoc.findingId,
      sourceBinding: parsedPoc.sourceBinding,
      containmentVerified,
      replayCount: 1,
      stepResults: run1.stepResults,
      oracleEvaluation: run1.oracleEval,
      cleanupResult: run1.cleanupResults,
      cleanup_status: run1.cleanupStatus,
      e5Awarded: false,
      status: "TIMEOUT",
      reasons: ["PoC execution timed out during first replay"],
    });
  }

  if (run1.limitExceeded) {
    return returnReceipt({
      schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
      receiptId,
      pocId: parsedPoc.pocId,
      findingId: parsedPoc.findingId,
      sourceBinding: parsedPoc.sourceBinding,
      containmentVerified,
      replayCount: 1,
      stepResults: run1.stepResults,
      oracleEvaluation: run1.oracleEval,
      cleanupResult: run1.cleanupResults,
      cleanup_status: run1.cleanupStatus,
      e5Awarded: false,
      status: "LIMIT_EXCEEDED",
      reasons: ["Step count limit exceeded during first replay"],
    });
  }

  // Intermediate Source Mutation Check
  if (!opts.skipSourceCheckForTests) {
    try {
      assertSourceDigestUnchanged(opts.root, opts.currentSourceDigest);
    } catch (e) { logSwallowed("poc.msg_failed_2", e);
      return returnReceipt({
        schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
        receiptId,
        pocId: parsedPoc.pocId,
        findingId: parsedPoc.findingId,
        sourceBinding: parsedPoc.sourceBinding,
        containmentVerified,
        replayCount: 1,
        stepResults: run1.stepResults,
        oracleEvaluation: run1.oracleEval,
        cleanupResult: run1.cleanupResults,
        cleanup_status: run1.cleanupStatus,
        e5Awarded: false,
        status: "INCONCLUSIVE",
        reasons: [`SNAPSHOT_MUTATION_DETECTED: ${(e as Error).message}`],
      });
    }
  }

  // Replay 2 (Blocked if sandbox is locked or cleanup is unconfirmed)
  if (sandboxLifecycle.locked || !sandboxLifecycle.cleanupConfirmed) {
    const reasons: string[] = [
      `SANDBOX_REUSE_BLOCKED: Sandbox cannot be reused before process termination and cleanup are confirmed (${sandboxLifecycle.lockReason ?? "CLEANUP_UNCONFIRMED"})`,
    ];
    if (run1.cleanupStatus === "FAILED") {
      reasons.push("CLEANUP_FAILED: One or more declared cleanup operations failed");
    } else if (parsedPoc.cleanup.length === 0 && !(parsedPoc.cleanupPolicy?.allowNoCleanup === true && (parsedPoc.cleanupPolicy.reason.length ?? 0) >= 10)) {
      reasons.push("CLEANUP_UNJUSTIFIED: Zero cleanup tasks declared without an explicit, validated cleanupPolicy");
    }
    return returnReceipt({
      schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
      receiptId,
      pocId: parsedPoc.pocId,
      findingId: parsedPoc.findingId,
      sourceBinding: parsedPoc.sourceBinding,
      containmentVerified,
      replayCount: 1,
      stepResults: run1.stepResults,
      oracleEvaluation: run1.oracleEval,
      cleanupResult: run1.cleanupResults,
      cleanup_status: run1.cleanupStatus,
      e5Awarded: false,
      status: "FAIL",
      reasons,
    });
  }

  const run2 = await runSingleReplay();
  if (run2.timedOut) {
    return returnReceipt({
      schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
      receiptId,
      pocId: parsedPoc.pocId,
      findingId: parsedPoc.findingId,
      sourceBinding: parsedPoc.sourceBinding,
      containmentVerified,
      replayCount: 2,
      stepResults: run2.stepResults,
      oracleEvaluation: run2.oracleEval,
      cleanupResult: run2.cleanupResults,
      cleanup_status: run2.cleanupStatus,
      e5Awarded: false,
      status: "TIMEOUT",
      reasons: ["PoC execution timed out during second replay"],
    });
  }

  if (run2.limitExceeded) {
    return returnReceipt({
      schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
      receiptId,
      pocId: parsedPoc.pocId,
      findingId: parsedPoc.findingId,
      sourceBinding: parsedPoc.sourceBinding,
      containmentVerified,
      replayCount: 2,
      stepResults: run2.stepResults,
      oracleEvaluation: run2.oracleEval,
      cleanupResult: run2.cleanupResults,
      cleanup_status: run2.cleanupStatus,
      e5Awarded: false,
      status: "LIMIT_EXCEEDED",
      reasons: ["Step count limit exceeded during second replay"],
    });
  }

  // Post-execution Source Mutation Check
  if (!opts.skipSourceCheckForTests) {
    try {
      assertSourceDigestUnchanged(opts.root, opts.currentSourceDigest);
    } catch (e) { logSwallowed("poc.msg_failed_3", e);
      return returnReceipt({
        schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
        receiptId,
        pocId: parsedPoc.pocId,
        findingId: parsedPoc.findingId,
        sourceBinding: parsedPoc.sourceBinding,
        containmentVerified,
        replayCount: 2,
        stepResults: run2.stepResults,
        oracleEvaluation: run2.oracleEval,
        cleanupResult: run2.cleanupResults,
        cleanup_status: run2.cleanupStatus,
        e5Awarded: false,
        status: "INCONCLUSIVE",
        reasons: [`SNAPSHOT_MUTATION_DETECTED: ${(e as Error).message}`],
      });
    }
  }

  // Compare Replay 1 & 2 for Deterministic E5 Proof
  const usesFixtureAdapter =
    !opts.allowFixtureE5ForTests &&
    (parsedPoc.steps.some((s) => s.adapterId === "registered-fixture-adapter") ||
      parsedPoc.cleanup.some((c) => c.adapterId === "registered-fixture-adapter"));

  const replaysMatch =
    run1.oracleEval.pass &&
    run2.oracleEval.pass &&
    run1.oracleEval.outcome === run2.oracleEval.outcome;

  const inLimits = !run1.timedOut && !run1.limitExceeded && !run2.timedOut && !run2.limitExceeded;
  const noTruncation = !run1.stepResults.some((s) => s.truncated) && !run2.stepResults.some((s) => s.truncated);

  const cleanupOk =
    parsedPoc.cleanup.length > 0
      ? run1.cleanupStatus === "SUCCESS" && run2.cleanupStatus === "SUCCESS"
      : parsedPoc.cleanupPolicy?.allowNoCleanup === true && (parsedPoc.cleanupPolicy.reason.length ?? 0) >= 10;

  const e5Awarded = replaysMatch && containmentVerified && inLimits && noTruncation && cleanupOk && !usesFixtureAdapter;

  const reasons: string[] = [];
  if (run1.cleanupStatus === "FAILED" || run2.cleanupStatus === "FAILED") {
    reasons.push("CLEANUP_FAILED: One or more declared cleanup operations failed");
  } else if (!cleanupOk && parsedPoc.cleanup.length === 0) {
    reasons.push("CLEANUP_UNJUSTIFIED: Zero cleanup tasks declared without an explicit, validated cleanupPolicy");
  }

  if (usesFixtureAdapter) {
    reasons.push("FIXTURE_E5_DISALLOWED: Synthetic fixture adapters cannot satisfy production E5 evidence standards");
  }
  if (!replaysMatch) {
    reasons.push("REPLAY_DISCREPANCY: Independent replays yielded differing oracle evaluations");
  }

  let finalStatus: "PASS" | "FAIL" | "CONTAINMENT_UNAVAILABLE" | "INCONCLUSIVE" | "TIMEOUT" | "LIMIT_EXCEEDED" | "UNSUPPORTED_ADAPTER" | "UNSUPPORTED_ORACLE";
  if (run1.cleanupStatus === "FAILED" || run2.cleanupStatus === "FAILED" || !cleanupOk) {
    finalStatus = "FAIL";
  } else if (!replaysMatch) {
    finalStatus = !run1.oracleEval.pass && !run2.oracleEval.pass ? "FAIL" : "INCONCLUSIVE";
  } else if (!run1.oracleEval.pass) {
    finalStatus = "FAIL";
  } else if (!noTruncation) {
    finalStatus = "INCONCLUSIVE";
  } else {
    finalStatus = "PASS";
  }

  return returnReceipt({
    schemaVersion: POC_EXECUTION_RECEIPT_SCHEMA,
    receiptId,
    pocId: parsedPoc.pocId,
    findingId: parsedPoc.findingId,
    sourceBinding: parsedPoc.sourceBinding,
    containmentVerified,
    replayCount: 2,
    stepResults: run2.stepResults,
    oracleEvaluation: run2.oracleEval,
    cleanupResult: run2.cleanupResults,
    cleanup_status: run2.cleanupStatus,
    e5Awarded,
    status: finalStatus,
    reasons,
  });
}
