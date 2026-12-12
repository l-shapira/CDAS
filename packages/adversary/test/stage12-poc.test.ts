import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildSourceManifest } from "@cdas/store";
import { executePoc, PocSchema, ADAPTER_REGISTRY, type Poc } from "../src/poc.js";
import { tempDir } from "../../store/test/helpers.js";

const TEMP_BASE = tempDir("stage12-poc-fixture");

const VALID_SAMPLE_POC: Poc = {
  schemaVersion: "cdas.poc.v1",
  pocId: "poc-test-001",
  findingId: "finding-test-001",
  sourceBinding: {
    mode: "LOCAL_SNAPSHOT",
    sourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    baseIdentity: null,
    headIdentity: null,
  },
  hypothesis: "A synthetic fixture exposes state transition under controlled conditions",
  preconditions: [
    { preconditionId: "pre-001", description: "Baseline initialized", required: true },
  ],
  scope: {
    authorizationId: "authz-001",
    targetIds: ["target-endpoint-001"],
  },
  steps: [
    {
      stepId: "step-1",
      adapterId: "registered-fixture-adapter",
      inputs: { fixtureCase: "test-run" },
    },
  ],
  oracle: {
    oracleId: "status-and-state-oracle",
    expectedOutcome: "Vulnerable state reached",
    failureOutcome: "Vulnerable state not reached",
    evidenceRequirements: ["state-observation"],
  },
  limits: {
    timeoutSeconds: 30,
    maxSteps: 50,
    maxOutputBytes: 1048576,
  },
  cleanup: [
    {
      cleanupId: "clean-1",
      adapterId: "registered-fixture-adapter",
      inputs: { fixtureCase: "cleanup" },
    },
  ],
  requiredEvidence: ["execution-receipt", "oracle-result"],
};

describe("Stage 12 PoC Schema & Execution Engine", () => {
  describe("Schema Validation (cdas.poc.v1)", () => {
    it("validates a conforming PoC definition", () => {
      const parsed = PocSchema.parse(VALID_SAMPLE_POC);
      expect(parsed.pocId).toBe("poc-test-001");
      expect(parsed.limits.timeoutSeconds).toBe(30);
    });

    it("rejects unknown fields in closed contract objects", () => {
      const invalid = { ...VALID_SAMPLE_POC, unknownProperty: "forbidden" };
      expect(() => PocSchema.parse(invalid)).toThrow();
    });

    it("enforces timeout limits: <= 30 allowed, 31 rejected", () => {
      expect(PocSchema.parse({ ...VALID_SAMPLE_POC, limits: { ...VALID_SAMPLE_POC.limits, timeoutSeconds: 30 } })).toBeDefined();
      expect(() => PocSchema.parse({ ...VALID_SAMPLE_POC, limits: { ...VALID_SAMPLE_POC.limits, timeoutSeconds: 31 } })).toThrow();
      expect(() => PocSchema.parse({ ...VALID_SAMPLE_POC, limits: { ...VALID_SAMPLE_POC.limits, timeoutSeconds: 0 } })).toThrow();
    });

    it("enforces maxSteps limits: <= 50 allowed, 51 rejected", () => {
      expect(PocSchema.parse({ ...VALID_SAMPLE_POC, limits: { ...VALID_SAMPLE_POC.limits, maxSteps: 50 } })).toBeDefined();
      expect(() => PocSchema.parse({ ...VALID_SAMPLE_POC, limits: { ...VALID_SAMPLE_POC.limits, maxSteps: 51 } })).toThrow();
    });

    it("enforces maxOutputBytes limits: <= 1048576 allowed, 1048577 rejected", () => {
      expect(PocSchema.parse({ ...VALID_SAMPLE_POC, limits: { ...VALID_SAMPLE_POC.limits, maxOutputBytes: 1048576 } })).toBeDefined();
      expect(() => PocSchema.parse({ ...VALID_SAMPLE_POC, limits: { ...VALID_SAMPLE_POC.limits, maxOutputBytes: 1048577 } })).toThrow();
    });
  });

  describe("PoC Execution & Runtime Invariants", () => {
    it("executes fixture PoC with 2 replays and awards E5 evidence when allowed in tests", async () => {
      const receipt = await executePoc(VALID_SAMPLE_POC, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: true,
      });

      expect(receipt.schemaVersion).toBe("cdas.poc_execution_receipt.v1");
      expect(receipt.status).toBe("PASS");
      expect(receipt.replayCount).toBe(2);
      expect(receipt.e5Awarded).toBe(true);
      expect(receipt.cleanup_status).toBe("SUCCESS");

    });

    it("refuses E5 promotion when using synthetic fixture adapter in production mode", async () => {
      const receipt = await executePoc(VALID_SAMPLE_POC, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: false, // production mode
      });

      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.reasons.some((r) => r.includes("FIXTURE_E5_DISALLOWED"))).toBe(true);
    });

    it("zero-exit command without verified vulnerability evidence fails oracle evaluation", async () => {
      const cleanExitPoc: Poc = {
        ...VALID_SAMPLE_POC,
        steps: [
          {
            stepId: "step-1",
            adapterId: "registered-fixture-adapter",
            inputs: { fixtureCase: "clean-benign-run", vulnerableState: false },
          },
        ],
      };

      const receipt = await executePoc(cleanExitPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: true,
      });

      expect(receipt.oracleEvaluation.pass).toBe(false);
      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.status).toBe("FAIL");
    });

    it("fails closed with CONTAINMENT_UNAVAILABLE when sandbox is missing for untrusted commands", async () => {
      const untrustedPoc: Poc = {
        ...VALID_SAMPLE_POC,
        steps: [
          {
            stepId: "step-host",
            adapterId: "runner-command-adapter",
            inputs: { argv: ["echo", "test"] },
          },
        ],
      };

      const receipt = await executePoc(untrustedPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        sandboxConfigFile: "non-existent-sandbox.json",
        skipSourceCheckForTests: true,
      });

      expect(receipt.status).toBe("CONTAINMENT_UNAVAILABLE");
      expect(receipt.containmentVerified).toBe(false);
      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.stepResults.length).toBe(0);
    });

    it("surfaces cleanup failures visibly (cleanup_status = FAILED) and denies E5", async () => {
      const failingCleanupPoc: Poc = {
        ...VALID_SAMPLE_POC,
        cleanup: [
          {
            cleanupId: "clean-fail",
            adapterId: "registered-fixture-adapter",
            inputs: { fixtureCase: "fail-adapter" },
          },
        ],
      };

      const receipt = await executePoc(failingCleanupPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: true,
      });

      expect(receipt.cleanup_status).toBe("FAILED");
      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.reasons.some((r) => r.includes("CLEANUP_FAILED"))).toBe(true);
    });

    it("rejects execution when sourceDigest mismatches current source", async () => {
      const receipt = await executePoc(VALID_SAMPLE_POC, {
        root: process.cwd(),
        currentSourceDigest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        skipSourceCheckForTests: true,
      });

      expect(receipt.status).toBe("INCONCLUSIVE");
      expect(receipt.reasons[0]).toContain("SOURCE_DIGEST_MISMATCH");
    });

    it("truncates output when exceeding maxOutputBytes and records truncated flag", async () => {
      const largeOutputPoc: Poc = {
        ...VALID_SAMPLE_POC,
        limits: {
          timeoutSeconds: 10,
          maxSteps: 5,
          maxOutputBytes: 100,
        },
        steps: [
          {
            stepId: "step-large",
            adapterId: "registered-fixture-adapter",
            inputs: { fixtureCase: "large-output" },
          },
        ],
      };

      const receipt = await executePoc(largeOutputPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: true,
      });

      expect(receipt.stepResults[0]?.truncated).toBe(true);
      expect(receipt.stepResults[0]?.output.length).toBeLessThanOrEqual(100);
      expect(receipt.e5Awarded).toBe(false); // Truncation prevents E5
    });

    it("second-replay timeout fails with TIMEOUT status and awards no E5", async () => {
      let replayStepCount = 0;
      ADAPTER_REGISTRY.set("second-replay-timeout-adapter", async () => {
        replayStepCount++;
        if (replayStepCount > 1) {
          await new Promise((resolve) => setTimeout(resolve, 1500));
        }
        return { ok: true, output: "ok", outputBytes: 2, truncated: false, stateObservation: { vulnerableState: true } };
      });

      const timeoutPoc: Poc = {
        ...VALID_SAMPLE_POC,
        limits: {
          timeoutSeconds: 1,
          maxSteps: 5,
          maxOutputBytes: 1000,
        },
        steps: [
          {
            stepId: "step-timeout",
            adapterId: "second-replay-timeout-adapter",
            inputs: {},
          },
        ],
      };

      const receipt = await executePoc(timeoutPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: true,
      });

      expect(receipt.status).toBe("TIMEOUT");
      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.reasons[0]).toContain("second replay");
    });

    it("first-replay timeout fails with TIMEOUT status and awards no E5", async () => {
      ADAPTER_REGISTRY.set("first-replay-timeout-adapter", async () => {
        await new Promise((resolve) => setTimeout(resolve, 1500));
        return { ok: true, output: "ok", outputBytes: 2, truncated: false, stateObservation: { vulnerableState: true } };
      });

      const timeoutPoc: Poc = {
        ...VALID_SAMPLE_POC,
        limits: {
          timeoutSeconds: 1,
          maxSteps: 5,
          maxOutputBytes: 1000,
        },
        steps: [
          {
            stepId: "step-timeout-1",
            adapterId: "first-replay-timeout-adapter",
            inputs: {},
          },
        ],
      };

      const receipt = await executePoc(timeoutPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: true,
      });

      expect(receipt.status).toBe("TIMEOUT");
      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.replayCount).toBe(1);
      expect(receipt.reasons[0]).toContain("first replay");
    });

    it("cancellation signal triggers when execution times out", async () => {
      let signalAborted = false;
      ADAPTER_REGISTRY.set("signal-cancellation-adapter", async (_inputs, ctx) => {
        return new Promise((resolve) => {
          ctx.signal?.addEventListener("abort", () => {
            signalAborted = true;
          });
          setTimeout(() => {
            resolve({ ok: true, output: "done", outputBytes: 4, truncated: false });
          }, 1500);
        });
      });

      const cancelPoc: Poc = {
        ...VALID_SAMPLE_POC,
        limits: {
          timeoutSeconds: 1,
          maxSteps: 5,
          maxOutputBytes: 1000,
        },
        steps: [
          {
            stepId: "step-signal",
            adapterId: "signal-cancellation-adapter",
            inputs: {},
          },
        ],
      };

      const receipt = await executePoc(cancelPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
      });

      expect(receipt.status).toBe("TIMEOUT");
      expect(signalAborted).toBe(true);
    });

    it("cleanup hang past deadline fails with FAILED cleanup_status and denies E5", async () => {
      ADAPTER_REGISTRY.set("cleanup-hang-adapter", async () => {
        await new Promise((resolve) => setTimeout(resolve, 200));
        return { ok: true, output: "cleaned", outputBytes: 7, truncated: false };
      });

      const hangCleanupPoc: Poc = {
        ...VALID_SAMPLE_POC,
        cleanup: [
          {
            cleanupId: "clean-hang",
            adapterId: "cleanup-hang-adapter",
            inputs: {},
          },
        ],
      };

      const receipt = await executePoc(hangCleanupPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: true,
        cleanupTimeoutMs: 50,
      });

      expect(receipt.cleanup_status).toBe("FAILED");
      expect(receipt.status).toBe("FAIL");
      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.reasons.some((r) => r.includes("CLEANUP_FAILED"))).toBe(true);
    });

    it("discrepancy between replay 1 and replay 2 outcomes yields INCONCLUSIVE and denies E5", async () => {
      let runIndex = 0;
      ADAPTER_REGISTRY.set("flaky-replay-adapter", async () => {
        runIndex++;
        return {
          ok: true,
          output: "run",
          outputBytes: 3,
          truncated: false,
          stateObservation: { vulnerableState: runIndex === 1 },
        };
      });

      const flakyPoc: Poc = {
        ...VALID_SAMPLE_POC,
        steps: [
          {
            stepId: "step-flaky",
            adapterId: "flaky-replay-adapter",
            inputs: {},
          },
        ],
      };

      const receipt = await executePoc(flakyPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: true,
      });

      expect(receipt.status).toBe("INCONCLUSIVE");
      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.reasons.some((r) => r.includes("REPLAY_DISCREPANCY"))).toBe(true);
    });

    it("source mutation between replay 1 and replay 2 aborts with INCONCLUSIVE and SNAPSHOT_MUTATION_DETECTED", async () => {
      const tempDir = join(TEMP_BASE, "stage12-poc-source-mutation");
      if (existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
      mkdirSync(tempDir, { recursive: true });
      writeFileSync(join(tempDir, "code.ts"), "original code");

      const { sourceDigest } = buildSourceManifest(tempDir);

      let runIndex = 0;
      ADAPTER_REGISTRY.set("mutating-replay-adapter", async () => {
        runIndex++;
        if (runIndex === 1) {
          writeFileSync(join(tempDir, "code.ts"), "mutated code during replay");
        }
        return {
          ok: true,
          output: "ok",
          outputBytes: 2,
          truncated: false,
          stateObservation: { vulnerableState: true },
        };
      });

      const mutatingPoc: Poc = {
        ...VALID_SAMPLE_POC,
        sourceBinding: {
          mode: "LOCAL_SNAPSHOT",
          sourceDigest,
          baseIdentity: null,
          headIdentity: null,
        },
        steps: [
          {
            stepId: "step-mutate",
            adapterId: "mutating-replay-adapter",
            inputs: {},
          },
        ],
      };

      try {
        const receipt = await executePoc(mutatingPoc, {
          root: tempDir,
          currentSourceDigest: sourceDigest,
          skipSourceCheckForTests: false,
          skipProbeForTests: true,
          allowFixtureE5ForTests: true,
        });

        expect(receipt.status).toBe("INCONCLUSIVE");
        expect(receipt.replayCount).toBe(1);
        expect(receipt.e5Awarded).toBe(false);
        expect(receipt.reasons[0]).toContain("SNAPSHOT_MUTATION_DETECTED");
      } finally {
        if (existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("terminates timed-out processes with SIGKILL and blocks sandbox reuse", async () => {
      let killedSignal: string | null = null;
      ADAPTER_REGISTRY.set("active-process-timeout-adapter", async (_inputs, ctx) => {
        ctx.registerProcess?.({
          pid: 12345,
          kill: (sig) => {
            killedSignal = sig ?? "SIGTERM";
          },
        });
        return new Promise((resolve) => {
          setTimeout(() => {
            resolve({ ok: true, output: "done", outputBytes: 4, truncated: false });
          }, 1500);
        });
      });

      const procPoc: Poc = {
        ...VALID_SAMPLE_POC,
        limits: {
          timeoutSeconds: 1,
          maxSteps: 5,
          maxOutputBytes: 1000,
        },
        steps: [
          {
            stepId: "step-active-proc",
            adapterId: "active-process-timeout-adapter",
            inputs: {},
          },
        ],
      };

      const receipt = await executePoc(procPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
      });

      expect(receipt.status).toBe("TIMEOUT");
      expect(killedSignal).toBe("SIGKILL");
      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.replayCount).toBe(1);
    });

    it("source integrity is revalidated before replay 1 and fails closed on pre-execution mutation", async () => {
      const tempDir = join(TEMP_BASE, "poc-pre-mut");
      mkdirSync(tempDir, { recursive: true });
      writeFileSync(join(tempDir, "target.js"), "const x = 1;\n");
      const { sourceDigest } = buildSourceManifest(tempDir);

      // Mutate disk before executePoc
      writeFileSync(join(tempDir, "target.js"), "const x = 2; // mutated before replay 1\n");

      const preMutPoc: Poc = {
        ...VALID_SAMPLE_POC,
        sourceBinding: {
          mode: "LOCAL_SNAPSHOT",
          sourceDigest,
          baseIdentity: null,
          headIdentity: null,
        },
      };

      try {
        const receipt = await executePoc(preMutPoc, {
          root: tempDir,
          currentSourceDigest: sourceDigest,
          skipSourceCheckForTests: false,
          skipProbeForTests: true,
          allowFixtureE5ForTests: true,
        });

        expect(receipt.status).toBe("INCONCLUSIVE");
        expect(receipt.replayCount).toBe(0); // Never even ran replay 1!
        expect(receipt.e5Awarded).toBe(false);
        expect(receipt.reasons[0]).toContain("SNAPSHOT_MUTATION_DETECTED");
      } finally {
        if (existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("source integrity is revalidated after replay 2 and fails closed on post-execution mutation", async () => {
      const tempDir = join(TEMP_BASE, "poc-post-mut");
      mkdirSync(tempDir, { recursive: true });
      writeFileSync(join(tempDir, "target.js"), "const x = 1;\n");
      const { sourceDigest } = buildSourceManifest(tempDir);

      let runCount = 0;
      ADAPTER_REGISTRY.set("mutate-during-replay-2-adapter", async () => {
        runCount++;
        if (runCount === 2) {
          // Mutate during replay 2
          writeFileSync(join(tempDir, "target.js"), "const x = 'mutated in replay 2';\n");
        }
        return { ok: true, output: "simulated-vulnerability", outputBytes: 23, truncated: false };
      });

      const mutatingPoc: Poc = {
        ...VALID_SAMPLE_POC,
        sourceBinding: {
          mode: "LOCAL_SNAPSHOT",
          sourceDigest,
          baseIdentity: null,
          headIdentity: null,
        },
        steps: [
          {
            stepId: "step-mut-2",
            adapterId: "mutate-during-replay-2-adapter",
            inputs: {},
          },
        ],
      };

      try {
        const receipt = await executePoc(mutatingPoc, {
          root: tempDir,
          currentSourceDigest: sourceDigest,
          skipSourceCheckForTests: false,
          skipProbeForTests: true,
          allowFixtureE5ForTests: true,
        });

        expect(receipt.status).toBe("INCONCLUSIVE");
        expect(receipt.replayCount).toBe(2);
        expect(receipt.e5Awarded).toBe(false);
        expect(receipt.reasons[0]).toContain("SNAPSHOT_MUTATION_DETECTED");
      } finally {
        if (existsSync(tempDir)) rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("empty cleanup without valid cleanupPolicy fails and blocks E5", async () => {
      const noCleanupPoc: Poc = {
        ...VALID_SAMPLE_POC,
        cleanup: [],
        cleanupPolicy: {
          allowNoCleanup: false,
          reason: "not allowed to omit cleanup here",
        },
      };

      const receipt = await executePoc(noCleanupPoc, {
        root: process.cwd(),
        currentSourceDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        skipSourceCheckForTests: true,
        skipProbeForTests: true,
        allowFixtureE5ForTests: true,
      });

      expect(receipt.status).toBe("FAIL");
      expect(receipt.cleanup_status).toBe("NOT_PERFORMED");
      expect(receipt.e5Awarded).toBe(false);
      expect(receipt.reasons.some((r) => r.includes("CLEANUP_UNJUSTIFIED"))).toBe(true);
    });
  });
});
