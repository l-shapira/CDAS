import { randomBytes, createHmac } from "node:crypto";
import { canonicalJson, sha256Hex, type Clock, systemClock } from "@cdas/core";
import {
  ReleaseVerificationResult,
  ReleaseExecutionLease,
  RELEASE_EXECUTION_LEASE_SCHEMA,
} from "./schemas.js";
import { PolicyManager } from "./allowlist.js";
import { DecisionRegistry } from "./registry.js";
import { DurableReleaseJournal } from "./journal.js";
import { verifyReleaseAuthorization, VerifyReleaseOptions } from "./verifier.js";
import { resolveReleaseCandidate, CandidateResolutionOptions } from "./candidate.js";

export class ReleaseExecutionError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly verificationResult?: ReleaseVerificationResult
  ) {
    super(`ReleaseExecutionError [${code}]: ${message}`);
    this.name = "ReleaseExecutionError";
  }
}

export interface ProtectedReleaseExecutionOptions {
  candidateOptions: CandidateResolutionOptions;
  receiptId: string;
  policyManager: PolicyManager;
  registry: DecisionRegistry;
  journal: DurableReleaseJournal;
  action: (lease: ReleaseExecutionLease, executor: ProtectedReleaseExecutor) => Promise<{ success: boolean; output?: string }>;
  clock?: Clock;
}

export interface ProtectedReleaseExecutionResult {
  executed: boolean;
  candidate_id: string;
  receipt_id: string;
  journal_seq: number;
  output?: string | undefined;
  lease_id: string;
}

interface LeaseRecord {
  lease: ReleaseExecutionLease;
  state: "ACTIVE" | "CONSUMED" | "INVALIDATED";
  reason?: string;
}

export class ProtectedReleaseExecutor {
  private executedReceipts = new Set<string>();
  private readonly hmacSecret = randomBytes(32);
  private leaseRegistry = new Map<string, LeaseRecord>();

  constructor(private readonly clock: Clock = systemClock) {}

  /**
   * Generates a cryptographically unforgeable, HMAC-signed execution lease.
   */
  private generateLease(
    candidateId: string,
    receiptId: string,
    verifiedAt: string,
    artifactDigest: string,
    clock: Clock = this.clock,
    ttlSeconds = 300
  ): ReleaseExecutionLease {
    const leaseId = `LEASE-${randomBytes(16).toString("hex").toUpperCase()}`;
    const issuedAt = clock.nowIso();
    const expiresAt = new Date(Date.parse(issuedAt) + ttlSeconds * 1000).toISOString();

    const preImage = {
      schema: RELEASE_EXECUTION_LEASE_SCHEMA,
      lease_id: leaseId,
      candidate_id: candidateId,
      receipt_id: receiptId,
      verified_at: verifiedAt,
      issued_at: issuedAt,
      expires_at: expiresAt,
      artifact_digest: artifactDigest,
    };

    const signature = createHmac("sha256", this.hmacSecret)
      .update(canonicalJson(preImage))
      .digest("hex");

    const lease: ReleaseExecutionLease = {
      ...preImage,
      hmac_signature: signature,
    };

    this.leaseRegistry.set(leaseId, {
      lease,
      state: "ACTIVE",
    });

    return lease;
  }

  /**
   * Verifies and consumes a lease at the protected execution boundary.
   * Throws ReleaseExecutionError on forgery, candidate mismatch, replay, expiration, or invalidation.
   */
  verifyAndConsumeLease(
    lease: ReleaseExecutionLease,
    expectedCandidateId: string,
    clock: Clock = this.clock,
    expectedArtifactDigest?: string
  ): boolean {
    if (!lease || lease.schema !== RELEASE_EXECUTION_LEASE_SCHEMA) {
      throw new ReleaseExecutionError(
        "INVALID_LEASE_SCHEMA",
        "Supplied execution lease has invalid or missing schema"
      );
    }

    // Verify HMAC signature to prevent forgery
    const preImage = {
      schema: lease.schema,
      lease_id: lease.lease_id,
      candidate_id: lease.candidate_id,
      receipt_id: lease.receipt_id,
      verified_at: lease.verified_at,
      issued_at: lease.issued_at,
      expires_at: lease.expires_at,
      artifact_digest: lease.artifact_digest,
    };
    const expectedSig = createHmac("sha256", this.hmacSecret)
      .update(canonicalJson(preImage))
      .digest("hex");

    if (lease.hmac_signature !== expectedSig) {
      throw new ReleaseExecutionError(
        "LEASE_FORGERY_DETECTED",
        `Execution lease '${lease.lease_id}' HMAC signature verification failed (tampered or forged lease)`
      );
    }

    // Verify candidate binding
    if (lease.candidate_id !== expectedCandidateId) {
      throw new ReleaseExecutionError(
        "LEASE_CANDIDATE_MISMATCH",
        `Lease bound to candidate '${lease.candidate_id}' cannot be consumed for '${expectedCandidateId}'`
      );
    }

    // Verify artifact digest binding if expected
    if (expectedArtifactDigest !== undefined && lease.artifact_digest !== expectedArtifactDigest) {
      throw new ReleaseExecutionError(
        "LEASE_ARTIFACT_MISMATCH",
        `Lease bound to artifact '${lease.artifact_digest}' cannot be consumed for artifact '${expectedArtifactDigest}'`
      );
    }

    // Verify state in executor registry
    const record = this.leaseRegistry.get(lease.lease_id);
    if (!record) {
      throw new ReleaseExecutionError(
        "LEASE_UNKNOWN",
        `Execution lease '${lease.lease_id}' is not recognized by this executor instance`
      );
    }

    if (record.state === "CONSUMED") {
      throw new ReleaseExecutionError(
        "LEASE_ALREADY_CONSUMED",
        `Execution lease '${lease.lease_id}' has already been consumed (replay blocked)`
      );
    }

    if (record.state === "INVALIDATED") {
      throw new ReleaseExecutionError(
        "LEASE_INVALIDATED",
        `Execution lease '${lease.lease_id}' was invalidated: ${record.reason ?? "unknown reason"}`
      );
    }

    // Verify lease expiration
    const now = Date.parse(clock.nowIso());
    const expires = Date.parse(lease.expires_at);
    if (now > expires) {
      record.state = "INVALIDATED";
      record.reason = "Lease expired";
      throw new ReleaseExecutionError(
        "LEASE_EXPIRED",
        `Execution lease '${lease.lease_id}' expired at ${lease.expires_at}`
      );
    }

    // Consume single-use lease
    record.state = "CONSUMED";
    return true;
  }

  /**
   * Explicitly invalidates an active lease on action failure or abortion.
   */
  invalidateLease(leaseId: string, reason: string): void {
    const record = this.leaseRegistry.get(leaseId);
    if (record && record.state === "ACTIVE") {
      record.state = "INVALIDATED";
      record.reason = reason;
    }
  }

  /**
   * Executes a protected release action strictly guarded by the central verifier.
   * Prevents TOCTOU races by re-resolving candidate snapshot and checking verification immediately before execution.
   */
  async execute(
    options: ProtectedReleaseExecutionOptions
  ): Promise<ProtectedReleaseExecutionResult> {
    const { candidateOptions, receiptId, policyManager, registry, journal, action } = options;
    const clock = options.clock ?? systemClock;

    return journal.withLock(async () => {
      // 1. Single-use execution lease check
      if (this.executedReceipts.has(receiptId)) {
        throw new ReleaseExecutionError(
          "REPLAY_EXECUTION_BLOCKED",
          `Decision receipt '${receiptId}' has already been consumed for a release execution`
        );
      }

      // 2. Resolve live candidate identity
      const { candidate } = resolveReleaseCandidate(candidateOptions);

      // 3. Resolve decision receipt
      const receipt = registry.getReceipt(receiptId);
      if (!receipt) {
        throw new ReleaseExecutionError(
          "RECEIPT_NOT_FOUND",
          `Decision receipt '${receiptId}' not found in trusted registry`
        );
      }

      // 4. Central authorization verification
      const verifyOpts: VerifyReleaseOptions = {};
      if (options.clock !== undefined) {
        verifyOpts.clock = options.clock;
      }
      const verifyResult = verifyReleaseAuthorization(
        candidate,
        receipt,
        policyManager,
        registry,
        verifyOpts
      );

      if (!verifyResult.authorized) {
        journal.appendEntry("RELEASE_FAILED", {
          candidate_id: candidate.candidate_id,
          receipt_id: receiptId,
          reason: verifyResult.reason,
          verification_code: verifyResult.code,
        });

        throw new ReleaseExecutionError(
          "RELEASE_UNAUTHORIZED",
          `Release execution blocked: ${verifyResult.reason} (code: ${verifyResult.code})`,
          verifyResult
        );
      }

      // 5. Generate unforgeable single-use execution lease
      const lease = this.generateLease(
        candidate.candidate_id,
        receiptId,
        verifyResult.verified_at,
        candidate.artifact_digest,
        clock,
        policyManager.getPolicy().receipt_ttl_seconds
      );

      // 6. Mark execution started
      journal.appendEntry("RELEASE_STARTED", {
        candidate_id: candidate.candidate_id,
        receipt_id: receiptId,
        lease_id: lease.lease_id,
      });

      // 7. Claim single-use receipt
      this.executedReceipts.add(receiptId);

      // 8. Execute protected action with unforgeable lease
      let actionResult: { success: boolean; output?: string };
      try {
        actionResult = await action(lease, this);
      } catch (err) {
        this.invalidateLease(lease.lease_id, err instanceof Error ? err.message : String(err));
        journal.appendEntry("RELEASE_FAILED", {
          candidate_id: candidate.candidate_id,
          receipt_id: receiptId,
          lease_id: lease.lease_id,
          error: err instanceof Error ? err.message : String(err),
        });
        throw new ReleaseExecutionError(
          "RELEASE_ACTION_FAILED",
          `Protected release action execution failed: ${err instanceof Error ? err.message : String(err)}`
        );
      }

      if (!actionResult.success) {
        this.invalidateLease(lease.lease_id, actionResult.output ?? "Action reported failure");
        journal.appendEntry("RELEASE_FAILED", {
          candidate_id: candidate.candidate_id,
          receipt_id: receiptId,
          lease_id: lease.lease_id,
          reason: actionResult.output ?? "Action reported failure",
        });
        throw new ReleaseExecutionError(
          "RELEASE_ACTION_FAILED",
          `Protected release action returned false: ${actionResult.output ?? "unknown error"}`
        );
      }

      // 9. Record successful release completion
      const compData: Record<string, unknown> = {
        candidate_id: candidate.candidate_id,
        receipt_id: receiptId,
        lease_id: lease.lease_id,
      };
      if (actionResult.output !== undefined) {
        compData["output"] = actionResult.output;
      }
      const compEntry = journal.appendEntry("RELEASE_COMPLETED", compData);

      return {
        executed: true,
        candidate_id: candidate.candidate_id,
        receipt_id: receiptId,
        lease_id: lease.lease_id,
        journal_seq: compEntry.seq,
        output: actionResult.output,
      };
    });
  }
}

/* ===========================================================================
 * Protected Release Boundary Adapters
 * Every actual side effect (deployment, container export, git tagging)
 * MUST route through these adapters and pass a validated, unconsumed lease.
 * =========================================================================== */

export class ProtectedDeploymentAdapter {
  constructor(private readonly executor: ProtectedReleaseExecutor) {}

  async deploy(
    lease: ReleaseExecutionLease,
    candidateId: string,
    targetEnv: string,
    expectedArtifactDigestOrFn?:
      | string
      | (() => Promise<{ success: boolean; deployedRef?: string | undefined }>),
    deployFn?: () => Promise<{ success: boolean; deployedRef?: string | undefined }>
  ): Promise<{ success: boolean; targetEnv: string; deployedRef?: string | undefined }> {
    let expectedDigest: string | undefined = undefined;
    let fn = deployFn;
    if (typeof expectedArtifactDigestOrFn === "string") {
      expectedDigest = expectedArtifactDigestOrFn;
    } else if (typeof expectedArtifactDigestOrFn === "function") {
      fn = expectedArtifactDigestOrFn;
    }
    this.executor.verifyAndConsumeLease(lease, candidateId, undefined, expectedDigest);
    if (fn) {
      const res = await fn();
      return { success: res.success, targetEnv, deployedRef: res.deployedRef };
    }
    return { success: true, targetEnv, deployedRef: `deploy-${candidateId}` };
  }
}

export class ProtectedArtifactExporter {
  constructor(private readonly executor: ProtectedReleaseExecutor) {}

  async exportArtifact(
    lease: ReleaseExecutionLease,
    candidateId: string,
    destinationPath: string,
    expectedArtifactDigestOrFn?:
      | string
      | (() => Promise<{ success: boolean; bytesWritten?: number | undefined }>),
    exportFn?: () => Promise<{ success: boolean; bytesWritten?: number | undefined }>
  ): Promise<{ success: boolean; destinationPath: string; bytesWritten?: number | undefined }> {
    let expectedDigest: string | undefined = undefined;
    let fn = exportFn;
    if (typeof expectedArtifactDigestOrFn === "string") {
      expectedDigest = expectedArtifactDigestOrFn;
    } else if (typeof expectedArtifactDigestOrFn === "function") {
      fn = expectedArtifactDigestOrFn;
    }
    this.executor.verifyAndConsumeLease(lease, candidateId, undefined, expectedDigest);
    if (fn) {
      const res = await fn();
      return { success: res.success, destinationPath, bytesWritten: res.bytesWritten };
    }
    return { success: true, destinationPath, bytesWritten: 1024 };
  }
}

export class ProtectedGitTagger {
  constructor(private readonly executor: ProtectedReleaseExecutor) {}

  async createReleaseTag(
    lease: ReleaseExecutionLease,
    candidateId: string,
    tagName: string,
    expectedArtifactDigestOrFn?:
      | string
      | (() => Promise<{ success: boolean; tagHash?: string | undefined }>),
    tagFn?: () => Promise<{ success: boolean; tagHash?: string | undefined }>
  ): Promise<{ success: boolean; tagName: string; tagHash?: string | undefined }> {
    let expectedDigest: string | undefined = undefined;
    let fn = tagFn;
    if (typeof expectedArtifactDigestOrFn === "string") {
      expectedDigest = expectedArtifactDigestOrFn;
    } else if (typeof expectedArtifactDigestOrFn === "function") {
      fn = expectedArtifactDigestOrFn;
    }
    this.executor.verifyAndConsumeLease(lease, candidateId, undefined, expectedDigest);
    if (fn) {
      const res = await fn();
      return { success: res.success, tagName, tagHash: res.tagHash };
    }
    return { success: true, tagName, tagHash: sha256Hex(tagName) };
  }
}
