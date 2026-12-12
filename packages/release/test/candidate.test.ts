import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, openSync, ftruncateSync, closeSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { sha256Hex } from "@cdas/core";
import {
  buildDirectoryManifest,
  resolveReleaseCandidate,
  renderTrustedReviewDisplay,
} from "../src/candidate.js";
import { DecisionRequest } from "../src/schemas.js";

describe("Stage 14 Release Candidate Identity & Source Manifest", () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "cdas-stage14-cand-test-"));
  });

  afterEach(() => {
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  });

  it("builds deterministic lexically sorted directory manifest with sha256 digests", () => {
    // Create out-of-order files
    writeFileSync(join(tempDir, "zebra.ts"), "const z = 1;", "utf8");
    writeFileSync(join(tempDir, "apple.ts"), "const a = 2;", "utf8");
    mkdirSync(join(tempDir, "src"));
    writeFileSync(join(tempDir, "src", "main.ts"), "console.log('hi');", "utf8");

    const manifest = buildDirectoryManifest(tempDir);

    expect(manifest.map(entry => entry.path)).toEqual(["apple.ts", "src/main.ts", "zebra.ts"]);
    expect(manifest[0]!.path).toBe("apple.ts");
    expect(manifest[1]!.path).toBe("src/main.ts");
    expect(manifest[2]!.path).toBe("zebra.ts");

    expect(manifest[0]!.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(manifest[0]!.mode).toBe("0644");
  });

  it("applies the shared codebase filetype filter before reading source manifest files", () => {
    writeFileSync(join(tempDir, "main.cpp"), "int main() { return 0; }", "utf8");
    const oversizedData = openSync(join(tempDir, "dede-export.csv"), "w");
    try { ftruncateSync(oversizedData, 2 * 1024 * 1024 * 1024 + 1); } finally { closeSync(oversizedData); }

    const manifest = buildDirectoryManifest(tempDir);
    expect(manifest.map(entry => entry.path)).toEqual(["main.cpp"]);
    writeFileSync(join(tempDir, "notes.txt"), "artifact payload", "utf8");
    unlinkSync(join(tempDir, "dede-export.csv"));
    expect(buildDirectoryManifest(tempDir, undefined, { includeNonCodeFiles: true }).map(entry => entry.path)).toContain("notes.txt");
  });

  it("resolves canonical ReleaseCandidate in LOCAL_SNAPSHOT mode", () => {
    writeFileSync(join(tempDir, "index.ts"), "export const x = 42;", "utf8");

    const { candidate, manifest } = resolveReleaseCandidate({
      root: tempDir,
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId: "REC-13-TEST",
      stage13ReceiptDigest: "1".repeat(64),
      artifactDigest: "2".repeat(64),
      configDigest: "3".repeat(64),
    });

    expect(candidate.source_mode).toBe("LOCAL_SNAPSHOT");
    expect(candidate.git_commit).toBeNull();
    expect(candidate.manifest_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(candidate.source_snapshot_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(candidate.target_environment).toBe("PRODUCTION");
    expect(manifest).toHaveLength(1);
  });

  it("detects source mutation and alters source_snapshot_digest", () => {
    writeFileSync(join(tempDir, "code.ts"), "version 1", "utf8");

    const res1 = resolveReleaseCandidate({
      root: tempDir,
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId: "REC-13-TEST",
      stage13ReceiptDigest: "1".repeat(64),
      artifactDigest: "2".repeat(64),
      configDigest: "3".repeat(64),
    });

    // Mutate source file
    writeFileSync(join(tempDir, "code.ts"), "version 2 (MODIFIED)", "utf8");

    const res2 = resolveReleaseCandidate({
      root: tempDir,
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId: "REC-13-TEST",
      stage13ReceiptDigest: "1".repeat(64),
      artifactDigest: "2".repeat(64),
      configDigest: "3".repeat(64),
    });

    expect(res1.candidate.source_snapshot_digest).not.toBe(
      res2.candidate.source_snapshot_digest
    );
  });

  it("supports monorepo component scope with root config binding", () => {
    // Create monorepo layout: root package.json + packages/sub
    writeFileSync(join(tempDir, "package.json"), "{}", "utf8");
    mkdirSync(join(tempDir, "packages", "sub"), { recursive: true });
    writeFileSync(join(tempDir, "packages", "sub", "index.ts"), "export const sub = true;", "utf8");

    const { candidate, manifest } = resolveReleaseCandidate({
      root: tempDir,
      scope: "COMPONENT:packages/sub",
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId: "REC-13-TEST",
      stage13ReceiptDigest: "1".repeat(64),
      artifactDigest: "2".repeat(64),
      configDigest: "3".repeat(64),
    });

    expect(candidate.release_scope).toBe("COMPONENT:packages/sub");
    // Manifest includes packages/sub/index.ts and root package.json
    const paths = manifest.map((m) => m.path);
    expect(paths).toContain("packages/sub/index.ts");
    expect(paths).toContain("package.json");
  });

  it("verifies excluded paths (node_modules, .cdas, temp, journal files) cannot alter source snapshot digest", () => {
    writeFileSync(join(tempDir, "main.ts"), "export const ok = true;", "utf8");

    const baseline = resolveReleaseCandidate({
      root: tempDir,
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId: "REC-13-TEST",
      stage13ReceiptDigest: "1".repeat(64),
      artifactDigest: "2".repeat(64),
      configDigest: "3".repeat(64),
    });

    // Write excluded runtime and transient files
    mkdirSync(join(tempDir, "node_modules", "dummy"), { recursive: true });
    writeFileSync(join(tempDir, "node_modules", "dummy", "index.js"), "module.exports = {};", "utf8");

    mkdirSync(join(tempDir, ".cdas"));
    writeFileSync(join(tempDir, ".cdas", "scratch.tmp"), "scratch", "utf8");

    mkdirSync(join(tempDir, "temp"));
    writeFileSync(join(tempDir, "temp", "scratch.tmp"), "scratch", "utf8");

    writeFileSync(join(tempDir, "release-journal.jsonl"), '{"seq":1}\n', "utf8");
    writeFileSync(join(tempDir, "journal-head.json"), '{"latest_seq":1}\n', "utf8");
    writeFileSync(join(tempDir, "prepare.wal"), "wal", "utf8");

    const withExclusions = resolveReleaseCandidate({
      root: tempDir,
      targetEnvironment: "PRODUCTION",
      stage13ReceiptId: "REC-13-TEST",
      stage13ReceiptDigest: "1".repeat(64),
      artifactDigest: "2".repeat(64),
      configDigest: "3".repeat(64),
    });

    // Excluded files do not alter candidate source digest
    expect(withExclusions.candidate.source_snapshot_digest).toBe(
      baseline.candidate.source_snapshot_digest
    );
    expect(withExclusions.candidate.manifest_digest).toBe(
      baseline.candidate.manifest_digest
    );
    expect(withExclusions.manifest).toHaveLength(1);
    expect(withExclusions.manifest[0]!.path).toBe("main.ts");
  });

  it("derives trusted review display model directly from decision request with deterministic hash", () => {
    const mockRequest: DecisionRequest = {
      schema: "cdas.decision_request.v1",
      challenge_id: "CHAL-001",
      candidate_id: "CAND-001",
      source_mode: "LOCAL_SNAPSHOT",
      source_snapshot_digest: "1".repeat(64),
      stage13_receipt_id: "REC-13-001",
      stage13_receipt_digest: "2".repeat(64),
      artifact_digest: "3".repeat(64),
      config_digest: "5".repeat(64),
      target_environment: "PRODUCTION",
      release_scope: "REPO",
      decision: "AUTHORIZED",
      justification: "Approved release after manual review",
      waivers: [],
      waivers_digest: sha256Hex("[]"),
      policy_id: "POL-01",
      policy_version: 1,
      policy_digest: "4".repeat(64),
      reviewer_id: "rev-alice",
      public_key_id: "key-01",
      nonce: "a".repeat(64),
      expires_at: "2026-10-20T14:00:00.000Z",
    };

    const displayModel = renderTrustedReviewDisplay(mockRequest);
    expect(displayModel.title).toContain("CAND-001");
    expect(displayModel.decision).toBe("AUTHORIZED");
    expect(displayModel.review_display_hash).toMatch(/^[0-9a-f]{64}$/);

    // Recomputing with altered justification changes review_display_hash
    const alteredRequest: DecisionRequest = {
      ...mockRequest,
      justification: "TAMPERED justification",
    };
    const alteredModel = renderTrustedReviewDisplay(alteredRequest);
    expect(alteredModel.review_display_hash).not.toBe(displayModel.review_display_hash);
  });
});
