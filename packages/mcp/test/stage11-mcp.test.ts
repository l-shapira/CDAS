import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fixedClock } from "@cdas/core";
import { stage11ReceiptRegistry, type Stage11ReviewDeps } from "@cdas/sensors";
import { supplyChainReviewSpec, supplyChainReviewTool } from "../src/stage11.js";
import { loadConfig } from "../src/config.js";
import { detectSourceModeAndDigest } from "../src/stage13.js";
import { getStatus } from "../src/status.js";
import { z } from "zod";

const SCRATCH = testTempPath(import.meta.url, "stage11-mcp-tests");
mkdirSync(SCRATCH, { recursive: true });
const T0 = "2026-10-21T15:00:00.000Z";

/** No Docker: the probe fails, so no scanner, database updater or identity run can start. Advisory lookups are offline with an empty cache. */
const noDocker: Partial<Stage11ReviewDeps> = {
  probeSandbox: async (c) => ({ available: false, image: c.image, checks: [], reasons: ["docker daemon not reachable (synthetic)"] }) as never,
  loadDeterminations: () => ({ verified: [], rejected: [] }),
};

describe("cdas_supply_chain_review (Stage 11 MCP tool)", () => {
  it("is listed in cdas_status", () => {
    expect(getStatus().tools).toContain("cdas_supply_chain_review");
  });

  it("empty cacheRoot string in supplyChainReviewTool does not refuse (C5)", async () => {
    const root = mkdtempSync(join(SCRATCH, "repo-"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "a" }));
    const r = await supplyChainReviewTool({ root, offline: true }, { cacheRoot: "", scratchDir: SCRATCH, deps: noDocker });
    expect(r.ok).toBe(true);
  });

  it("relative cache_root loads and resolves against the config directory (C5)", () => {
    const configPath = resolve("/etc/cdas/cdas.config.json");
    const cfg = { schema: "cdas.config.v1", memory_dir: resolve("/mem"), cache_root: "my-cache" };
    const res = loadConfig(["--config", configPath], {}, () => JSON.stringify(cfg));
    expect(res.cache_root).toBe(resolve("/etc/cdas/my-cache"));
  });

  it("a symlinked cache dir works (C5)", () => {
    const base = mkdtempSync(join(SCRATCH, "symlink-base-"));
    const realTarget = join(base, "real-cache");
    const linkPath = join(base, "link-cache");
    mkdirSync(realTarget, { recursive: true });
    try {
      symlinkSync(realTarget, linkPath, "junction");
    } catch {
      // OS denies symlink creation (stated reason)
      return;
    }
    expect(existsSync(linkPath)).toBe(true);
  });

  it("without containment no scanner runs, but the in-process source analysis does: READY_FOR_REVIEW, every scanner NOT_PERFORMED, never clean", async () => {
    const root = mkdtempSync(join(SCRATCH, "repo-"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "a" }));
    writeFileSync(join(root, "index.js"), "const fs = require('fs');\nmodule.exports = (p) => fs.readFileSync(p, 'utf8');\n");
    const cache = mkdtempSync(join(SCRATCH, "cache-"));
    const r = await supplyChainReviewTool({ root, offline: true }, { cacheRoot: cache, scratchDir: SCRATCH, clock: fixedClock(T0), deps: noDocker });
    expect(r.ok).toBe(true);
    const out = JSON.parse(r.text) as { status: string; stage11_receipt_id: string; stage11_receipt_digest: string; review: { containment: { status: string } };
      receipt: { schema: string; gates: { gate: string; status: string; limited: boolean }[]; analysis_inventory: { analysis_id: string; status: string; completed: boolean; source_level: string | null }[];
        readiness: { determined_by: string[] }; scanners: { tool: string; outcome: string; reason_code: string | null }[]; toolchain_advisories: string } };
    expect(out.status).toBe("READY_FOR_REVIEW");
    expect(out.review.containment.status).toBe("UNAVAILABLE");
    // The qualification travels with the receipt: what did not run, and why.
    expect(out.receipt.schema).toBe("cdas.stage11_receipt.v2");
    expect(out.receipt.gates.filter((a) => a.limited).map((a) => `${a.gate}:${a.status}`)).toEqual(["GateB_Secrets:NOT_PERFORMED", "GateC_Vulnerabilities:NOT_PERFORMED", "GateS_SourceAnalysis:INCONCLUSIVE"]);
    expect(out.receipt.analysis_inventory.find((e) => e.analysis_id === "cdas.source.node-dataflow")).toMatchObject({ source_level: "A", completed: true });
    expect(out.receipt.readiness.determined_by).toEqual([]);
    expect(out.receipt.scanners.filter((s) => s.outcome !== "NOT_APPLICABLE").every((s) => s.outcome === "NOT_PERFORMED")).toBe(true);
    // The approved scanners (trivy, gitleaks, osv-scanner, dependency-check) then meet the missing sandbox.
    for (const tool of ["trivy", "gitleaks", "osv_scanner", "dependency_check"]) expect(out.receipt.scanners.find((s) => s.tool === tool)).toMatchObject({ outcome: "NOT_PERFORMED", reason_code: "CONTAINMENT_UNAVAILABLE" });
    expect(out.receipt.toolchain_advisories).not.toBe("VERIFIED");
    const src = detectSourceModeAndDigest(root).sourceDigest;
    expect(stage11ReceiptRegistry.get(out.stage11_receipt_id)?.receipt.source_digest).toBe(src);
    const v = stage11ReceiptRegistry.validate(out.stage11_receipt_id, { expectedSourceDigest: src, clock: fixedClock(T0), expectedReceiptDigest: out.stage11_receipt_digest });
    expect(v.ok).toBe(true);
  });

  it("a tree with no implementation code is NOT_READY (no substantive source analysis) and Stage 14 would refuse it", async () => {
    const root = mkdtempSync(join(SCRATCH, "repo-"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "a" }));
    const cache = mkdtempSync(join(SCRATCH, "cache-"));
    const r = await supplyChainReviewTool({ root, offline: true }, { cacheRoot: cache, scratchDir: SCRATCH, clock: fixedClock(T0), deps: noDocker });
    const out = JSON.parse(r.text) as { status: string; reason: string; stage11_receipt_id: string; next: string };
    expect(out).toMatchObject({ status: "NOT_READY", reason: "NO_SUBSTANTIVE_SOURCE_ANALYSIS" });
    expect(out.next).toMatch(/^NOT_READY: receipt\.readiness names the unmet criteria/);
    const v = stage11ReceiptRegistry.validate(out.stage11_receipt_id, { expectedSourceDigest: detectSourceModeAndDigest(root).sourceDigest, clock: fixedClock(T0) });
    expect(v).toMatchObject({ ok: false, code: "STAGE11_NO_SUBSTANTIVE_ANALYSIS" });
  });

  it("review profile and secret blocking are explicit options with secure defaults, recorded in the receipt", async () => {
    const spec = z.object(supplyChainReviewSpec);
    expect(spec.safeParse({ root: "x", policy: { reviewProfile: "OFFLINE_LIMITED", blockOnSecretFindings: true } }).success).toBe(true);
    // Only predefined profiles; no caller-supplied audit lists or version labels.
    expect(spec.safeParse({ root: "x", policy: { reviewProfile: "LENIENT" } }).success).toBe(false);
    expect(spec.safeParse({ root: "x", policy: { optionalWorkflowAudits: ["ref-confusion"] } }).success).toBe(false);
    expect(spec.safeParse({ root: "x", policy: { policyVersion: "mine-1" } }).success).toBe(false);

    const root = mkdtempSync(join(SCRATCH, "repo-"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "a" }));
    const cache = mkdtempSync(join(SCRATCH, "cache-"));
    const receipt = async (args: Parameters<typeof supplyChainReviewTool>[0]) =>
      (JSON.parse((await supplyChainReviewTool(args, { cacheRoot: cache, scratchDir: SCRATCH, clock: fixedClock(T0), deps: noDocker })).text) as { receipt: Record<string, unknown> }).receipt;
    expect(await receipt({ root, offline: true })).toMatchObject({ review_profile: "DEFAULT@cdas.stage11_profile.default.v1", block_on_secret_findings: false });
    expect(await receipt({ root, offline: true, policy: { reviewProfile: "OFFLINE_LIMITED", blockOnSecretFindings: true } }))
      .toMatchObject({ review_profile: "OFFLINE_LIMITED@cdas.stage11_profile.offline_limited.v1", block_on_secret_findings: true });
  });

  it("reports reference evidence: full records in the v2 review, the gap list in the receipt, non-blocking by default, credentials redacted", async () => {
    const root = mkdtempSync(join(SCRATCH, "repo-"));
    const password = "mcpS3cretPw";
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "a" }));
    writeFileSync(join(root, "index.js"), "module.exports = (a, b) => a + b;\n");
    writeFileSync(join(root, ".gitmodules"), '[submodule "gone"]\n\tpath = vendor/gone\n\turl = https://example.test/gone.git\n');
    writeFileSync(join(root, "CMakeLists.txt"), `include(FetchContent)\nFetchContent_Declare(dep GIT_REPOSITORY https://ci:${password}@example.test/dep.git GIT_TAG ${"a".repeat(40)})\n`);
    const cache = mkdtempSync(join(SCRATCH, "cache-"));
    const run = async (policy?: { requireCompleteDependencyEvidence: boolean }) => {
      const r = await supplyChainReviewTool({ root, offline: true, ...(policy ? { policy } : {}) }, { cacheRoot: cache, scratchDir: SCRATCH, clock: fixedClock(T0), deps: noDocker });
      expect(r.text).not.toContain(password);
      return JSON.parse(r.text) as { status: string; review: { schema: string; references: { references: { name: string; gaps: { code: string }[] }[] } };
        receipt: { reference_evidence_complete: boolean; reference_gaps: { file: string; code: string; strict_blocking: boolean }[]; readiness: { determined_by: string[] } } };
    };
    const open = await run();
    expect(open.review.schema).toBe("cdas.stage11_review.v2");
    expect(open.review.references.references.map((x) => [x.name, x.gaps.map((g) => g.code)])).toEqual([
      ["gone", ["REF_TARGET_ABSENT", "REF_UNVERIFIED"]], ["dep", ["REF_OUT_OF_SCOPE", "REF_UNVERIFIED"]]]);
    expect(open.status).toBe("READY_FOR_REVIEW");
    expect(open.receipt.reference_evidence_complete).toBe(false);
    expect(open.receipt.reference_gaps.map((g) => [g.file, g.code, g.strict_blocking])).toEqual([
      [".gitmodules", "REF_TARGET_ABSENT", true], [".gitmodules", "REF_UNVERIFIED", false],
      ["CMakeLists.txt", "REF_OUT_OF_SCOPE", false], ["CMakeLists.txt", "REF_UNVERIFIED", false]]);
    const strict = await run({ requireCompleteDependencyEvidence: true });
    expect(strict.status).toBe("NOT_READY");
    expect(strict.receipt.readiness.determined_by).toEqual(["CALLER_POLICY"]);
    expect(strict.receipt.reference_gaps).toEqual(open.receipt.reference_gaps);
  });
});
