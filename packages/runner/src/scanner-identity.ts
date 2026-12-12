import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { logSwallowed } from "@cdas/core";
import { discoverDocker, type DockerCli } from "./docker.js";
import { runInSandbox, type SandboxConfig, type SandboxResult } from "./sandbox.js";
import { OFFICIAL_SCANNER_MANIFESTS, type ScannerProvisioningManifest } from "./scanner-provisioning.js";
import { treeDigest } from "./tree-digest.js";

/**
 * Scanner identity (Stage 11, user decision 2026-10-21: "the catalog must describe what actually executes"). Before any scan, every
 * catalogued executable inside the scanner image is hashed and asked for its version, offline, in the normal sandbox. A hash or version
 * that differs from the catalog, a missing executable, or a run that cannot be verified blocks every scan (BLOCKED_CATALOG_UNVERIFIED).
 */

export const SCANNER_IDENTITY_SCHEMA = "cdas.scanner_identity.v1";

export interface ScannerBinaryCheck {
  toolId: string;
  path: string;
  expected_sha256: string;
  observed_sha256: string | null;
  expected_version: string;
  observed_version: string | null;
  ok: boolean;
  problems: string[];
}

export interface ScannerIdentityResult {
  schema: typeof SCANNER_IDENTITY_SCHEMA;
  image: string;
  status: "VERIFIED" | "BLOCKED_CATALOG_UNVERIFIED";
  checks: ScannerBinaryCheck[];
  reasons: string[];
  /** The sandbox evidence of the identity run (null when it could not run). */
  sandbox: SandboxResult["evidence"] | null;
}

const SHELL_SAFE = /^[A-Za-z0-9._/:=-]+$/;

/** One shell script: for each tool, a marker, the sha256sum line, and the version output. Every token is validated, never interpolated raw. */
export function identityScript(manifests: readonly ScannerProvisioningManifest[]): string {
  const parts: string[] = [];
  for (const m of manifests) {
    for (const t of [m.toolId, m.binary.path, ...m.binary.versionArgv]) if (!SHELL_SAFE.test(t)) throw new Error(`unsafe catalog token ${JSON.stringify(t)}`);
    parts.push(`echo '@@BEGIN ${m.toolId}'`, `sha256sum '${m.binary.path}' 2>&1`, `echo '@@VERSION'`, `${m.binary.versionArgv.map((a) => `'${a}'`).join(" ")} 2>&1`, `echo '@@END'`);
  }
  return parts.join("\n");
}

/** Parse the identity run's stdout against the catalog. Pure. */
export function checkIdentityOutput(stdout: string, manifests: readonly ScannerProvisioningManifest[]): ScannerBinaryCheck[] {
  return manifests.map((m) => {
    const problems: string[] = [];
    const block = new RegExp(`@@BEGIN ${m.toolId.replace(/\./g, "\\.")}\\n([\\s\\S]*?)@@VERSION\\n([\\s\\S]*?)@@END`).exec(stdout.replace(/\r\n/g, "\n"));
    let observedSha: string | null = null;
    let observedVersion: string | null = null;
    if (block === null) problems.push("the identity run produced no output for this tool");
    else {
      const sum = /^([0-9a-f]{64})\s+(\S+)$/m.exec(block[1]!);
      if (sum === null || sum[2] !== m.binary.path) problems.push(`${m.binary.path} could not be hashed: ${block[1]!.trim().slice(0, 200) || "no output"}`);
      else {
        observedSha = sum[1]!;
        if (observedSha !== m.binary.sha256) problems.push(`${m.binary.path} hashes to ${observedSha}, but the catalog records ${m.binary.sha256}`);
      }
      const re = new RegExp(m.binary.versionPattern);
      const line = block[2]!.split("\n").map((l) => l.trim()).find((l) => re.test(l));
      if (line === undefined) problems.push(`\`${m.binary.versionArgv.join(" ")}\` did not report ${m.pinnedVersion}: ${block[2]!.trim().split("\n").slice(-2).join(" | ").slice(0, 200) || "no output"}`);
      else observedVersion = line;
    }
    return { toolId: m.toolId, path: m.binary.path, expected_sha256: m.binary.sha256, observed_sha256: observedSha, expected_version: m.pinnedVersion,
      observed_version: observedVersion, ok: problems.length === 0, problems };
  });
}

export interface ScannerIdentityOptions {
  config: SandboxConfig;
  /** Absolute scratch parent; an empty directory under it is the (unused) workspace. */
  scratchParent: string;
  cli?: DockerCli;
  manifests?: readonly ScannerProvisioningManifest[];
}

export async function verifyScannerIdentity(opts: ScannerIdentityOptions): Promise<ScannerIdentityResult> {
  const manifests = opts.manifests ?? Object.values(OFFICIAL_SCANNER_MANIFESTS);
  const blocked = (reasons: string[], checks: ScannerBinaryCheck[] = [], sandbox: SandboxResult["evidence"] | null = null): ScannerIdentityResult =>
    ({ schema: SCANNER_IDENTITY_SCHEMA, image: opts.config.image, status: "BLOCKED_CATALOG_UNVERIFIED", checks, reasons, sandbox });
  let empty: string;
  try { empty = mkdtempSync(join(opts.scratchParent, `identity-${process.pid}-`)); }
  catch (error) { return blocked([`could not allocate scanner identity workspace under configured scratch '${opts.scratchParent}': ${error instanceof Error ? error.message : String(error)}`]); }
  let result: ScannerIdentityResult;
  try {
    const ws = treeDigest(empty);
    if (!ws.ok) result = blocked([`identity workspace: ${ws.reason}`]);
    else {
      const r = await runInSandbox({
        config: opts.config, workspaceDir: empty, workspaceManifestSha256: ws.sha256,
        argv: ["/bin/sh", "-c", identityScript(manifests)], env: { HOME: "/tmp" }, timeoutMs: 120_000, maxOutputBytes: 1024 * 1024,
      }, opts.cli ?? discoverDocker(opts.config.dockerBin));
      if (r.outcome !== "EXITED") result = blocked([`the identity run did not complete (${r.outcome}): ${r.reasons.join("; ") || r.stderr.trim().slice(0, 300)}`], [], r.evidence);
      else if (!r.evidence.cleanup_verified) result = blocked(["the identity run's container removal could not be verified"], [], r.evidence);
      else {
        const checks = checkIdentityOutput(r.stdout, manifests);
        const reasons = checks.flatMap((c) => c.problems.map((p) => `${c.toolId}: ${p}`));
        result = { schema: SCANNER_IDENTITY_SCHEMA, image: opts.config.image, status: reasons.length === 0 ? "VERIFIED" : "BLOCKED_CATALOG_UNVERIFIED", checks, reasons, sandbox: r.evidence };
      }
    }
  } catch (error) {
    result = blocked([`scanner identity execution failed: ${error instanceof Error ? error.message : String(error)}`]);
  }
  try {
    rmSync(empty, { recursive: true, force: true });
    if (existsSync(empty)) throw new Error("scratch directory still exists after removal");
  } catch (error) {
    logSwallowed("scanner_identity.scratch_cleanup_failed", error, { path: empty }, "ERROR");
    result = { ...result, status: "BLOCKED_CATALOG_UNVERIFIED", reasons: [...result.reasons, `scanner identity scratch cleanup could not be verified at '${empty}'`] };
  }
  return result;
}
