/**
 * The CDAS-controlled gitleaks configuration (user decision 2026-10-22). Every Stage 11 gitleaks scan runs with
 * `--config /opt/cdas-config/gitleaks.toml`, a read-only mount of this pinned file, so a repository's own `.gitleaks.toml` (which
 * gitleaks 8.21.2 would otherwise load in place of its default rules) is never the effective ruleset. The repository file is
 * recorded as an observation with its hash.
 *
 * The pinned file is upstream gitleaks v8.21.2 `config/gitleaks.toml`. Its equivalence to the binary's built-in default rules is a
 * fact about one binary: the default config is a Go `//go:embed` string, and in the pinned binary (sha256 464510f2...) exactly one
 * string header {pointer, length} points at these exact 90198 bytes (verified 2026-10-22; the Docker-gated test re-derives it from
 * the image and compares every rule). Same parser, same bytes: same effective rules. For any other binary, or a file that does not
 * hash to the pin, nothing is assumed and the scan is NOT_PERFORMED.
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { treeDigest, type SandboxMount } from "@cdas/runner";
import { logSwallowed, readBytesBounded } from "@cdas/core";

export const GITLEAKS_PINNED_CONFIG = {
  ruleset: "gitleaks-default@v8.21.2",
  /** SHA-256 of the pinned file, upstream https://raw.githubusercontent.com/gitleaks/gitleaks/v8.21.2/config/gitleaks.toml (fetched 2026-10-22). */
  sha256: "2ce9d818ed5aac0d9a36638a317284bd733c26d5069c980829335183397430bb",
  bytes: 90198,
  ruleCount: 195,
  /** The only gitleaks binary the equivalence was established for (catalog binary.sha256 of gitleaks 8.21.2). */
  binarySha256: "464510f25086c73de22c7ea21649a67e398a1afe8def9be884955042ccb6f8e9",
  containerPath: "/opt/cdas-config/gitleaks.toml",
} as const;

/** Repository location of the pinned file (cdas/scanner-config/gitleaks-8.21.2/gitleaks.toml). */
export function gitleaksPinnedConfigPath(): string {
  return join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "scanner-config", "gitleaks-8.21.2", "gitleaks.toml");
}

export type GitleaksConfigPrep =
  | { ok: true; mount: SandboxMount; ruleset: string; sha256: string }
  | { ok: false; reason: string };

/**
 * Verify the pinned file and stage it alone in a fresh CDAS scratch directory for a read-only mount. Fails closed: a missing or
 * altered file, or a gitleaks binary the equivalence was not established for, gives no mount.
 */
export function prepareGitleaksConfig(o: { configFile: string; scratchParent: string; binarySha256: string }): GitleaksConfigPrep {
  if (!isAbsolute(o.scratchParent))
    return { ok: false, reason: `gitleaks config scratch parent must be absolute: ${o.scratchParent}` };
  if (o.binarySha256 !== GITLEAKS_PINNED_CONFIG.binarySha256)
    return { ok: false, reason: `the pinned gitleaks config is verified equivalent only for binary ${GITLEAKS_PINNED_CONFIG.binarySha256}, not ${o.binarySha256}` };
  let bytes: Buffer;
  try {
    bytes = readBytesBounded(o.configFile, 1024 * 1024);
  } catch (e) { logSwallowed("gitleaks_pinned_config.prepare_gitleaks_config_failed", e);
    return { ok: false, reason: `pinned gitleaks config ${o.configFile} cannot be read: ${(e as Error).message}` };
  }
  const sha = createHash("sha256").update(bytes).digest("hex");
  if (sha !== GITLEAKS_PINNED_CONFIG.sha256 || bytes.length !== GITLEAKS_PINNED_CONFIG.bytes)
    return { ok: false, reason: `pinned gitleaks config ${o.configFile} hashes to ${sha} (${bytes.length} bytes), not ${GITLEAKS_PINNED_CONFIG.sha256} (${GITLEAKS_PINNED_CONFIG.bytes} bytes); it was altered and is not used` };
  const rules = gitleaksRuleBlocks(bytes.toString("utf8"));
  if (!rules.ok || rules.rules.length !== GITLEAKS_PINNED_CONFIG.ruleCount)
    return { ok: false, reason: `pinned gitleaks config does not hold the expected ${GITLEAKS_PINNED_CONFIG.ruleCount} rules` };
  mkdirSync(o.scratchParent, { recursive: true });
  const dir = mkdtempSync(join(o.scratchParent, "gitleaks-config-"));
  const failAndClean = (reason: string): GitleaksConfigPrep => {
    try {
      rmSync(dir, { recursive: true, force: true });
      if (existsSync(dir)) throw new Error("scratch directory still exists after removal");
      return { ok: false, reason };
    } catch (e) {
      logSwallowed("gitleaks_pinned_config.staging_cleanup_failed", e, { scratch_path: dir }, "ERROR");
      return { ok: false, reason: `${reason}; scratch cleanup failed at ${dir}: ${(e as Error).message}` };
    }
  };
  try {
    writeFileSync(join(dir, "gitleaks.toml"), bytes, { flag: "wx" });
    const d = treeDigest(dir);
    if (!d.ok) return failAndClean(`staged gitleaks config: ${d.reason}`);
    return { ok: true, mount: { source: dir, target: "/opt/cdas-config", sha256: d.sha256 }, ruleset: GITLEAKS_PINNED_CONFIG.ruleset, sha256: sha };
  } catch (e) {
    return failAndClean(`could not stage pinned gitleaks config: ${(e as Error).message}`);
  }
}

/**
 * Split a gitleaks TOML into its top-level preamble and its `[[rules]]` blocks, each with its id (the text up to the next
 * `[[rules]]`, including its nested allowlists). Used to compare rulesets rule by rule; any block without exactly one id, or a
 * repeated id, is a problem rather than something to skip.
 */
export function gitleaksRuleBlocks(toml: string): { ok: true; preamble: string; rules: { id: string; block: string }[] } | { ok: false; reason: string } {
  const parts = toml.split(/^(?=\[\[rules\]\]\s*$)/m);
  const preamble = parts[0]!.startsWith("[[rules]]") ? "" : parts.shift()!;
  const rules: { id: string; block: string }[] = [];
  const seen = new Set<string>();
  for (const block of parts) {
    const ids = [...block.matchAll(/^id\s*=\s*"([^"]*)"\s*$/gm)].map((m) => m[1]!);
    if (ids.length !== 1) return { ok: false, reason: `a [[rules]] block has ${ids.length} ids` };
    if (seen.has(ids[0]!)) return { ok: false, reason: `rule id ${ids[0]!} is repeated` };
    seen.add(ids[0]!);
    rules.push({ id: ids[0]!, block });
  }
  return { ok: true, preamble, rules };
}

/**
 * Locate a Go string of exactly `expected`'s bytes in an ELF64 little-endian binary: the bytes must occur exactly once, and exactly
 * one 16-byte string header {virtual address, length} must reference them with length === expected.length (so the embedded
 * string is neither longer nor shorter). Returns the embedded bytes as the header describes them.
 */
export function embeddedGoString(bin: Buffer, expected: Buffer): { ok: true; embedded: Buffer; vaddr: bigint } | { ok: false; reason: string } {
  if (bin.length < 64 || bin.readUInt32BE(0) !== 0x7f454c46 || bin[4] !== 2 || bin[5] !== 1) return { ok: false, reason: "not an ELF64 little-endian binary" };
  const offs: number[] = [];
  for (let i = bin.indexOf(expected); i !== -1; i = bin.indexOf(expected, i + 1)) offs.push(i);
  if (offs.length !== 1) return { ok: false, reason: `the config bytes occur ${offs.length} times in the binary (expected exactly once)` };
  const off = offs[0]!;
  const phoff = Number(bin.readBigUInt64LE(0x20));
  const phentsize = bin.readUInt16LE(0x36);
  const phnum = bin.readUInt16LE(0x38);
  let vaddr: bigint | null = null;
  for (let i = 0; i < phnum; i++) {
    const p = phoff + i * phentsize;
    if (bin.readUInt32LE(p) !== 1) continue; // PT_LOAD
    const o = Number(bin.readBigUInt64LE(p + 8));
    const fs = Number(bin.readBigUInt64LE(p + 32));
    if (off >= o && off < o + fs) vaddr = bin.readBigUInt64LE(p + 16) + BigInt(off - o);
  }
  if (vaddr === null) return { ok: false, reason: "the config bytes are not inside a loadable segment" };
  const ptr = Buffer.alloc(8);
  ptr.writeBigUInt64LE(vaddr);
  const refs: number[] = [];
  for (let i = bin.indexOf(ptr); i !== -1; i = bin.indexOf(ptr, i + 1)) refs.push(i);
  const headers = refs.filter((r) => r + 16 <= bin.length && bin.readBigUInt64LE(r + 8) === BigInt(expected.length));
  if (headers.length !== 1 || refs.length !== 1)
    return { ok: false, reason: `${refs.length} reference(s) to the config address, ${headers.length} with length ${expected.length} (expected exactly one string header)` };
  return { ok: true, embedded: bin.subarray(off, off + Number(bin.readBigUInt64LE(headers[0]! + 8))), vaddr };
}
