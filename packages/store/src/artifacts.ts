import { readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { z } from "zod";
import { DEFAULT_LIMITS, canonicalJson, enforceLimit, guardedMkdir, guardedRename, guardedWriteFile, sha256Hex } from "@cdas/core";

/**
 * Write → parse → schema-validate → cross-check → mark verified (doc §48.18 "Write then re-read").
 * A file does not count as evidence because it was written; only because it was read back and checked.
 */

export class ArtifactVerificationError extends Error {
  constructor(readonly path: string, readonly stage: "parse" | "schema" | "bytes" | "cross-check", message: string) {
    super(`artifact ${path} failed ${stage}: ${message}`);
    this.name = "ArtifactVerificationError";
  }
}

export interface VerifiedArtifact {
  path: string;
  sha256: string;
  verified: true;
}

export interface WriteOptions<T> {
  /** Refuse to overwrite (immutable records: receipts, decisions). */
  immutable?: boolean;
  /** Extra deterministic check against the source of truth; return an error message or null. */
  crossCheck?: (parsed: T) => string | null;
}

export function writeVerified<T>(path: string, value: T, schema: z.ZodType<T>, opts: WriteOptions<T> = {}): VerifiedArtifact {
  const pre = schema.safeParse(value);
  if (!pre.success) throw new ArtifactVerificationError(path, "schema", `refusing to write invalid value: ${pre.error.message}`);
  const text = `${canonicalJson(value)}\n`;
  guardedMkdir("artifacts.mkdir", dirname(path));
  // EEXIST on an immutable record is the protection working, so it is thrown as is, not retried.
  if (opts.immutable) writeFileSync(path, text, { encoding: "utf8", flag: "wx" });
  else {
    const tmp = `${path}.tmp`;
    guardedWriteFile("artifacts.write", tmp, text, "utf8");
    guardedRename("artifacts.publish", tmp, path);
  }
  return readVerified(path, schema, { expectedSha256: sha256Hex(text), ...(opts.crossCheck ? { crossCheck: opts.crossCheck } : {}) }).artifact;
}

export function readVerified<T>(
  path: string, schema: z.ZodType<T>,
  opts: { expectedSha256?: string; crossCheck?: (parsed: T) => string | null; maxBytes?: number } = {},
): { value: T; artifact: VerifiedArtifact } {
  enforceLimit({ ...DEFAULT_LIMITS, maxArtifactBytes: opts.maxBytes ?? DEFAULT_LIMITS.maxArtifactBytes },
    "maxArtifactBytes", statSync(path).size, `artifact ${path}`);
  const bytes = readFileSync(path);
  const sha256 = sha256Hex(bytes);
  if (opts.expectedSha256 !== undefined && sha256 !== opts.expectedSha256)
    throw new ArtifactVerificationError(path, "bytes", `sha256 ${sha256} != expected ${opts.expectedSha256}`);
  let raw: unknown;
  try {
    raw = JSON.parse(bytes.toString("utf8"));
  } catch (e) {
    throw new ArtifactVerificationError(path, "parse", (e as Error).message);
  }
  const parsed = schema.safeParse(raw);
  if (!parsed.success) throw new ArtifactVerificationError(path, "schema", parsed.error.message);
  if (`${canonicalJson(parsed.data)}\n` !== bytes.toString("utf8"))
    throw new ArtifactVerificationError(path, "bytes", "file is not in canonical form (unknown or reordered fields)");
  const err = opts.crossCheck?.(parsed.data) ?? null;
  if (err !== null) throw new ArtifactVerificationError(path, "cross-check", err);
  return { value: parsed.data, artifact: { path, sha256, verified: true } };
}
