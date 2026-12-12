import { createHash } from "node:crypto";
import { canonicalJson } from "./canonical.js";

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Hash of the canonical JSON form; the basis for all evidence/receipt hashes. */
export function hashJson(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}
