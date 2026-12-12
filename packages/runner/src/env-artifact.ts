import { createHash } from "node:crypto";
import { closeSync, openSync, readSync } from "node:fs";
import type { FetchItem } from "./env-fetch.js";
import { computeNugetFileContentHashHex } from "./env-nuget-lock.js";

export function hashArtifactFile(path: string, algorithm = "sha256"): string {
  const hash = createHash(algorithm);
  const buffer = Buffer.allocUnsafe(256 * 1024);
  const fd = openSync(path, "r");
  try {
    for (let n = readSync(fd, buffer); n > 0; n = readSync(fd, buffer)) hash.update(buffer.subarray(0, n));
    return hash.digest("hex");
  } finally {
    closeSync(fd);
  }
}

export function matchesArtifactDigest(path: string, item: FetchItem, actual: string): boolean {
  return actual === item.digest ||
    (item.kind === "nuget-package" && computeNugetFileContentHashHex(path) === item.digest);
}
