import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { gzipSync } from "node:zlib";

/** Test helpers for the Stage 9d dependency integrity gate: npm-style tarballs in a private cacache layout. */

/** A ustar archive with every entry under `package/`, as npm publishes. */
export function tarball(files: Record<string, string>, prefix = "package"): Buffer {
  const blocks: Buffer[] = [];
  for (const [p, c] of Object.entries(files)) {
    const body = Buffer.from(c);
    const h = Buffer.alloc(512);
    h.write(`${prefix}/${p}`, 0, 100, "utf8");
    h.write("0000644\0", 100); h.write("0000000\0", 108); h.write("0000000\0", 116);
    h.write(`${body.length.toString(8).padStart(11, "0")}\0`, 124);
    h.write("00000000000\0", 136);
    h.write("0", 156);
    h.write("ustar\0", 257); h.write("00", 263);
    h.write("        ", 148);
    let sum = 0;
    for (const b of h) sum += b;
    h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
    blocks.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

/** Puts a tarball in a cacache content-v2 layout and returns its sha512 SRI string. */
export function cacheTarball(cache: string, tgz: Buffer): string {
  const digest = createHash("sha512").update(tgz).digest();
  const hex = digest.toString("hex");
  const p = join(cache, "_cacache", "content-v2", "sha512", hex.slice(0, 2), hex.slice(2, 4), hex.slice(4));
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, tgz);
  return `sha512-${digest.toString("base64")}`;
}
