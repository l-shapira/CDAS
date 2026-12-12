import { readFileSync, statSync } from "node:fs";

/**
 * Size-limited file reads. A file that CDAS reads whole (a config, a lock, a record, a manifest) is checked against a
 * byte limit BEFORE it is read, so one huge or wrong file cannot exhaust memory. The error says what, why and what to do.
 * Source code, installed packages and archives are not read through these: they have their own limits (see limits.ts).
 */

export const MAX_JSON_FILE_BYTES = 16 * 1024 * 1024;
export const MAX_TEXT_FILE_BYTES = 64 * 1024 * 1024;
const MAX_PATH_CHARS = 4096;

export class FileTooLargeError extends Error {
  readonly code = "FILE_TOO_LARGE";
  constructor(readonly path: string, readonly maxBytes: number, readonly actualBytes: number) {
    super(`FILE_TOO_LARGE: ${path} is ${actualBytes} bytes; the limit for this kind of file is ${maxBytes}. `
      + "A file this large is not a normal configuration or record: check that the path is the right file, or remove or shrink it.");
    this.name = "FileTooLargeError";
  }
}

function checkArgs(path: unknown, maxBytes: unknown): asserts path is string {
  if (typeof path !== "string" || path.length === 0 || path.length > MAX_PATH_CHARS || path.includes("\0")) {
    throw new TypeError("readTextBounded needs a file path: a non-empty string of at most 4096 characters with no NUL character.");
  }
  if (typeof maxBytes !== "number" || !Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new TypeError("readTextBounded needs a positive whole number of bytes as its limit.");
  }
}

/** Read a UTF-8 file, refusing it when it is larger than maxBytes (checked before reading and again after, in case it grew). */
export function readTextBounded(path: string, maxBytes: number = MAX_TEXT_FILE_BYTES): string {
  checkArgs(path, maxBytes);
  const size = statSync(path).size; // a missing file throws ENOENT here, exactly as readFileSync would
  if (size > maxBytes) throw new FileTooLargeError(path, maxBytes, size);
  const text = readFileSync(path, "utf8");
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes > maxBytes) throw new FileTooLargeError(path, maxBytes, bytes);
  return text;
}

/** Read and parse a JSON file within a byte limit. A parse failure is the normal SyntaxError, so callers keep their messages. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function readJsonBounded<T = any>(path: string, maxBytes: number = MAX_JSON_FILE_BYTES): T {
  return JSON.parse(readTextBounded(path, maxBytes)) as T;
}

/** Read a file as bytes within a byte limit (same checks as readTextBounded). */
export function readBytesBounded(path: string, maxBytes: number = MAX_TEXT_FILE_BYTES): Buffer {
  checkArgs(path, maxBytes);
  const size = statSync(path).size;
  if (size > maxBytes) throw new FileTooLargeError(path, maxBytes, size);
  const bytes = readFileSync(path);
  if (bytes.length > maxBytes) throw new FileTooLargeError(path, maxBytes, bytes.length);
  return bytes;
}
