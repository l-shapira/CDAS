import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { FileTooLargeError, readBytesBounded, readJsonBounded, readTextBounded } from "../src/bounded-read.js";

// Scratch files live in the OS temp folder (inside the sandbox when run through cdas_test) and are removed afterwards.
const dir = mkdtempSync(join(tmpdir(), "bounded-read-"));
afterAll(() => { rmSync(dir, { recursive: true, force: true }); });
const file = (name: string, body: string): string => { const p = join(dir, name); writeFileSync(p, body); return p; };

describe("size-limited reads", () => {
  it("reads a file within the limit", () => {
    expect(readTextBounded(file("a.txt", "hello"), 5)).toBe("hello");
    expect(readJsonBounded(file("a.json", '{"a":1}'))).toEqual({ a: 1 });
    expect(readBytesBounded(file("a.bin", "xy"), 2).length).toBe(2);
  });

  it("refuses a file over the limit before reading it, with a message that says what to do", () => {
    const p = file("big.txt", "x".repeat(11));
    expect(() => readTextBounded(p, 10)).toThrow(FileTooLargeError);
    expect(() => readTextBounded(p, 10)).toThrow(/limit for this kind of file is 10/);
    expect(() => readBytesBounded(p, 10)).toThrow(FileTooLargeError);
    expect(() => readJsonBounded(p, 10)).toThrow(FileTooLargeError);
  });

  it("keeps the normal errors: a missing file is ENOENT and bad JSON is a SyntaxError", () => {
    expect(() => readTextBounded(join(dir, "missing.txt"))).toThrow(/ENOENT/);
    expect(() => readJsonBounded(file("bad.json", "{nope"))).toThrow(SyntaxError);
  });

  it("rejects a bad path or a bad limit", () => {
    expect(() => readTextBounded("")).toThrow(TypeError);
    expect(() => readTextBounded("a\0b")).toThrow(TypeError);
    expect(() => readTextBounded("x".repeat(5000))).toThrow(TypeError);
    expect(() => readTextBounded(file("c.txt", "c"), 0)).toThrow(TypeError);
    expect(() => readTextBounded(file("d.txt", "d"), 1.5)).toThrow(TypeError);
    expect(() => readTextBounded(file("e.txt", "e"), Number.NaN)).toThrow(TypeError);
  });
});
