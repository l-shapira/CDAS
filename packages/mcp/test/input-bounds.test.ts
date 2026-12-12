import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// Every text, list and map a tool accepts must have a limit, so one oversized call cannot exhaust memory or the run log.
const SERVER = new URL("../src/server.ts", import.meta.url);

describe("tool input bounds", () => {
  const lines = readFileSync(SERVER, "utf8").split("\n");
  const schemaLines = lines.map((text, i) => ({ text, n: i + 1 })).filter((l) => /\bz\.(string|array|record)\(/.test(l.text) && !l.text.trim().startsWith("//"));

  it("finds the tool schemas", () => {
    expect(schemaLines.length).toBeGreaterThan(30);
  });

  it("every z.string() has max, regex, length or an enum", () => {
    const bad = schemaLines.filter((l) => /\bz\.string\(\)/.test(l.text) && !/\.(max|regex|length)\(/.test(l.text));
    expect(bad.map((l) => `server.ts:${l.n} ${l.text.trim()}`)).toEqual([]);
  });

  it("every z.array() has a max", () => {
    // a multi-line array (z.array(z.strictObject({ ... }))) carries its .max( on the closing line
    const bad = schemaLines.filter((l) => /\bz\.array\(/.test(l.text) && !/\.max\(/.test(l.text) && !/z\.array\(z\.strictObject\(\{\s*$/.test(l.text));
    expect(bad.map((l) => `server.ts:${l.n} ${l.text.trim()}`)).toEqual([]);
    const objectArrays = lines.filter((l) => /\}\)\)\.max\(/.test(l));
    expect(objectArrays.length).toBeGreaterThan(0);
  });

  it("every record has a key limit", () => {
    const bad = schemaLines.filter((l) => /\bz\.record\(/.test(l.text) && !(/z\.record\(z\.string\(\)\.min\(1\)\.max\(\d+\)/.test(l.text) && /\.refine\(/.test(l.text)));
    expect(bad.map((l) => `server.ts:${l.n} ${l.text.trim()}`)).toEqual([]);
  });
});
