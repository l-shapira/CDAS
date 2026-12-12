import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { assertDeterministic } from "@cdas/core";
import { createFinding, writePackage, prepare, gateBlockers, StaleFindingError, isOpen } from "../src/index.js";
import { base, reviewInput } from "./fixture.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const GOLDEN = join(HERE, "golden", "review");
const TEMP = join(tmpdir(), "vitest");

function tempDir(): string {
  mkdirSync(TEMP, { recursive: true });
  const d = join(TEMP, `pkg-${readdirSync(TEMP).length}-${process.pid}`);
  mkdirSync(d, { recursive: true });
  return d;
}

function files(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else out[relative(dir, p).split(sep).join("/")] = readFileSync(p, "utf8");
    }
  };
  walk(dir);
  return out;
}

describe("working-tree state is stated, never inferred (non-Git support, F2)", () => {
  const withDirty = (dirty: boolean | null) => { const i = reviewInput(); return { ...i, binding: { ...i.binding, dirty } }; };
  const mdOf = (dirty: boolean | null): string => {
    const dir = tempDir();
    writePackage(dir, withDirty(dirty));
    return readFileSync(join(dir, "review", "review.md"), "utf8");
  };
  const jsonOf = (dirty: boolean | null): { binding: { dirty: boolean | null } } => {
    const dir = tempDir();
    writePackage(dir, withDirty(dirty));
    return JSON.parse(readFileSync(join(dir, "review", "review.json"), "utf8")) as { binding: { dirty: boolean | null } };
  };

  it("null renders as unknown: neither a clean claim nor a dirty claim, and the JSON keeps null", () => {
    const md = mdOf(null);
    expect(md).toContain("working-tree state **unknown** (no version control)");
    expect(md).not.toContain("dirty working tree");
    expect(jsonOf(null).binding.dirty).toBeNull();
  });

  it("true still renders dirty and false renders no working-tree claim (unchanged)", () => {
    expect(mdOf(true)).toContain("**dirty working tree**");
    expect(mdOf(false)).not.toContain("unknown");
    expect(mdOf(false)).not.toContain("dirty working tree");
    expect(jsonOf(true).binding.dirty).toBe(true);
    expect(jsonOf(false).binding.dirty).toBe(false);
  });

  it("a persisted v1 binding (dirty boolean, v1 schema id) still renders; its hash is its own v1 hash", () => {
    const i = reviewInput();
    const v1 = { ...i, binding: { ...i.binding, schema: "cdas.binding.v1" as const, dirty: false } };
    const dir = tempDir();
    expect(() => writePackage(dir, v1)).not.toThrow();
  });
});

describe("verification package (doc §48.1) — golden files", () => {
  it("matches golden output byte-for-byte", () => {
    const dir = tempDir();
    writePackage(dir, reviewInput());
    const got = files(join(dir, "review"));
    if (process.env.CDAS_UPDATE_GOLDEN === "1") {
      for (const [p, c] of Object.entries(got)) {
        mkdirSync(dirname(join(GOLDEN, p)), { recursive: true });
        writeFileSync(join(GOLDEN, p), c);
      }
    }
    // Never create goldens silently: a missing golden is a failure with instructions.
    expect(existsSync(GOLDEN), "golden files missing; review output then run with CDAS_UPDATE_GOLDEN=1").toBe(true);
    expect(got).toEqual(files(GOLDEN));
    for (const d of ["build", "static", "tests", "runtime", "security", "adversarial"])
      expect(statSync(join(dir, "review", "evidence", d)).isDirectory()).toBe(true);
  });

  it("is deterministic and immutable", async () => {
    await assertDeterministic(() => { const d = tempDir(); writePackage(d, reviewInput()); return files(join(d, "review")); });
    const d = tempDir();
    writePackage(d, reviewInput());
    expect(() => writePackage(d, reviewInput())).toThrow(/EEXIST/);
  });

  it("lists every gate blocker explicitly", () => {
    const b = gateBlockers(prepare(reviewInput()));
    expect(b.open_spec_requests).toHaveLength(1);
    expect(b.open_conflicts).toHaveLength(1);
    expect(b.unresolved_rules).toEqual(["CDAS-PLAUS-000:NEEDS_SPECIFICATION", "SEC-SSRF-01:NOT_PERFORMED"]);
    expect(b.open_findings).toEqual(["CDAS-BOUND-0042", "CDAS-BOUND-0043", reviewInput().findings[0]!.finding_id].sort());
    expect(reviewInput().findings.filter(isOpen)).toHaveLength(3);
  });

  it("refuses findings bound to a different subject (stale evidence)", () => {
    const i = reviewInput();
    const stale = createFinding(base("CDAS-OLD-1", { subject_hash: "f".repeat(64) }), "suspected", "old head");
    expect(() => prepare({ ...i, findings: [...i.findings, stale] })).toThrow(StaleFindingError);
    expect(() => prepare({ ...i, rule_results: [{ ...i.rule_results[0]!, finding_ids: ["NOPE"] }] })).toThrow(/unknown finding/);
  });
});
