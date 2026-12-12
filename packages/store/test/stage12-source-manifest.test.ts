import { existsSync, mkdirSync, rmSync, writeFileSync, chmodSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { testTempPath } from "./helpers.js";
import {
  buildSourceManifest,
  verifySourceManifest,
  assertSourceDigestUnchanged,
  normalizeRelativePath,
  SourceManifestError,
} from "../src/sourceManifest.js";

const FIXTURE_DIR = testTempPath(import.meta.url, "stage12-manifest-fixture");

describe("Stage 12 Non-Git Source Manifest (cdas.source_manifest.v1)", () => {
  beforeEach(() => {
    if (existsSync(FIXTURE_DIR)) rmSync(FIXTURE_DIR, { recursive: true, force: true });
    mkdirSync(FIXTURE_DIR, { recursive: true });
  });

  afterEach(() => {
    if (existsSync(FIXTURE_DIR)) rmSync(FIXTURE_DIR, { recursive: true, force: true });
  });

  it("builds a schema-valid deterministic manifest with sorted ordinal paths", () => {
    writeFileSync(join(FIXTURE_DIR, "z_file.ts"), "content z");
    writeFileSync(join(FIXTURE_DIR, "a_file.ts"), "content a");
    mkdirSync(join(FIXTURE_DIR, "sub"), { recursive: true });
    writeFileSync(join(FIXTURE_DIR, "sub", "m_file.ts"), "content m");

    const { manifest, sourceDigest } = buildSourceManifest(FIXTURE_DIR);
    expect(manifest.schemaVersion).toBe("cdas.source_manifest.v1");
    expect(manifest.sourceMode).toBe("LOCAL_SNAPSHOT");
    expect(manifest.entries.length).toBe(3);

    // Bytewise ordinal sort verification: a_file.txt < sub/m_file.txt < z_file.txt
    expect(manifest.entries[0]?.path).toBe("a_file.ts");
    expect(manifest.entries[1]?.path).toBe("sub/m_file.ts");
    expect(manifest.entries[2]?.path).toBe("z_file.ts");

    expect(sourceDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(verifySourceManifest(FIXTURE_DIR, manifest, sourceDigest)).toBe(true);
  });

  it("changing one file content changes the sourceDigest", () => {
    writeFileSync(join(FIXTURE_DIR, "file1.ts"), "initial content");
    const run1 = buildSourceManifest(FIXTURE_DIR);

    writeFileSync(join(FIXTURE_DIR, "file1.ts"), "modified content");
    const run2 = buildSourceManifest(FIXTURE_DIR);

    expect(run1.sourceDigest).not.toBe(run2.sourceDigest);
  });

  it("adding an in-scope untracked file changes the sourceDigest", () => {
    writeFileSync(join(FIXTURE_DIR, "file1.ts"), "content 1");
    const run1 = buildSourceManifest(FIXTURE_DIR);

    writeFileSync(join(FIXTURE_DIR, "file2.ts"), "content 2");
    const run2 = buildSourceManifest(FIXTURE_DIR);

    expect(run1.sourceDigest).not.toBe(run2.sourceDigest);
  });

  it("binds Python-only and mixed-language source bytes into the same deterministic snapshot", () => {
    mkdirSync(join(FIXTURE_DIR, "src"), { recursive: true });
    writeFileSync(join(FIXTURE_DIR, "src", "app.py"), "def handler(): return 1\n");
    const pythonOnly = buildSourceManifest(FIXTURE_DIR);
    expect(pythonOnly.manifest.entries.map((entry) => entry.path)).toContain("src/app.py");

    writeFileSync(join(FIXTURE_DIR, "src", "index.ts"), "export const x = 1;\n");
    const mixed = buildSourceManifest(FIXTURE_DIR);
    expect(mixed.manifest.entries.map((entry) => entry.path)).toEqual(["src/app.py", "src/index.ts"]);
    expect(mixed.sourceDigest).not.toBe(pythonOnly.sourceDigest);
    expect(verifySourceManifest(FIXTURE_DIR, mixed.manifest, mixed.sourceDigest)).toBe(true);
  });

  it("does not read or bind data artifacts outside the accepted codebase allowlist", () => {
    writeFileSync(join(FIXTURE_DIR, "src.ts"), "export const x = 1;\n");
    const before = buildSourceManifest(FIXTURE_DIR);
    writeFileSync(join(FIXTURE_DIR, "large.db"), "database bytes are out of review scope");
    writeFileSync(join(FIXTURE_DIR, "archive.bin"), "binary bytes are out of review scope");
    const after = buildSourceManifest(FIXTURE_DIR);
    expect(after.manifest.entries.map((entry) => entry.path)).toEqual(["src.ts"]);
    expect(after.sourceDigest).toBe(before.sourceDigest);
  });

  it("does not bind a symlink whose path is outside the accepted codebase allowlist", () => {
    writeFileSync(join(FIXTURE_DIR, "src.ts"), "export const x = 1;\\n");
    writeFileSync(join(FIXTURE_DIR, "payload.db"), "database bytes");
    try {
      symlinkSync("payload.db", join(FIXTURE_DIR, "payload.bin"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EPERM") return; // Windows without Developer Mode/elevation.
      throw error;
    }
    const { manifest } = buildSourceManifest(FIXTURE_DIR);
    expect(manifest.entries.map((entry) => entry.path)).toEqual(["src.ts"]);
  });

  it("deleting an in-scope file changes the sourceDigest", () => {
    writeFileSync(join(FIXTURE_DIR, "file1.ts"), "content 1");
    writeFileSync(join(FIXTURE_DIR, "file2.ts"), "content 2");
    const run1 = buildSourceManifest(FIXTURE_DIR);

    rmSync(join(FIXTURE_DIR, "file2.ts"));
    const run2 = buildSourceManifest(FIXTURE_DIR);

    expect(run1.sourceDigest).not.toBe(run2.sourceDigest);
  });

  it("rejects path traversal and invalid relative paths", () => {
    expect(() => buildSourceManifest("relative/path/not/absolute")).toThrow(SourceManifestError);
    expect(() => buildSourceManifest(join(FIXTURE_DIR, "non-existent-sub-dir"))).toThrow(SourceManifestError);
    expect(() => normalizeRelativePath("../escaped")).toThrow(SourceManifestError);
    expect(() => normalizeRelativePath("foo/../../escaped")).toThrow(SourceManifestError);
  });

  it("detects concurrent mutation during two-pass snapshot scan when file content mutates", () => {
    writeFileSync(join(FIXTURE_DIR, "concurrent.ts"), "v1");
    expect(() =>
      buildSourceManifest(FIXTURE_DIR, {
        _testHook: (pass) => {
          if (pass === 2) {
            writeFileSync(join(FIXTURE_DIR, "concurrent.ts"), "v2-mutated-concurrently");
          }
        },
      }),
    ).toThrow(/SNAPSHOT_MUTATION_DETECTED/);
  });

  it("detects concurrent mutation during two-pass snapshot scan when mode mutates", () => {
    writeFileSync(join(FIXTURE_DIR, "mode_test.ts"), "mode content");
    expect(() =>
      buildSourceManifest(FIXTURE_DIR, {
        _testHook: (pass) => {
          if (pass === 2) {
            chmodSync(join(FIXTURE_DIR, "mode_test.ts"), 0o444);
          }
        },
      }),
    ).toThrow(/SNAPSHOT_MUTATION_DETECTED/);
  });

  it("detects concurrent deletion during two-pass snapshot scan", () => {
    writeFileSync(join(FIXTURE_DIR, "del1.ts"), "c1");
    writeFileSync(join(FIXTURE_DIR, "del2.ts"), "c2");
    expect(() =>
      buildSourceManifest(FIXTURE_DIR, {
        _testHook: (pass) => {
          if (pass === 2) {
            rmSync(join(FIXTURE_DIR, "del2.ts"));
          }
        },
      }),
    ).toThrow(/SNAPSHOT_MUTATION_DETECTED/);
  });

  it("detects concurrent addition during two-pass snapshot scan", () => {
    writeFileSync(join(FIXTURE_DIR, "initial.ts"), "c1");
    expect(() =>
      buildSourceManifest(FIXTURE_DIR, {
        _testHook: (pass) => {
          if (pass === 2) {
            writeFileSync(join(FIXTURE_DIR, "added.ts"), "c2");
          }
        },
      }),
    ).toThrow(/SNAPSHOT_MUTATION_DETECTED/);
  });

  it("assertSourceDigestUnchanged passes when unchanged and throws SNAPSHOT_MUTATION_DETECTED upon mutation", () => {
    writeFileSync(join(FIXTURE_DIR, "stable.ts"), "stable content");
    const { sourceDigest } = buildSourceManifest(FIXTURE_DIR);

    expect(() => assertSourceDigestUnchanged(FIXTURE_DIR, sourceDigest)).not.toThrow();

    // Mutate file
    writeFileSync(join(FIXTURE_DIR, "stable.ts"), "modified content");
    expect(() => assertSourceDigestUnchanged(FIXTURE_DIR, sourceDigest)).toThrow(SourceManifestError);
    expect(() => assertSourceDigestUnchanged(FIXTURE_DIR, sourceDigest)).toThrow(/SNAPSHOT_MUTATION_DETECTED/);
  });
});
