import { mkdtempSync, mkdirSync, readFileSync, readdirSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { testTempRoot } from "./helpers.js";
import { captureTree } from "../src/intake.js";
import { buildSourceManifest, verifySourceManifest } from "../src/sourceManifest.js";
import { createWorkspace } from "../../runner/src/workspace.js";
import { sha256Hex } from "@cdas/core";

const base = mkdtempSync(join(testTempRoot(import.meta.url), "archfix-integrity-"));
afterAll(() => rmSync(base, { recursive: true, force: true }));
const fixture = (name: string) => { const p = join(base, name); mkdirSync(p); return p; };

describe("ARCHFIX filesystem evidence integrity (real isolated filesystem)", () => {
  it("F01/F05/F07 intake, manifest and copied evidence have identical accepted identities", () => {
    const root = fixture("identities");
    writeFileSync(join(root, "index.ts"), "export const value = 7;\n");
    writeFileSync(join(root, "package.json"), '{"name":"fixture"}');
    writeFileSync(join(root, "excluded.bin"), "out of scope");
    const intake = captureTree(root);
    const source = buildSourceManifest(root);
    const identities = source.manifest.entries.map((e) => { if (e.entryType !== "FILE") throw new Error("unexpected link"); return { path: e.path, sha256: e.contentDigest }; });
    expect(identities).toEqual(intake.included.files);
    expect(verifySourceManifest(root, source.manifest, source.sourceDigest)).toBe(true);
    const workspace = createWorkspace({ root, files: identities, parent: base, name: "identity-copy" });
    try {
      expect(readdirSync(workspace.dir).sort()).toEqual(["index.ts", "package.json"]);
      for (const file of identities) expect(sha256Hex(readFileSync(join(workspace.dir, file.path)))).toBe(file.sha256);
    } finally { workspace.destroy(); }
  });
  it("F02/F03 excluded dangling symlinks and ordinary files are neither hashed nor copied", () => {
    const root = fixture("excluded");
    writeFileSync(join(root, "index.ts"), "export {};\n");
    const before = buildSourceManifest(root);
    writeFileSync(join(root, "ordinary.bin"), "excluded bytes");
    // A dangling link cannot be read or hashed successfully. Its excluded path must be rejected first.
    symlinkSync(join(base, "nonexistent-target"), join(root, "excluded.bin"), "junction");
    const intake = captureTree(root);
    const after = buildSourceManifest(root);
    expect(after.sourceDigest).toBe(before.sourceDigest);
    expect(intake.included.files.map((f) => f.path)).toEqual(["index.ts"]);
    const workspace = createWorkspace({ root, files: intake.included.files, parent: base, name: "excluded-copy" });
    try { expect(readdirSync(workspace.dir)).toEqual(["index.ts"]); } finally { workspace.destroy(); }
  });
  it("F04 refuses an accepted out-of-root junction in manifest, intake and workspace", () => {
    const root = fixture("containment"); const outside = fixture("outside");
    writeFileSync(join(outside, "secret.ts"), "outside source");
    symlinkSync(outside, join(root, "escape.ts"), "junction");
    expect(() => buildSourceManifest(root)).toThrow(/escapes source root/);
    // Intake binds the link text only; it must never follow the junction into outside source.
    const intake = captureTree(root);
    expect(intake.included.files).toEqual([{ path: "escape.ts", sha256: sha256Hex(`symlink:${readlinkSync(join(root, "escape.ts"))}`) }]);
    expect(() => createWorkspace({ root, files: [{ path: "escape.ts/secret.ts", sha256: sha256Hex("outside source") }], parent: base, name: "escape-copy" })).toThrow();
  });
  it("F08 refuses successful verification and copying after source identity changes", () => {
    const root = fixture("failed-integrity"); writeFileSync(join(root, "index.ts"), "export const n = 1;");
    const source = buildSourceManifest(root); const intake = captureTree(root);
    writeFileSync(join(root, "index.ts"), "export const n = 2;");
    expect(verifySourceManifest(root, source.manifest, source.sourceDigest)).toBe(false);
    expect(() => createWorkspace({ root, files: intake.included.files, parent: base, name: "changed-copy" })).toThrow();
  });
});
