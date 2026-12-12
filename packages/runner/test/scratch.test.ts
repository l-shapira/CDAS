import { testTempPath } from "../../store/test/helpers.js";
import { existsSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { join, parse } from "node:path";
import { describe, expect, it } from "vitest";
import { sha256Hex } from "@cdas/core";
import { createWorkspace, WorkspaceError } from "../src/index.js";

const BASE = testTempPath(import.meta.url, "runner-scratch");
mkdirSync(BASE, { recursive: true });

function repo(): { root: string; files: { path: string; sha256: string }[] } {
  const root = mkdtempSync(join(BASE, "repo-"));
  writeFileSync(join(root, "a.js"), "1\n");
  return { root, files: [{ path: "a.js", sha256: sha256Hex(Buffer.from("1\n")) }] };
}
const scratch = (): string => { const d = mkdtempSync(join(BASE, "scratch-")); return d; };
const make = (r: ReturnType<typeof repo>, parent: string, name = "w1") => createWorkspace({ root: r.root, files: r.files, parent, name });
const refused = (f: () => unknown): string => {
  try { f(); } catch (e) { if (e instanceof WorkspaceError) return `${e.code}: ${e.message}`; throw e; }
  throw new Error("expected the workspace to be refused");
};

describe("scratch parent is validated on the real filesystem", () => {
  it("does not copy non-allowlisted codebase files even when supplied by a legacy binding", () => {
    const r = repo();
    const excluded = join(r.root, "case.db");
    writeFileSync(excluded, "case data");
    const parent = scratch();
    const w = createWorkspace({
      root: r.root,
      files: [...r.files, { path: "case.db", sha256: sha256Hex(Buffer.from("case data")) }],
      parent,
      name: "allowlist-copy",
    });
    expect(w.file_count).toBe(1);
    expect(existsSync(join(w.dir, "case.db"))).toBe(false);
    w.destroy();
  });

  it.skipIf(process.platform !== "win32" || parse(process.cwd()).root.toLowerCase() === parse(BASE).root.toLowerCase())("accepts external scratch on a different Windows drive", () => {
    const w = createWorkspace({ root: process.cwd(), files: [], parent: scratch(), name: "cross-drive" });
    expect(w.file_count).toBe(0);
    w.destroy();
  });
  it("accepts a real directory outside the reviewed tree", () => {
    const w = make(repo(), scratch());
    expect(w.file_count).toBe(1);
    w.destroy();
  });

  it("refuses a parent inside the reviewed tree (lexical)", () => {
    const r = repo();
    const inside = join(r.root, "scratch");
    mkdirSync(inside);
    expect(refused(() => make(r, inside))).toMatch(/PARENT_INVALID/);
  });

  it("refuses a parent that is a junction/symlink, even to a safe place", () => {
    const r = repo();
    const real = scratch();
    const link = join(BASE, `link-${Date.now()}`);
    symlinkSync(real, link, "junction");
    expect(refused(() => make(r, link))).toMatch(/symlink or junction/);
  });

  it("refuses a parent that resolves into the reviewed tree through a link in its ancestry", () => {
    const r = repo();
    const sub = join(r.root, "inner");
    mkdirSync(sub);
    const link = join(BASE, `anc-${Date.now()}`);
    symlinkSync(r.root, link, "junction");
    const viaLink = join(link, "inner");
    expect(refused(() => make(r, viaLink))).toMatch(/inside the reviewed tree/);
  });

  it("refuses a missing parent and a parent that is a file", () => {
    const r = repo();
    expect(refused(() => make(r, join(BASE, "does-not-exist-xyz")))).toMatch(/does not exist/);
    const f = join(BASE, `file-${Date.now()}`);
    writeFileSync(f, "x");
    expect(refused(() => make(r, f))).toMatch(/not a directory/);
  });

  it("refuses a workspace name that is already taken, including a pre-planted junction (never adopted)", () => {
    const r = repo();
    const parent = scratch();
    const elsewhere = scratch();
    symlinkSync(elsewhere, join(parent, "taken"), "junction");
    expect(refused(() => make(r, parent, "taken"))).toMatch(/already exists/);
    mkdirSync(join(parent, "dir"));
    expect(refused(() => make(r, parent, "dir"))).toMatch(/already exists/);
  });

  it("a created workspace resolves to exactly <parent>/<name> and is cleaned up by destroy", () => {
    const parent = scratch();
    const w = make(repo(), parent, "ok1");
    expect(w.dir.toLowerCase()).toBe(join(parent, "ok1").toLowerCase());
    w.destroy();
  });
});
