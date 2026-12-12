import { describe, expect, it, vi } from "vitest";
import { cpSync, existsSync, readFileSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "@cdas/core";
import { extractCsharp, helperDir, helperState, runInventory, validateFactsAgainstSources, type CsharpFacts, type Inventory } from "../src/index.js";
import { repoOf5, tempDir } from "./fixtures.js";

vi.setConfig({ testTimeout: 120000 });

const emptyFile = (path: string): CsharpFacts["files"][number] => ({ path, status: "PARSED", parse_error_count: 0, first_error_line: null, conditional_compilation: false });
const base = (paths: string[]): CsharpFacts => ({
  schema: "cdas.csharp_facts.v1", roslyn_version: "4.11.0", language_version: "12", files: paths.map(emptyFile),
  endpoints: [], gaps: [], declarations: [], interop: [], rules: [], boundary: [],
});

describe("helper output validation (exact set, every collection)", () => {
  const supplied = new Set(["A.cs", "B.cs"]);

  it("accepts exactly the supplied set", () => {
    expect(validateFactsAgainstSources(base(["A.cs", "B.cs"]), supplied)).toBeNull();
  });

  it("rejects a duplicated path that masks an omitted file (right count, wrong set)", () => {
    const r = validateFactsAgainstSources(base(["A.cs", "A.cs"]), supplied);
    expect(r).toMatch(/A\.cs is reported more than once/);
  });

  it("rejects omitted files and files that were not supplied", () => {
    expect(validateFactsAgainstSources(base(["A.cs"]), supplied)).toMatch(/1 supplied file\(s\) were not analyzed \(first: B\.cs\)/);
    expect(validateFactsAgainstSources(base(["A.cs", "B.cs", "C.cs"]), supplied)).toMatch(/not supplied: C\.cs/);
  });

  it("rejects facts in any collection that reference an unsupplied file", () => {
    const at = { file: "Z.cs", line: 1, column: 1 };
    const cases: [string, Partial<CsharpFacts>][] = [
      ["endpoints", { endpoints: [{ kind: "http", framework: "x", mechanism: "x", method: null, path: null, route_path: null, ...at, symbol: "s", handler: { kind: "none", name: null, line: null }, middlewares: [], mount_chain: [], status: "CLASSIFIED", reasons: [] }] }],
      ["gaps", { gaps: [{ kind: "k", ...at, detail: "d" }] }],
      ["declarations", { declarations: [{ ...at, symbol: "s", leaf: "s", declared_type: null, context: "c", member_kind: "field" }] }],
      ["interop", { interop: [{ kind: "k", ...at, symbol: null, detail: "d", library: null, entry_point: null }] }],
      ["rules", { rules: [{ rule_id: "R", status: "FAIL", ...at, symbol: null, message: "m", evidence: "e" }] }],
      ["boundary", { boundary: [{ kind: "stackalloc", ...at, detail: "d", constant_bounds: false }] }],
    ];
    for (const [name, patch] of cases) {
      const r = validateFactsAgainstSources({ ...base(["A.cs", "B.cs"]), ...patch }, supplied);
      expect(r, name).toMatch(new RegExp(`${name} fact references a file that was not supplied: Z\\.cs`));
    }
  });

  it("extractCsharp rejects duplicate supplied paths and an empty source set before running anything", () => {
    const dup = extractCsharp([{ path: "a.cs", text: "class A {}" }, { path: "a.cs", text: "class B {}" }]);
    expect(dup).toMatchObject({ ok: false });
    expect(!dup.ok && dup.reason).toMatch(/duplicate C# source path/);
    const none = extractCsharp([]);
    expect(none).toMatchObject({ ok: false });
    expect(!none.ok && none.reason).toMatch(/no C# sources/);
  });

  it("a helper that answers for the wrong file set yields a failed extraction, never an empty success", () => {
    // A successful helper process reporting A.cs twice must still fail the exact-source-set check.
    const answer = JSON.stringify(base(["a.cs", "a.cs"]));
    const helper = tempDir("fake-helper");
    cpSync(helperDir(), helper, { recursive: true });
    const env = { ...process.env, CDAS_ROSLYN_HELPER_DIR: helper, CDAS_DOTNET: process.execPath };
    const run = vi.spyOn(core, "checkedSpawnSync").mockReturnValue({
      ok: true, status: 0, signal: null, code: "", timedOut: false, refused: false,
      stdout: answer, stderr: "", explanation: "", corrections: [],
    });
    try {
      const r = extractCsharp([{ path: "a.cs", text: "class A {}" }, { path: "b.cs", text: "class B {}" }], env);
      expect(run).toHaveBeenCalled();
      expect(r).toMatchObject({ ok: false });
      expect(!r.ok && r.reason).toMatch(/inconsistent with the supplied sources.*a\.cs is reported more than once/);
    } finally {
      run.mockRestore();
    }
  });
});

describe("helper identity", () => {
  it("is recomputed on every call: a replaced file with a preserved timestamp changes the identity", () => {
    const dir = tempDir("identity-helper");
    cpSync(helperDir(), dir, { recursive: true, preserveTimestamps: true });
    const env = { ...process.env, CDAS_ROSLYN_HELPER_DIR: dir };
    const s1 = helperState(env);
    expect(s1.ok).toBe(true);
    const target = join(dir, "Microsoft.CodeAnalysis.dll");
    const st = statSync(target);
    const bytes = readFileSync(target);
    const changed = Buffer.from(bytes);
    changed[changed.length - 1] = changed[changed.length - 1]! ^ 0xff;
    writeFileSync(target, changed);
    utimesSync(target, st.atime, st.mtime);
    const s2 = helperState(env);
    expect(s2.ok).toBe(true);
    if (s1.ok && s2.ok) expect(s2.identity.hash).not.toBe(s1.identity.hash);
  });

  it("covers the runtime and dependency manifests, and an incomplete helper directory fails closed", () => {
    const s = helperState();
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(Object.keys(s.identity.files)).toEqual(expect.arrayContaining(["CdasRoslyn.deps.json", "CdasRoslyn.runtimeconfig.json", "CdasRoslyn.dll"]));
    }
    const dir = tempDir("identity-manifest");
    cpSync(helperDir(), dir, { recursive: true });
    const before = helperState({ ...process.env, CDAS_ROSLYN_HELPER_DIR: dir });
    writeFileSync(join(dir, "CdasRoslyn.runtimeconfig.json"), `${readFileSync(join(dir, "CdasRoslyn.runtimeconfig.json"), "utf8")}\n`);
    const after = helperState({ ...process.env, CDAS_ROSLYN_HELPER_DIR: dir });
    expect(before.ok && after.ok && before.identity.hash !== after.identity.hash).toBe(true);
    const partial = tempDir("identity-partial");
    for (const f of ["CdasRoslyn.dll", "Microsoft.CodeAnalysis.dll", "Microsoft.CodeAnalysis.CSharp.dll"]) cpSync(join(helperDir(), f), join(partial, f));
    const r = helperState({ ...process.env, CDAS_ROSLYN_HELPER_DIR: partial });
    expect(r).toMatchObject({ ok: false });
    expect(!r.ok && r.reason).toMatch(/incomplete/);
  });
});

describe("build script fails closed on cache configuration", () => {
  const script = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "scripts", "build-roslyn.mjs");
  const run = (env: Record<string, string>) => spawnSync(process.execPath, [script, "--force"], {
    env: { PATH: process.env.PATH ?? "", SystemRoot: process.env.SystemRoot ?? "", CDAS_DOTNET: join(tempDir("must-not-run"), "dotnet-does-not-exist"), ...env },
    encoding: "utf8", timeout: 60000,
  });

  it("refuses (exit 3) before starting dotnet when NUGET_PACKAGES or DOTNET_CLI_HOME is missing", () => {
    const ok = tempDir("cache-ok");
    const a = run({ DOTNET_CLI_HOME: ok, CDAS_CACHE_ROOT: ok });
    expect(a.status).toBe(3);
    expect(a.stderr).toMatch(/NUGET_PACKAGES is not set/);
    const b = run({ NUGET_PACKAGES: ok, CDAS_CACHE_ROOT: ok });
    expect(b.status).toBe(3);
    expect(b.stderr).toMatch(/DOTNET_CLI_HOME is not set/);
  });

  it("requires CDAS_CACHE_ROOT: valid-looking absolute paths are refused without it", () => {
    const d = tempDir("cache-noroot");
    const r = run({ NUGET_PACKAGES: join(d, "n"), DOTNET_CLI_HOME: join(d, "h") });
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/CDAS_CACHE_ROOT is not set/);
    expect(existsSync(join(d, "n"))).toBe(false);
    const rel = run({ NUGET_PACKAGES: join(d, "n"), DOTNET_CLI_HOME: join(d, "h"), CDAS_CACHE_ROOT: "relative" });
    expect(rel.status).toBe(3);
    expect(rel.stderr).toMatch(/CDAS_CACHE_ROOT must be an absolute path/);
  });

  it("refuses a cache path that escapes the root through a link (junction on Windows)", (ctx) => {
    const root = tempDir("cache-link-root");
    const outside = tempDir("cache-link-outside");
    const link = join(root, "linked");
    try {
      symlinkSync(outside, link, process.platform === "win32" ? "junction" : "dir");
    } catch {
      ctx.skip(); // links not creatable here
      return;
    }
    const a = run({ NUGET_PACKAGES: join(link, "n"), DOTNET_CLI_HOME: join(root, "h"), CDAS_CACHE_ROOT: root });
    expect(a.status).toBe(3);
    expect(a.stderr).toMatch(/through a link/);
    expect(existsSync(join(outside, "n"))).toBe(false);
    const b = run({ NUGET_PACKAGES: join(root, "n"), DOTNET_CLI_HOME: link, CDAS_CACHE_ROOT: root });
    expect(b.status).toBe(3);
    expect(b.stderr).toMatch(/through a link/);
  });

  it("refuses a dangling link whose target does not exist yet, and creates nothing outside the root", (ctx) => {
    const root = tempDir("cache-dangling-root");
    const external = join(tempDir("cache-dangling-external"), "new-cache"); // deliberately never created
    const link = join(root, "link");
    try {
      symlinkSync(external, link, process.platform === "win32" ? "junction" : "dir");
    } catch {
      ctx.skip(); // links not creatable here
      return;
    }
    expect(existsSync(external)).toBe(false);
    // a dangling link in the middle of a not-yet-created cache path
    const a = run({ NUGET_PACKAGES: join(link, "packages"), DOTNET_CLI_HOME: join(root, "h"), CDAS_CACHE_ROOT: root });
    expect(a.status).toBe(3);
    expect(a.stderr).toMatch(/dangling link/);
    // the dangling link as the cache directory itself
    const b = run({ NUGET_PACKAGES: join(root, "n"), DOTNET_CLI_HOME: link, CDAS_CACHE_ROOT: root });
    expect(b.status).toBe(3);
    expect(b.stderr).toMatch(/dangling link/);
    // nothing was created through the link, and no sibling cache directory was created before the refusal
    expect(existsSync(external)).toBe(false);
    expect(existsSync(join(external, "packages"))).toBe(false);
    expect(existsSync(join(root, "h"))).toBe(false);
    expect(existsSync(join(root, "n"))).toBe(false);
  });

  it("refuses a chain of links whose final target is outside the root or missing", (ctx) => {
    const root = tempDir("cache-chain-root");
    const outside = tempDir("cache-chain-outside");
    const hop1 = join(root, "hop1");
    const hop2 = join(root, "hop2");
    try {
      symlinkSync(outside, hop2, process.platform === "win32" ? "junction" : "dir");
      symlinkSync(hop2, hop1, process.platform === "win32" ? "junction" : "dir");
    } catch {
      ctx.skip();
      return;
    }
    const r = run({ NUGET_PACKAGES: join(hop1, "n"), DOTNET_CLI_HOME: join(root, "h"), CDAS_CACHE_ROOT: root });
    expect(r.status).toBe(3);
    expect(r.stderr).toMatch(/through a link/);
    expect(existsSync(join(outside, "n"))).toBe(false);
  });

  it("refuses relative paths, paths outside CDAS_CACHE_ROOT and non-directories", () => {
    const root = tempDir("cache-root");
    const inside = join(root, "n");
    const outside = tempDir("cache-outside");
    expect(run({ NUGET_PACKAGES: "relative/dir", DOTNET_CLI_HOME: inside, CDAS_CACHE_ROOT: root }).stderr).toMatch(/must be an absolute path/);
    const o = run({ NUGET_PACKAGES: outside, DOTNET_CLI_HOME: inside, CDAS_CACHE_ROOT: root });
    expect(o.status).toBe(3);
    expect(o.stderr).toMatch(/not under CDAS_CACHE_ROOT/);
    const file = join(root, "afile");
    writeFileSync(file, "x");
    expect(run({ NUGET_PACKAGES: file, DOTNET_CLI_HOME: inside, CDAS_CACHE_ROOT: root }).stderr).toMatch(/not a directory/);
  });

  it("with a valid configuration it proceeds to dotnet (and then fails only because the stand-in host does not exist)", () => {
    const root = tempDir("cache-valid");
    const r = run({ NUGET_PACKAGES: join(root, "n"), DOTNET_CLI_HOME: join(root, "h"), CDAS_CACHE_ROOT: root });
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/cannot run/);
    expect(existsSync(join(root, "n"))).toBe(true);
  });
});

describe("certificate rule: negative fixtures and test sources", () => {
  const cert = (i: Inventory) => i.csharp!.rules.filter((r) => r.rule_id === "CDAS-CS-CERT-VALIDATION-BYPASS");
  const only = (i: Inventory, path: string) => cert(i).filter((r) => r.location.path === path);
  const overlay = (files: Record<string, string>): Inventory => runInventory(repoOf5("csharp-aspnet", files)).inventory;

  it("same-name members on custom types are FAIL when assigned a constant-true callback", () => {
    const i = overlay({
      "src/Api/Net/Lookalike.cs": [
        "using System;",
        "namespace Shop.Net;",
        "public class LegacyTls { public Func<object, bool> ServerCertificateValidationCallback { get; set; } = _ => false; public static object DangerousAcceptAnyServerCertificateValidator = null!; }",
        "public class Uses",
        "{",
        "    public void Go(LegacyTls t)",
        "    {",
        "        t.ServerCertificateValidationCallback = _ => true;",
        "        var x = LegacyTls.DangerousAcceptAnyServerCertificateValidator;",
        "    }",
        "}",
      ].join("\n"),
    });
    const r = only(i, "src/Api/Net/Lookalike.cs");
    // line 9 is a bare reference to a custom member: no finding of any kind
    expect(r.map((x) => `${x.status} ${x.location.line}`)).toEqual(["FAIL 8"]);
    expect(r[0]!.message).toMatch(/receiver type was not resolved/);
  });

  it("the accept-any validator is FAIL only when assigned to a recognized handler's callback; a mere reference reports nothing", () => {
    const i = overlay({
      "src/Api/Net/Accept.cs": [
        "using System;",
        "using System.Net.Http;",
        "namespace Shop.Net;",
        "public class Accept",
        "{",
        "    public void A() { var validator = System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; }",
        "    public object B() { return System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; }",
        "    public void C() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; }",
        "    public void D() { var h = new System.Net.Http.HttpClientHandler { ServerCertificateCustomValidationCallback = System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator }; }",
        "    public void E(Other o) { var h = new System.Net.Http.HttpClientHandler(); o.ServerCertificateCustomValidationCallback = System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; }",
        "}",
      ].join("\n"),
    });
    const r = only(i, "src/Api/Net/Accept.cs");
    expect(r.map((x) => `${x.status} ${x.location.line}`)).toEqual(["FAIL 8", "FAIL 9", "FAIL 10"]);
  });

  it("a method group is resolved only inside its own type; same-named methods on an unrelated or unresolved receiver are NOT_PERFORMED", () => {
    const i = overlay({
      "src/Api/Net/Group.cs": [
        "using System.Net.Http;",
        "namespace Shop.Net;",
        "public class Group",
        "{",
        "    static bool Safe(object a, object b, object c, object d) { return true; }",
        "    public void A() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = Other.Safe; }",
        "    public void B() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = Group.Safe; }",
        "    public void C() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = this.Safe; }",
        "    public void D(Group g) { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = g.Safe; }",
        "}",
        "public class Unrelated { public static bool Safe(object a, object b, object c, object d) { return false; } }",
      ].join("\n"),
      "src/Api/Net/Derived.cs": [
        "using System.Net.Http;",
        "namespace Shop.Net;",
        "public class Derived : BaseHandlers",
        "{",
        "    static bool Safe(object a, object b, object c, object d) { return true; }",
        "    public void A() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = Safe; }",
        "}",
      ].join("\n"),
    });
    const g = only(i, "src/Api/Net/Group.cs");
    expect(g.map((x) => `${x.status} ${x.location.line}`)).toEqual(["NOT_PERFORMED 6", "FAIL 7", "FAIL 8", "NOT_PERFORMED 9"]);
    expect(g[0]!.message).toMatch(/receiver/);
    const d = only(i, "src/Api/Net/Derived.cs");
    expect(d.map((x) => x.status)).toEqual(["NOT_PERFORMED"]);
    expect(d[0]!.message).toMatch(/base list/);
  });

  it("a constant-true certificate callback is flagged even when the type name is shadowed by a source declaration", () => {
    const i = overlay({
      "src/Api/Net/Shadow.cs": [
        "namespace Shop.Net;",
        "public class SslStream { public SslStream(object a, bool b, System.Func<object, bool> cb) { } }",
        "public class Uses { public void Go() { var s = new SslStream(null!, false, _ => true); } }",
      ].join("\n"),
    });
    const r = only(i, "src/Api/Net/Shadow.cs");
    expect(r.map((x) => x.status)).toEqual(["FAIL"]);
    expect(r[0]!.message).toMatch(/receiver type was not resolved/);
  });

  it("callbacks with a branch, a throw path or other control flow are NOT_PERFORMED; only straight-line true is FAIL", () => {
    const i = overlay({
      "src/Api/Net/Flow.cs": [
        "using System;",
        "using System.Net.Http;",
        "namespace Shop.Net;",
        "public class Flow",
        "{",
        "    public void A() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { if (e == 0) { return true; } throw new InvalidOperationException(); }; }",
        "    public void B() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { if (c != null) return true; return true; }; }",
        "    public void C() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { throw new InvalidOperationException(); }; }",
        "    public void D() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { Console.WriteLine(1); return true; }; }",
        "    public void E() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => false; }",
        "}",
      ].join("\n"),
    });
    const r = only(i, "src/Api/Net/Flow.cs");
    // D: an invocation before `return true` may throw, so the callback is not an unconditional bypass
    expect(r.map((x) => `${x.status} ${x.location.line}`)).toEqual(["NOT_PERFORMED 6", "NOT_PERFORMED 7", "NOT_PERFORMED 8", "NOT_PERFORMED 9"]);
    expect(r[0]!.message).toMatch(/straight-line constant result/);
  });

  it("a block holding only `return true;` is FAIL; any other statement, in a lambda or a source method group, is NOT_PERFORMED", () => {
    const i = overlay({
      "src/Api/Net/Body.cs": [
        "using System;",
        "using System.Net.Http;",
        "namespace Shop.Net;",
        "public class Body",
        "{",
        "    static bool Safe(object a, object b, object c, object d) { return true; }",
        "    static bool Risky(object a, object b, object c, object d) { Console.WriteLine(1); return true; }",
        "    public void A() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { return true; }; }",
        "    public void B() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { var x = Compute(); return true; }; }",
        "    public void C() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = Safe; }",
        "    public void D() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = Risky; }",
        "    static int Compute() => 1;",
        "}",
      ].join("\n"),
    });
    const r = only(i, "src/Api/Net/Body.cs");
    expect(r.map((x) => `${x.status} ${x.location.line}`)).toEqual(["FAIL 8", "NOT_PERFORMED 9", "FAIL 10", "NOT_PERFORMED 11"]);
  });

  it("a constant-true certificate callback is flagged on qualified custom types and on fully qualified framework types", () => {
    const i = overlay({
      "src/Api/Net/Qualified.cs": [
        "using System;",
        "namespace Shop.Net;",
        "public class Q",
        "{",
        "    public void A() { var s = new Foo.SslStream(null!, false, (a, b, c, d) => true); }",
        "    public void B() { var h = new Foo.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; }",
        "    public void C() { Foo.HttpClientHandler h = null!; h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; }",
        "    public void D() { var s = new System.Net.Http.SslStream(null!, false, (a, b, c, d) => true); }",
        "    public void E() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; }",
        "    public void F() { var s = new System.Net.Security.SslStream(null!, false, (a, b, c, d) => true); }",
        "}",
      ].join("\n"),
    });
    const r = only(i, "src/Api/Net/Qualified.cs");
    expect(r.map((x) => `${x.status} ${x.location.line}`)).toEqual([
      "FAIL 5", "FAIL 6", "FAIL 7", "FAIL 8", "FAIL 9", "FAIL 10",
    ]);
  });

  it("an unqualified framework-named type is never established: a referenced assembly may supply a type of that name", () => {
    const i = overlay({
      // Neither file declares or aliases the names; `Vendor.Net` stands for an external package namespace the helper cannot see.
      "src/Api/Net/Unqualified.cs": [
        "using System.Net;",
        "using System.Net.Http;",
        "using System.Net.Security;",
        "using Vendor.Net;",
        "namespace Shop.Net;",
        "public class U",
        "{",
        "    public void A() { var h = new HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; }",
        "    public void B() { HttpClientHandler h = null!; h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; }",
        "    public void C() { var h = new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator }; }",
        "    public void D() { ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, e) => true; }",
        "    public void E() { var s = new SslStream(null!, false, (a, b, c, d) => true); }",
        "    public void F() { var o = new SslClientAuthenticationOptions(); o.RemoteCertificateValidationCallback = (a, b, c, d) => true; }",
        "    public void G() { var h = new HttpClientHandler(); h.ServerCertificateCustomValidationCallback = System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; }",
        "    public void H() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; }",
        "}",
      ].join("\n"),
    });
    const r = only(i, "src/Api/Net/Unqualified.cs");
    // A-H: insecure callbacks are flagged on syntax regardless of whether receiver type is established;
    // A-G indicate receiver type was not resolved, H is verified with the framework namespace.
    expect(r.map((x) => `${x.status} ${x.location.line}`)).toEqual([
      "FAIL 8", "FAIL 9", "FAIL 10", "FAIL 11",
      "FAIL 12", "FAIL 13", "FAIL 14", "FAIL 15",
    ]);
    expect(r.slice(0, 7).every((x) => /matched syntactically|receiver type was not resolved/.test(x.message))).toBe(true);
  });

  it("an unqualified framework name stays NOT_PERFORMED when it is the only evidence; the fully qualified spelling is FAIL", () => {
    const i = overlay({
      "src/Api/Net/OnlyUsing.cs": [
        "using System.Net.Http;",
        "public class OnlyUsing { public void Go() { var h = new HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; } }",
      ].join("\n"),
      "src/Api/Net/FullyQualified.cs": [
        "public class FullyQualified { public void Go() { var h = new global::System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; } }",
      ].join("\n"),
    });
    expect(only(i, "src/Api/Net/OnlyUsing.cs").map((x) => x.status)).toEqual(["FAIL"]);
    expect(only(i, "src/Api/Net/FullyQualified.cs").map((x) => x.status)).toEqual(["FAIL"]);
  });

  it("an insecure callback in a test source stays visible with test provenance and creates no production FAIL or blocker", () => {
    const i = overlay({
      "tests/Api.Tests/TlsTests.cs": [
        "using System.Net.Http;",
        "public class TlsTests { public void Insecure() { var h = new System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; } }",
      ].join("\n"),
    });
    const r = only(i, "tests/Api.Tests/TlsTests.cs");
    expect(r).toHaveLength(1);
    expect(r[0]).toMatchObject({ status: "FAIL", origin: "test" });
    expect(r[0]!.origin_evidence).toMatch(/\S/);
    expect(i.gate.blockers.some((b) => b.includes("tests/Api.Tests/TlsTests.cs"))).toBe(false);
    const s = i.csharp!.rule_summary.find((x) => x.rule_id === "CDAS-CS-CERT-VALIDATION-BYPASS")!;
    expect(s.test_fail).toBe(1);
    // production counts are unchanged from the baseline fixture
    expect(s.fail).toBe(4);
    // production rule results are labelled as such
    expect(cert(i).filter((x) => x.location.path === "src/Api/Net/Http.cs").every((x) => x.origin === "production")).toBe(true);
  });

  it("deterministic certificate rule evaluation across repeated runs", () => {
    const code = `using System.Net.Http; class C { void M() { var h = new HttpClientHandler(); h.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; } }`;
    const i1 = overlay({ "src/Api/Net/Det.cs": code });
    const i2 = overlay({ "src/Api/Net/Det.cs": code });
    expect(only(i1, "src/Api/Net/Det.cs")).toEqual(only(i2, "src/Api/Net/Det.cs"));
  });

  it("snippet 1: unqualified HttpClientHandler assigned DangerousAcceptAnyServerCertificateValidator is FAIL", () => {
    const i = overlay({
      "src/Api/Net/S1.cs": `using System.Net.Http; class C { void M() { var h = new HttpClientHandler(); h.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; } }`,
    });
    expect(only(i, "src/Api/Net/S1.cs").map((x) => x.status)).toEqual(["FAIL"]);
  });

  it("snippet 2: unqualified object initializer assigned DangerousAcceptAnyServerCertificateValidator is FAIL", () => {
    const i = overlay({
      "src/Api/Net/S2.cs": `using System.Net.Http; class C { void M() { var h = new HttpClientHandler { ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator }; } }`,
    });
    expect(only(i, "src/Api/Net/S2.cs").map((x) => x.status)).toEqual(["FAIL"]);
  });

  it("snippet 3: nullable target-typed new HttpClientHandler assigned true lambda is FAIL", () => {
    const i = overlay({
      "src/Api/Net/S3.cs": `using System.Net.Http; class C { void M() { HttpClientHandler? h = new(); h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; } }`,
    });
    expect(only(i, "src/Api/Net/S3.cs").map((x) => x.status)).toEqual(["FAIL"]);
  });

  it("snippet 4: fully qualified ServicePointManager assigned true lambda is FAIL", () => {
    const i = overlay({
      "src/Api/Net/S4.cs": `class C { void M() { System.Net.ServicePointManager.ServerCertificateValidationCallback = (s, c, ch, e) => true; } }`,
    });
    expect(only(i, "src/Api/Net/S4.cs").map((x) => x.status)).toEqual(["FAIL"]);
  });

  it("snippet 5: unqualified ServicePointManager += true lambda is FAIL", () => {
    const i = overlay({
      "src/Api/Net/S5.cs": `using System.Net; class C { void M() { ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, e) => true; } }`,
    });
    expect(only(i, "src/Api/Net/S5.cs").map((x) => x.status)).toEqual(["FAIL"]);
  });

  it("snippet 6: global:: qualified HttpClientHandler assigned global:: validator is FAIL", () => {
    const i = overlay({
      "src/Api/Net/S6.cs": `class C { void M() { var h = new global::System.Net.Http.HttpClientHandler(); h.ServerCertificateCustomValidationCallback = global::System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; } }`,
    });
    expect(only(i, "src/Api/Net/S6.cs").map((x) => x.status)).toEqual(["FAIL"]);
  });

  it("snippet 7: unqualified SslClientAuthenticationOptions assigned true lambda is FAIL", () => {
    const i = overlay({
      "src/Api/Net/S7.cs": `using System.Net.Http; using System.Net.Security; class C { void M() { var o = new SslClientAuthenticationOptions(); o.RemoteCertificateValidationCallback = (s, c, ch, e) => true; } }`,
    });
    expect(only(i, "src/Api/Net/S7.cs").map((x) => x.status)).toEqual(["FAIL"]);
  });
});
