import { describe, expect, it, vi } from "vitest";
import { existsSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { assertDeterministic } from "@cdas/core";
import { extractCsharp, forbiddenTypeAtom, helperDir, helperState, runContext, runInventory, type Candidate, type Endpoint, type Inventory } from "../src/index.js";
import { decl, envelope, file } from "./decl.js";
import { fixtureRepo, repoOf5, tempDir } from "./fixtures.js";

// Every case binds and hashes a real git repo and starts the .NET helper; keep headroom for loaded machines.
vi.setConfig({ testTimeout: 120000 });

const analysis = (i: Inventory, id: string) => i.analyses.find((a) => a.analysis_id === id);
const ep = (i: Inventory, symbol: string, method?: string): Endpoint => {
  const hits = i.endpoints.filter((e) => e.registration.symbol === symbol && (method === undefined || e.method === method));
  if (hits.length !== 1) throw new Error(`expected one endpoint ${symbol} ${method ?? ""}, got ${hits.length}`);
  return hits[0]!;
};
const cand = (i: Inventory, symbol: string): Candidate => {
  const c = i.values.candidates.find((x) => x.symbol === symbol && /\.cs$/.test(x.location.path));
  if (!c) throw new Error(`no C# candidate ${symbol}`);
  return c;
};
const line = (e: Endpoint): string => `${e.status} ${e.method ?? "-"} ${e.path ?? "null"} ${e.registration.symbol}`;

describe("CDAS Roslyn helper (syntax-only)", () => {
  it("is built, pinned and identified by file hashes that are bound into the inventory rule set", () => {
    const s = helperState();
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.identity.helper).toBe("cdas.roslyn-syntax@1");
    expect(Object.keys(s.identity.roslyn).sort()).toEqual(["Microsoft.CodeAnalysis.CSharp.dll", "Microsoft.CodeAnalysis.dll"]);
    expect(s.identity.hash).toMatch(/^[0-9a-f]{64}$/);
    const inv = runInventory(repoOf5("csharp-aspnet")).inventory;
    expect(inv.cdas.csharp).toMatchObject({ helper: "cdas.roslyn-syntax@1", mode: "SYNTAX_ONLY", helper_hash: s.identity.hash });
    expect(inv.cdas.csharp!.roslyn_version).toMatch(/^4\.11\./);
  });

  it("runs no reviewed-repository code: no restore, build or MSBuild target; the repository is untouched", () => {
    const root = repoOf5("csharp-aspnet");
    const before = readdirSync(join(root, "src", "Api")).sort();
    runInventory(root);
    expect(existsSync(join(root, "SHOULD_NEVER_RUN"))).toBe(false);
    expect(existsSync(join(root, "src", "Api", "SHOULD_NEVER_RUN"))).toBe(false);
    expect(readdirSync(join(root, "src", "Api")).sort()).toEqual(before);
    expect(existsSync(join(root, "src", "Api", "obj"))).toBe(false);
    expect(existsSync(join(root, "src", "Api", "bin"))).toBe(false);
  });

  it("fails closed when the helper is missing, incomplete or broken: C# analyses are NOT_PERFORMED with the reason", () => {
    const sources = [{ path: "a.cs", text: "class A {}" }];
    const none = tempDir("no-helper");
    const r1 = extractCsharp(sources, { ...process.env, CDAS_ROSLYN_HELPER_DIR: none });
    expect(r1).toMatchObject({ ok: false });
    expect(!r1.ok && r1.reason).toMatch(/not built/);

    const broken = tempDir("broken-helper");
    for (const n of ["CdasRoslyn.dll", "Microsoft.CodeAnalysis.dll", "Microsoft.CodeAnalysis.CSharp.dll", "CdasRoslyn.deps.json", "CdasRoslyn.runtimeconfig.json"]) writeFileSync(join(broken, n), "not a dll");
    const r2 = extractCsharp(sources, { ...process.env, CDAS_ROSLYN_HELPER_DIR: broken });
    expect(r2.ok).toBe(false);
    expect(!r2.ok && r2.reason).toMatch(/exited with (status|code)|could not be run/);

    const prev = process.env.CDAS_ROSLYN_HELPER_DIR;
    process.env.CDAS_ROSLYN_HELPER_DIR = none;
    try {
      const i = runInventory(repoOf5("csharp-aspnet")).inventory;
      expect(i.cdas.csharp).toBeNull();
      expect(i.endpoints).toEqual([]);
      for (const id of ["csharp.endpoints", "csharp.values", "csharp.interop"]) {
        expect(analysis(i, id)).toMatchObject({ status: "NOT_PERFORMED" });
        expect(analysis(i, id)!.reason).toMatch(/did not run: the CDAS Roslyn helper is not built/);
      }
      expect(i.gate.blockers.some((b) => b.startsWith("NOT_PERFORMED:csharp.endpoints"))).toBe(true);
      expect(i.values.candidates.filter((c) => /\.cs$/.test(c.location.path))).toEqual([]);
    } finally {
      if (prev === undefined) delete process.env.CDAS_ROSLYN_HELPER_DIR; else process.env.CDAS_ROSLYN_HELPER_DIR = prev;
    }
  });

  it("helperDir honors CDAS_ROSLYN_HELPER_DIR and otherwise resolves inside the CDAS tree", () => {
    expect(helperDir({ CDAS_ROSLYN_HELPER_DIR: "/x/y" })).toBe("/x/y");
    expect(helperDir({})).toMatch(/tools[\\/]cdas-roslyn[\\/]bin$/);
  });

  it("is deterministic: two runs over the same subject give byte-identical inventories", async () => {
    const root = repoOf5("csharp-aspnet");
    await assertDeterministic(() => runInventory(root).inventory);
  });
});

describe("C# endpoint discovery (fixture csharp-aspnet)", () => {
  const { inventory: i } = runInventory(repoOf5("csharp-aspnet"));

  it("enumerates attribute-routed controller actions with token substitution, absolute templates and verbs", () => {
    const orders = i.endpoints.filter((e) => e.registration.symbol?.startsWith("OrdersController.")).map(line).sort();
    expect(orders).toEqual([
      "CLASSIFIED DELETE /api/Orders/Remove/{id} OrdersController.Remove",
      "CLASSIFIED GET /api/Orders OrdersController.List",
      "CLASSIFIED GET /api/Orders/computed/{kind} OrdersController.Computed",
      "CLASSIFIED GET /api/Orders/probe OrdersController.Probe",
      "CLASSIFIED GET /api/Orders/{id:int} OrdersController.Get",
      "CLASSIFIED HEAD /api/Orders/probe OrdersController.Probe",
      "CLASSIFIED POST /api/Orders OrdersController.Create",
      "CLASSIFIED PUT /legacy/orders/{id} OrdersController.Replace",
      "INCONCLUSIVE GET null OrdersController.Dynamic",
      "INCONCLUSIVE GET null OrdersController.Unknown",
    ]);
    expect(i.endpoints.some((e) => e.registration.symbol === "OrdersController.Helper")).toBe(false); // [NonAction]
    expect(i.endpoints.every((e) => e.language === "csharp" || e.language === "node")).toBe(true);
  });

  it("records authorization attributes as indicators, not as proof", () => {
    expect(ep(i, "OrdersController.Replace").middlewares).toEqual(["class:Authorize", "method:AllowAnonymous"]);
    expect(ep(i, "OrdersController.List").middlewares).toEqual(["class:Authorize"]);
  });

  it("a route template that is not a literal or a unique constant stays INCONCLUSIVE with a null path", () => {
    for (const s of ["OrdersController.Dynamic", "OrdersController.Unknown"]) {
      const e = ep(i, s);
      expect(e).toMatchObject({ status: "INCONCLUSIVE", path: null });
      expect(e.reasons.join(" ")).toMatch(/not a string literal or unique constant/);
    }
  });

  it("inherited class routes and base-class actions are resolved within the analyzed sources", () => {
    expect(line(ep(i, "CustomersController.All"))).toBe("CLASSIFIED GET /api/v1/Customers CustomersController.All");
    const health = ep(i, "CustomersController.Health");
    expect(health.path).toBe("/api/v1/Customers/health");
    expect(health.mount_chain).toEqual(["action inherited from Shop.Controllers.BaseApiController"]);
    // the abstract base itself is not an endpoint owner
    expect(i.endpoints.some((e) => e.registration.symbol?.startsWith("BaseApiController."))).toBe(false);
  });

  it("convention-only actions are listed INCONCLUSIVE with no invented path", () => {
    const idx = ep(i, "LegacyController.Index");
    expect(idx).toMatchObject({ status: "INCONCLUSIVE", method: null, path: null });
    expect(idx.reasons.join(" ")).toMatch(/conventional routes/);
    // an [HttpPost] without a template on a controller without [Route] is attribute-routed with an empty template
    const save = ep(i, "LegacyController.Save");
    expect(save).toMatchObject({ status: "CLASSIFIED", method: "POST", path: "/" });
    expect(save.reasons.join(" ")).toMatch(/empty template/);
  });

  it("Minimal APIs: literal routes, MapGroup prefixes through locals, group modifiers and handlers", () => {
    const all = i.endpoints.filter((e) => e.framework === "aspnetcore-minimal-api").map(line).sort();
    expect(all).toEqual([
      "CLASSIFIED DELETE /orders/{id} g.MapDelete",
      "CLASSIFIED GET /api/v2/items api.MapGet",
      "CLASSIFIED GET /orders g.MapGet",
      "CLASSIFIED GET /ping app.MapGet",
      "CLASSIFIED GET,POST /multi app.MapMethods",
      "CLASSIFIED POST /api/v2/items/{id} api.MapPost",
      "CLASSIFIED POST /webhooks/stripe app.MapPost",
      "INCONCLUSIVE GET null app.MapGet",
    ]);
    const post = ep(i, "api.MapPost");
    expect(post.mount_chain).toEqual(['MapGroup("/api/v2") at line 13']);
    expect(post.middlewares).toEqual(["AllowAnonymous()", "group:RequireAuthorization(...)"]);
    expect(post.handler).toMatchObject({ kind: "function", name: "Handlers.Create" });
    expect(ep(i, "api.MapGet").handler.kind).toBe("inline");
    expect(post.reasons.join(" ")).toMatch(/receiver's type is not resolved/);
  });

  it("an extension-method mount takes its prefix from the single call site and says so", () => {
    const g = i.endpoints.filter((e) => e.registration.symbol === "g.MapGet");
    expect(g).toHaveLength(1);
    expect(g[0]!.mount_chain).toEqual(['MapGroup("/orders") at line 7', "extension method MapOrders (declared line 5)", "called at src/Api/Program.cs:22"]);
  });

  it("an extension-method mount with several call sites is INCONCLUSIVE (the prefix is ambiguous)", () => {
    const root = repoOf5("csharp-aspnet", { "src/Api/Extra.cs": "public static class Extra { public static void M(WebApplication app) { app.MapOrders(); app.MapGroup(\"/v9\").MapOrders(); } }\n" });
    const inv = runInventory(root).inventory;
    const g = inv.endpoints.filter((e) => e.registration.symbol === "g.MapGet");
    expect(g).toHaveLength(1);
    expect(g[0]).toMatchObject({ status: "INCONCLUSIVE" });
    expect(g[0]!.reasons.join(" ")).toMatch(/called from 3 sites/);
  });

  it("SignalR hubs: the mapping and the public hub methods; private methods are not endpoints", () => {
    expect(line(ep(i, "MapHub<ChatHub>"))).toBe("CLASSIFIED ANY /hubs/chat MapHub<ChatHub>");
    expect(ep(i, "MapHub<ChatHub>").kind).toBe("websocket");
    const send = ep(i, "ChatHub.Send");
    expect(send).toMatchObject({ kind: "websocket-message", path: "/hubs/chat#Send", status: "CLASSIFIED" });
    expect(i.endpoints.some((e) => e.registration.symbol === "ChatHub.Internal")).toBe(false);
  });

  it("gRPC: overridden RPC methods of the mapped service; non-RPC methods are not endpoints", () => {
    const rpc = ep(i, "PricingService.GetPrice");
    expect(rpc).toMatchObject({ kind: "rpc", method: "POST", path: "/Pricing/GetPrice", status: "CLASSIFIED" });
    expect(rpc.reasons.join(" ")).toMatch(/proto package prefix is not applied/);
    expect(i.endpoints.some((e) => e.registration.symbol === "PricingService.NotAnRpc")).toBe(false);
  });

  it("constructs that cannot be enumerated syntactically stay visible and count as unresolved coverage", () => {
    const a = analysis(i, "csharp.endpoints.unresolved")!;
    expect(a.status).toBe("INCONCLUSIVE");
    const text = a.units.join("\n");
    expect(text).toMatch(/conventional-route.*MapControllerRoute/);
    expect(text).toMatch(/conventional-route.*Razor Pages/);
    expect(text).toMatch(/middleware.*app\.Use/);
    expect(a.units.some((u) => /app\.Run\(\)/.test(u))).toBe(false); // host Run() is not request-pipeline code
    expect(i.csharp!.unresolved.map((u) => u.kind).sort()).toEqual(["conventional-route", "conventional-route", "middleware"]);
    expect(i.coverage.endpoints.inconclusive).toBeGreaterThanOrEqual(a.units.length);
  });

  it("never claims complete coverage: PARTIAL endpoints, semantic model and webhooks NOT_PERFORMED, runtime 0", () => {
    expect(analysis(i, "csharp.endpoints")!.status).toBe("PARTIAL");
    expect(analysis(i, "csharp.semantic-model")).toMatchObject({ status: "NOT_PERFORMED", deferred_to: "Stage 8" });
    expect(analysis(i, "csharp.webhooks")!.status).toBe("NOT_PERFORMED");
    expect(analysis(i, "csharp.build-and-analyzers")).toMatchObject({ status: "NOT_PERFORMED", deferred_to: "Stage 8" });
    expect(i.gate.complete_endpoint_verification).toBe(false);
    expect(i.gate.clean).toBe(false);
    expect(i.coverage.endpoints.runtime_tested).toBe(0);
    for (const e of i.endpoints) expect(e.runtime).toBe("NOT_PERFORMED");
  });

  it("endpoint ids are content-derived and unique", () => {
    const ids = i.endpoints.map((e) => e.endpoint_id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.every((x) => /^EP-[0-9a-f]{16}$/.test(x))).toBe(true);
  });

  it("test-classified C# sources are inventoried and counted separately", () => {
    const root = repoOf5("csharp-aspnet", {
      "tests/Api.Tests/Routes.cs": "public class R { void M(WebApplication app) { app.MapGet(\"/only-in-tests\", () => 1); } }\n",
    });
    const inv = runInventory(root).inventory;
    const t = inv.endpoints.find((e) => e.path === "/only-in-tests")!;
    expect(t.origin).toBe("test");
    expect(inv.coverage.test_endpoints.discovered).toBe(1);
  });
});

describe("C# interop (P/Invoke, unmanaged, unsafe)", () => {
  const { inventory: i } = runInventory(repoOf5("csharp-aspnet"));
  it("finds DllImport/LibraryImport with library and entry point, function pointers and native calls", () => {
    const by = (k: string) => i.csharp!.interop.filter((x) => x.kind === k);
    expect(by("dllimport").map((x) => [x.symbol, x.library, x.entry_point])).toEqual([["Native.Price", "libpricing.dll", "price"], ["Native.LoadLibrary", "kernel32", "LoadLibrary"]]);
    expect(by("libraryimport").map((x) => [x.symbol, x.library, x.entry_point])).toEqual([["Native.Tax", "libtax", "tax"]]);
    expect(by("function-pointer")).toHaveLength(1);
    expect(by("fixed-statement")).toHaveLength(1);
    expect(by("stackalloc")).toHaveLength(1);
    expect(by("native-call")).toHaveLength(2);
    expect(by("unsafe-type")).toHaveLength(1);
  });
  it("surfaces as inventory interop boundaries with a syntax-level status and PARTIAL analysis", () => {
    expect(i.inventory.interop.map((x) => x.boundary)).toContain("C# native interop: dllimport");
    expect(i.inventory.interop.find((x) => x.boundary === "C# native interop: dllimport")!.status).toBe("STATIC_SYNTAX");
    expect(analysis(i, "csharp.interop")!.status).toBe("PARTIAL");
    expect(analysis(i, "csharp.interop")!.reason).toMatch(/Aliased or using-static calls/);
  });
});

describe("C# value inventory (§34.9) and CDAS rules", () => {
  const { inventory: i } = runInventory(repoOf5("csharp-aspnet"));

  it("names matching the lexicon become declaration candidates with their declared type text", () => {
    expect(cand(i, "Invoice.Total")).toMatchObject({ declared_type: "decimal", families: ["money"], applicability: "APPLICABLE", kind: "declaration" });
    expect(cand(i, "Invoice.Price").declared_type).toBe("double");
    expect(cand(i, "Invoice.DiscountAmount").declared_type).toBe("float");
    expect(cand(i, "Invoice.Quantity")).toMatchObject({ families: ["quantity"], declared_type: "int" });
    expect(cand(i, "Invoice.Charge(amount)").declared_type).toBe("double");
    expect(cand(i, "Payment.Fee").declared_type).toBe("double"); // record positional member
    expect(i.values.candidates.some((c) => c.symbol === "Invoice.Name" && /\.cs$/.test(c.location.path))).toBe(false);
  });
  it("'var' locals have no declared type: it is never inferred", () => {
    const c = cand(i, "Invoice.Charge/total");
    expect(c.declared_type).toBeNull();
    expect(c.context).toMatch(/implicitly typed 'var'/);
  });
  it("test sources are NOT_APPLICABLE candidates with path evidence", () => {
    expect(cand(i, "OrdersTests.TestPrice")).toMatchObject({ applicability: "NOT_APPLICABLE" });
    expect(cand(i, "OrdersTests.TestPrice").applicability_reason).toMatch(/test source/);
  });
  it("sink arguments are not performed for C#: no path is claimed, the analysis says why", () => {
    for (const c of i.values.candidates.filter((x) => /\.cs$/.test(x.location.path))) {
      expect(c.sinks).toEqual([]);
      expect(c.path.status).toBe("UNDETERMINED");
    }
    expect(analysis(i, "csharp.values.sinks")).toMatchObject({ status: "NOT_PERFORMED", deferred_to: "Stage 8" });
  });
  it("every applicable C# candidate without an envelope raises a blocking specification request", () => {
    const c = cand(i, "Invoice.Total");
    const r = i.values.spec_requests.find((s) => s.candidate_id === c.candidate_id)!;
    expect(r.request.question).toMatch(/^ENVELOPE_MISSING/);
    expect(i.gate.blockers.some((b) => b.startsWith(`SPEC_REQUEST_OPEN:${r.request.request_id}`))).toBe(true);
  });

  it("CDAS-CS-MONEY-BINARY-FLOAT: FAIL for binary floating-point money names, NOT_PERFORMED where the type is implicit", () => {
    const rules = i.csharp!.rules.filter((r) => r.rule_id === "CDAS-CS-MONEY-BINARY-FLOAT");
    expect(rules.filter((r) => r.status === "FAIL").map((r) => r.symbol).sort()).toEqual([
      "Invoice.Charge(amount)", "Invoice.Charge/taxRate", "Invoice.DiscountAmount", "Invoice.Price", "OrdersController.Create(discount)", "Payment.Fee",
    ]);
    expect(rules.filter((r) => r.status === "NOT_PERFORMED").map((r) => r.symbol).sort()).toEqual(["Invoice.Charge/refund", "Invoice.Charge/total"]);
    // decimal and long money names, and test sources, never fail
    expect(rules.some((r) => r.symbol === "Invoice.Total" || r.symbol === "Invoice.BalanceCents" || /Tests/.test(r.location.path))).toBe(false);
    expect(i.gate.blockers.filter((b) => b.startsWith("RULE_VIOLATION:CDAS-CS-MONEY-BINARY-FLOAT")).length).toBe(6);
  });

  it("CDAS-CS-CERT-VALIDATION-BYPASS: constant-true callbacks FAIL; logic and unresolved callbacks are NOT_PERFORMED", () => {
    const rules = i.csharp!.rules.filter((r) => r.rule_id === "CDAS-CS-CERT-VALIDATION-BYPASS");
    expect(rules.map((r) => `${r.status} ${r.location.path}:${r.location.line}`)).toEqual([
      "FAIL src/Api/Net/Http.cs:13", "FAIL src/Api/Net/Http.cs:19", "FAIL src/Api/Net/Http.cs:23", "FAIL src/Api/Net/Http.cs:27",
      "NOT_PERFORMED src/Api/Net/Http.cs:36", "NOT_PERFORMED src/Api/Net/Http.cs:43",
    ]);
    expect(rules[3]!.symbol).toBe("AcceptAll");
    expect(rules[4]!.message).toMatch(/straight-line constant result/);
    expect(rules[5]!.message).toMatch(/needs semantic resolution/);
    const summary = i.csharp!.rule_summary.find((s) => s.rule_id === "CDAS-CS-CERT-VALIDATION-BYPASS")!;
    expect(summary).toMatchObject({ evaluated: 6, fail: 4, not_performed: 2 });
  });

  it("rule results are listed in the gate; NOT_PERFORMED rule sites block as well (no PASS is claimed)", () => {
    expect(i.gate.blockers.filter((b) => b.startsWith("RULE_NOT_PERFORMED:")).length).toBe(4);
    expect(analysis(i, "csharp.rule.CDAS-CS-CERT-VALIDATION-BYPASS")).toMatchObject({ status: "PARTIAL", deferred_to: "Stage 8" });
  });
});

describe("envelope declarations select C# symbols", () => {
  const withDecl = (over: Record<string, unknown>, env: Record<string, unknown> = {}, extra: Record<string, string> = {}): Inventory =>
    runInventory(repoOf5("csharp-aspnet", { ".cdas/envelopes.json": file(decl({
      selector: { kind: "symbol", path: "src/Api/Models/Money.cs", symbol: "Invoice.Total" },
      declaration_id: "ENV-INVOICE-TOTAL",
      type_mappings: { csharp: "decimal" },
      references: [{ kind: "requirement", id: "REQ-1", path: "docs/requirements.md", pointer: null }],
      envelope: envelope({ envelope_id: "ENV-INVOICE-TOTAL", applies_to: [{ field: "Invoice.Total", sink: null }], plausible: [] }),
      ...over,
    }, env)), "docs/requirements.md": "# req\n", ...extra })).inventory;

  it("a matching type mapping covers the candidate and removes its specification request", () => {
    const i = withDecl({});
    expect(i.values.envelope_file.status).toBe("VALID");
    const c = cand(i, "Invoice.Total");
    expect(c.envelope).toEqual({ status: "COVERED", declaration_id: "ENV-INVOICE-TOTAL" });
    expect(i.values.spec_requests.some((s) => s.candidate_id === c.candidate_id)).toBe(false);
  });

  it("a declared C# type that differs from the declaration's mapping is a CONFLICT with a blocking request", () => {
    const i = withDecl({ selector: { kind: "symbol", path: "src/Api/Models/Money.cs", symbol: "Invoice.Price" }, envelope: envelope({ envelope_id: "ENV-INVOICE-TOTAL", applies_to: [{ field: "Invoice.Price", sink: null }], plausible: [] }) });
    const c = cand(i, "Invoice.Price");
    expect(c.envelope.status).toBe("CONFLICT");
    const r = i.values.spec_requests.find((s) => s.candidate_id === c.candidate_id)!;
    expect(r.request.question).toMatch(/^TYPE_MISMATCH/);
    expect(r.request.question).toMatch(/declares 'double' but declaration ENV-INVOICE-TOTAL maps the value to 'decimal'/);
  });

  it("a selector naming a C# symbol that is not declared blocks the whole file", () => {
    const i = withDecl({ selector: { kind: "symbol", path: "src/Api/Models/Money.cs", symbol: "Invoice.Nope" }, envelope: envelope({ envelope_id: "ENV-INVOICE-TOTAL", applies_to: [{ field: "Invoice.Nope", sink: null }], plausible: [] }) });
    expect(i.values.envelope_file.status).toBe("BLOCKED");
    expect(i.values.envelope_file.errors.map((e) => e.code)).toEqual(["SELECTOR_UNRESOLVED"]);
    expect(cand(i, "Invoice.Total").envelope.status).toBe("BLOCKED_FILE");
  });

  it("a selector naming a symbol declared twice (partial class members) is ambiguous", () => {
    const root = repoOf5("csharp-aspnet", {
      "src/Api/Models/Dup.cs": "public class Dup { public decimal Amount { get; set; } }\npublic class Dup { public decimal Amount { get; set; } }\n",
      ".cdas/envelopes.json": file(decl({
        selector: { kind: "symbol", path: "src/Api/Models/Dup.cs", symbol: "Dup.Amount" }, declaration_id: "ENV-DUP", type_mappings: { csharp: "decimal" },
        references: [{ kind: "requirement", id: "REQ-1", path: "docs/requirements.md", pointer: null }],
        envelope: envelope({ envelope_id: "ENV-DUP", applies_to: [{ field: "Dup.Amount", sink: null }], plausible: [] }),
      })),
      "docs/requirements.md": "# req\n",
    });
    const i = runInventory(root).inventory;
    expect(i.values.envelope_file.errors.map((e) => e.code)).toEqual(["SELECTOR_AMBIGUOUS"]);
  });
});

describe("explicit gaps for what a syntax-only parse cannot establish", () => {
  it("syntax errors and #if directives are INCONCLUSIVE (inactive branches are not analyzed)", () => {
    const root = repoOf5("csharp-aspnet", {
      "src/Api/Broken.cs": "public class Broken { public void M( { }\n",
      "src/Api/Cond.cs": "public class Cond {\n#if DEBUG\n  public void Dbg(WebApplication app) { app.MapGet(\"/debug\", () => 1); }\n#endif\n}\n",
    });
    const i = runInventory(root).inventory;
    expect(analysis(i, "csharp.parse-errors")).toMatchObject({ status: "INCONCLUSIVE" });
    expect(analysis(i, "csharp.parse-errors")!.units[0]).toMatch(/^src\/Api\/Broken\.cs:1 /);
    expect(analysis(i, "csharp.conditional-compilation")).toMatchObject({ status: "INCONCLUSIVE", units: ["src/Api/Cond.cs"] });
    expect(i.endpoints.some((e) => e.path === "/debug")).toBe(false); // inactive: said so, not silently assumed absent
    expect(i.csharp!.files.find((f) => f.path === "src/Api/Broken.cs")).toMatchObject({ status: "PARSE_ERRORS" });
  });

  it("Razor markup is NOT_PERFORMED; unsupported C# frameworks are INCONCLUSIVE", () => {
    const root = repoOf5("csharp-aspnet", {
      "src/Api/Pages/Index.cshtml": "@page\n<h1>Hi</h1>\n",
      "src/Api/Api.csproj": "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><ItemGroup><PackageReference Include=\"HotChocolate.AspNetCore\" Version=\"13.0.0\" /></ItemGroup></Project>\n",
    });
    const i = runInventory(root).inventory;
    expect(analysis(i, "csharp.razor")).toMatchObject({ status: "NOT_PERFORMED", units: ["src/Api/Pages/Index.cshtml"] });
    expect(analysis(i, "csharp.frameworks.unsupported")).toMatchObject({ status: "INCONCLUSIVE", units: ["src/Api/Api.csproj: hotchocolate"] });
  });

  it("a repository with only a project file and no .cs source stays NOT_PERFORMED (never 'no endpoints')", () => {
    const bare = fixtureRepo({ "Only.csproj": "<Project Sdk=\"Microsoft.NET.Sdk.Web\"/>\n" });
    const i = runInventory(bare).inventory;
    expect(analysis(i, "csharp.endpoints")).toMatchObject({ status: "NOT_PERFORMED" });
    expect(analysis(i, "csharp.endpoints")!.reason).toMatch(/no \.cs source file is bound/);
  });
});

describe("policy directives see C# (Stage 4b evaluation, Stage 5 inputs)", () => {
  const directives = (...ds: unknown[]): string => JSON.stringify({ schema: "cdas.policy_directives.v1", directives: ds });
  const directive = (id: string, operator: string, params: Record<string, unknown>, paths: string[]): unknown =>
    ({ schema: "cdas.policy_directive.v1", directive_id: id, directive_version: 1, type: "DETERMINISTIC", operator, params, scope: { paths } });

  it("require_envelope evaluates C# candidates: FAIL with specification requests; Razor in scope is still stated unevaluated", () => {
    const root = repoOf5("csharp-aspnet", {
      ".cdas/policy-directives.json": directives(directive("ENV-MONEY", "require_envelope", { category: "money" }, ["src/**"])),
      "src/Api/Pages/Index.cshtml": "@page\n",
    });
    const r = runContext(root, { diff: { mode: "working_tree" } });
    const d = r.directive_results.find((x) => x.directive_id === "ENV-MONEY")!;
    expect(d.status).toBe("FAIL");
    expect(d.spec_request_ids.length).toBeGreaterThan(0);
    expect(d.reasons.join(" ")).toMatch(/1 csharp file\(s\) in scope were NOT evaluated \(Razor markup is not analyzed\)/);
    expect(d.reasons.join(" ")).not.toMatch(/deferred to Stage 5/);
  });

  it("forbid_type_for_category (csharp/money) fails on forbidden types including nullable and generic wrappers", () => {
    const root = repoOf5("csharp-aspnet", {
      ".cdas/policy-directives.json": directives(directive("NO-FLOAT-MONEY", "forbid_type_for_category", { category: "money", language: "csharp" }, ["src/**"])),
      "src/Api/Models/Wrapped.cs": "public class Wrapped { public double? RefundAmount { get; set; } public System.Collections.Generic.List<float> PriceHistory { get; set; } }\n",
    });
    const r = runContext(root, { diff: { mode: "working_tree" } });
    const d = r.directive_results.find((x) => x.directive_id === "NO-FLOAT-MONEY")!;
    expect(d.status).toBe("FAIL");
    const failing = r.inventory.values.candidates.filter((c) => d.candidate_ids.includes(c.candidate_id)).map((c) => c.symbol);
    expect(failing).toEqual(expect.arrayContaining(["Wrapped.RefundAmount", "Wrapped.PriceHistory", "Invoice.Price"]));
    expect(failing).not.toContain("Invoice.Total");
  });

  it("forbiddenTypeAtom matches on identifier atoms only", () => {
    const f = ["double", "float", "Double", "Single", "System.Double", "System.Single"];
    expect(forbiddenTypeAtom("double", f)).toBe("double");
    expect(forbiddenTypeAtom("double?", f)).toBe("double");
    expect(forbiddenTypeAtom("List<float>", f)).toBe("float");
    expect(forbiddenTypeAtom("global::System.Double", f)).toBe("System.Double");
    expect(forbiddenTypeAtom("decimal", f)).toBeNull();
    expect(forbiddenTypeAtom("doubleValueHolder", f)).toBeNull();
    expect(forbiddenTypeAtom("Dictionary<string, decimal>", f)).toBeNull();
  });
});
describe("Review Context Envelope (Stage 4b) with C# endpoints", () => {
  it("lists production C# endpoints as entry points, states the syntax-level limit, and keeps C# symbols NOT_PERFORMED", () => {
    const root = repoOf5("csharp-aspnet");
    const r = runContext(root, { diff: { mode: "working_tree" } });
    const facts = r.model.sections.entrypoints.map((x) => x.fact);
    expect(facts.some((t) => /aspnetcore-mvc http POST \/api\/Orders \(CLASSIFIED\)/.test(t))).toBe(true);
    expect(facts.some((t) => /signalr websocket ANY \/hubs\/chat/.test(t))).toBe(true);
    expect(facts.some((t) => /C# endpoints are syntax-level only/.test(t))).toBe(true);
    expect(r.model.limitations.join(" ")).toMatch(/C# context is syntax-level/);
    const gap = r.envelope.known_gaps.find((g) => g.area === "csharp")!;
    expect(gap).toMatchObject({ status: "NOT_PERFORMED", deferred_to: "Stage 8" });
  });

  it("directive evaluation says the C# analysis did not run when the helper is unavailable (never 'deferred to Stage 5')", () => {
    const none = tempDir("no-helper-ctx");
    const prev = process.env.CDAS_ROSLYN_HELPER_DIR;
    process.env.CDAS_ROSLYN_HELPER_DIR = none;
    try {
      const root = repoOf5("csharp-aspnet", {
        ".cdas/policy-directives.json": JSON.stringify({
          schema: "cdas.policy_directives.v1",
          directives: [{ schema: "cdas.policy_directive.v1", directive_id: "ENV-MONEY", directive_version: 1, type: "DETERMINISTIC", operator: "require_envelope", params: { category: "money" }, scope: { paths: ["src/**"] } }],
        }),
      });
      const r = runContext(root, { diff: { mode: "working_tree" } });
      const d = r.directive_results.find((x) => x.directive_id === "ENV-MONEY")!;
      expect(d.status).toBe("NOT_PERFORMED");
      expect(d.reasons.join(" ")).toMatch(/the C# value analysis did not run/);
      expect(d.reasons.join(" ")).not.toMatch(/Stage 5/);
    } finally {
      if (prev === undefined) delete process.env.CDAS_ROSLYN_HELPER_DIR; else process.env.CDAS_ROSLYN_HELPER_DIR = prev;
    }
  });
});
