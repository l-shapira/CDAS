import { describe, expect, it } from "vitest";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { assertDeterministic, canonicalJson } from "@cdas/core";
import { createReader, InventoryError, InventorySchema, runInventory, type Endpoint, type Inventory } from "../src/index.js";
import { repoOf } from "./fixtures.js";

const ep = (i: Inventory): string[] => i.endpoints.map((e) => `${e.status} ${e.framework} ${e.kind} ${e.method} ${e.path}`).sort();
const find = (i: Inventory, method: string | null, path: string | null): Endpoint => {
  const e = i.endpoints.find((x) => x.method === method && x.path === path);
  if (!e) throw new Error(`no endpoint ${method} ${path}`);
  return e;
};
const analysis = (i: Inventory, id: string) => i.analyses.find((a) => a.analysis_id === id);

describe("shared file-type boundary across inventory and source reads", () => {
  const root = repoOf("node-express", {
    "data/case.db": "case data must stay outside review scope",
    "native/library.lib": "compiled library must stay outside review scope",
    "notes/readme.txt": "prose must stay outside review scope",
  });
  const { inventory, binding } = runInventory(root);

  it("binds and inventories only allowlisted codebase files", () => {
    const paths = binding.files.map((f) => f.path);
    expect(paths).toContain("src/app.ts");
    for (const path of ["data/case.db", "native/library.lib", "notes/readme.txt"]) expect(paths).not.toContain(path);
    expect(inventory.files.total).toBe(paths.length);
  });

  it("a legacy binding cannot make an excluded file visible or readable", () => {
    const legacy = { ...binding, files: [...binding.files, { path: "data/case.db", sha256: "0".repeat(64) }] };
    const reader = createReader(root, legacy);
    expect(reader.files).not.toContain("data/case.db");
    expect(reader.has("data/case.db")).toBe(false);
    let error: unknown;
    try { reader.read("data/case.db"); } catch (e) { error = e; }
    expect(error).toBeInstanceOf(InventoryError);
    expect(error).toMatchObject({ code: "FILE_TYPE_EXCLUDED" });
  });
});

describe("Node/Express: supported routing patterns (fixture node-express)", () => {
  const root = repoOf("node-express");
  const { inventory: i } = runInventory(root);

  it("validates against cdas.inventory.v1 and binds every result to the subject", () => {
    expect(InventorySchema.parse(i)).toBeTruthy();
    expect(i.binding.deps.subject).toBe(i.binding.subject_hash);
    expect(Object.keys(i.binding.deps).sort()).toEqual(["component:limits", "component:policy", "component:rule_set", "component:scope", "subject"]);
  });

  it("inventories routers across modules, mounts, route chains and functions receiving the app", () => {
    expect(ep(i)).toEqual([
      "CLASSIFIED express http DELETE /admin/cache",
      "CLASSIFIED express http GET /api/orders",
      "CLASSIFIED express http GET /api/orders/:id",
      "CLASSIFIED express http GET /health",
      "CLASSIFIED express http GET /items/:id",
      "CLASSIFIED express http POST /api/orders",
      "CLASSIFIED express http POST /webhooks/github",
      "CLASSIFIED express http POST /webhooks/partner-callback",
      "CLASSIFIED express http POST /webhooks/stripe",
      "CLASSIFIED express http PUT /items/:id",
      "INCONCLUSIVE express http GET null",
      "INCONCLUSIVE express http null null",
    ]);
    expect(find(i, "GET", "/items/:id").handler).toMatchObject({ kind: "function", name: "getItem" });
    expect(find(i, "DELETE", "/admin/cache").mount_chain.join(" ")).toMatch(/passed as argument/);
  });

  it("keeps dynamic paths and computed methods visible as INCONCLUSIVE (never dropped)", () => {
    const inc = i.endpoints.filter((e) => e.status === "INCONCLUSIVE").map((e) => e.reasons.join("; ")).sort();
    expect(inc).toEqual([
      "computed registration method 'verb'",
      "dynamic route path 'process.env.SECRET_PATH as string'",
    ]);
  });

  it("reconciles against OpenAPI, tests and client references without trusting any single source", () => {
    expect(find(i, "GET", "/api/orders").documented_by).toEqual(["openapi.json#/paths/~1api~1orders/get"]);
    expect(find(i, "GET", "/api/orders").test_refs.map((l) => l.path)).toEqual(["test/api.test.ts"]);
    expect(find(i, "GET", "/api/orders/:id").client_refs.map((l) => l.path)).toEqual(["src/client.ts"]);
    expect(find(i, "GET", "/health").documented_by).toEqual([]);
    expect(i.documented_only).toEqual([{ method: "POST", path: "/api/refunds", source: "openapi.json#/paths/~1api~1refunds/post" }]);
    expect(i.unmatched_references.map((r) => `${r.from} ${r.method} ${r.path}`)).toEqual(["client null /api/v0/legacy", "test POST /nope"]);
  });

  it("classifies webhook candidates with static chain indicators and NOT_PERFORMED runtime checks", () => {
    const stripe = find(i, "POST", "/webhooks/stripe").webhook!;
    expect(stripe.chain.authentication.status).toBe("STATIC_INDICATOR");
    expect(stripe.chain.authentication.indicators.map((x) => x.indicator)).toEqual(expect.arrayContaining(["call stripe.webhooks.constructEvent", "signature header 'stripe-signature'", "raw body parser express.raw"]));
    expect(stripe.chain.trust.indicators.map((x) => x.indicator)).toContain("secret configuration process.env.STRIPE_WEBHOOK_SECRET");
    expect(stripe.chain.idempotency.status).toBe("STATIC_INDICATOR");
    expect(stripe.chain.replay.status).toBe("NO_INDICATOR_FOUND");
    const gh = find(i, "POST", "/webhooks/github").webhook!;
    expect(gh.chain.authentication.indicators.map((x) => x.indicator)).toEqual(expect.arrayContaining(["call crypto.createHmac", "call crypto.timingSafeEqual", "signature header 'x-hub-signature-256'"]));
    const partner = find(i, "POST", "/webhooks/partner-callback").webhook!;
    expect(partner.reasons).toEqual(["path segment 'webhooks' matches webhook vocabulary"]);
    expect(partner.chain.authentication.status).toBe("NO_INDICATOR_FOUND");
    for (const w of [stripe, gh, partner]) {
      expect(w.runtime_checks).toHaveLength(17);
      expect(new Set(w.runtime_checks.map((c) => c.status))).toEqual(new Set(["NOT_PERFORMED"]));
      expect(w.chain_order.status).toBe("NOT_PERFORMED");
    }
    expect(find(i, "GET", "/health").webhook).toBeNull();
  });

  it("inventories event consumers (kafkajs) and does not mistake JSON.parse for schema validation", () => {
    expect(i.consumers.map((c) => [c.status, c.framework, c.source])).toEqual([["CLASSIFIED", "kafkajs", "order-events"]]);
    expect(i.consumers[0]!.chain.schema_validation.status).toBe("NO_INDICATOR_FOUND");
  });

  it("reports separate raw counts; runtime-tested is 0 and NOT_PERFORMED/INCONCLUSIVE are never verified", () => {
    expect(i.coverage.endpoints).toEqual({ discovered: 12, documented: 3, classified: 10, statically_analyzed: 11, test_referenced: 2, runtime_tested: 0, not_performed: 0, inconclusive: 2, documented_only: 1 });
    expect(i.coverage.webhooks).toMatchObject({ discovered: 3, classified: 3, runtime_tested: 0 });
    expect(i.gate.complete_endpoint_verification).toBe(false);
    expect(i.gate.clean).toBe(false);
    expect(i.gate.blockers[0]).toBe("ENDPOINT_RUNTIME_NOT_PERFORMED: 0 of 12 discovered production endpoints runtime-tested (Stage 8 sandbox)");
    expect(i.gate.blockers.some((b) => b.startsWith("NOT_PERFORMED:runtime.endpoints"))).toBe(true);
  });

  it("never runs package scripts: they are recorded as text", () => {
    expect(existsSync(join(root, "SHOULD_NEVER_RUN"))).toBe(false);
    expect(readdirSync(root).sort()).toEqual([".git", "openapi.json", "package.json", "src", "test"]);
    const pkg = i.inventory.projects.find((p) => (p as { path: string }).path === "package.json") as { reasons: string[]; entry_points: { kind: string; value: string }[] };
    expect(pkg.reasons).toContain("package scripts recorded as text only; never executed");
    expect(pkg.entry_points).toContainEqual({ kind: "script:start", value: "node dist/app.js", line: 5 });
  });

  it("is deterministic: same subject → byte-identical canonical inventory, also across separate checkouts", async () => {
    await assertDeterministic(() => runInventory(root).inventory);
    const other = runInventory(repoOf("node-express")).inventory;
    expect(canonicalJson(other)).toBe(canonicalJson(i));
  });
});

describe("Python inventory discovery is explicit and does not imply analysis", () => {
  const { inventory: i } = runInventory(repoOf("node-express", {
    "src/app.py": "def handler():\n    return 1\n",
    "src/types.pyi": "def handler() -> int: ...\n",
    "tests/test_app.py": "def test_handler():\n    pass\n",
    "pyproject.toml": "[project]\nname = 'sample'\n",
    "requirements.txt": "flask==3.0.0\n",
    "poetry.lock": "[[package]]\nname = 'flask'\n",
  }));

  it("counts Python source and parses supported requirement declarations without implying source analysis", () => {
    expect(i.files.by_language).toMatchObject({ python: 3 });
    expect(i.inventory.tests.some((f) => f.path === "tests/test_app.py")).toBe(true);
    expect(i.inventory.projects.filter((p) => p.language === "python").map((p) => [p.path, p.status])).toEqual([
      ["poetry.lock", "NOT_PERFORMED"], ["pyproject.toml", "NOT_PERFORMED"], ["requirements.txt", "PARSED"],
    ]);
    expect(i.inventory.projects.find((p) => p.path === "requirements.txt")).toMatchObject({ status: "PARSED", language: "python", dependencies: [{ name: "flask", version: "==3.0.0" }] });
    expect(analysis(i, "python.source-analysis")).toMatchObject({ status: "NOT_PERFORMED", units: ["src/app.py", "src/types.pyi", "tests/test_app.py"] });
    expect(i.gate.blockers.some((b) => b.startsWith("NOT_PERFORMED:python.source-analysis"))).toBe(true);
  });

  it("keeps Python inventory stable across repeated runs", async () => {
    await assertDeterministic(() => runInventory(repoOf("node-express", {
      "src/app.py": "def handler():\n    return 1\n",
      "pyproject.toml": "[project]\nname = 'sample'\n",
    })).inventory);
  });
});

describe("Node: other supported frameworks and unsupported constructs (fixture node-multi)", () => {
  const { inventory: i } = runInventory(repoOf("node-multi"));

  it("fastify plugins with prefixes, route() with several methods, NestJS with global prefix, ws and socket.io", () => {
    expect(ep(i)).toEqual([
      "CLASSIFIED fastify http GET /status",
      "CLASSIFIED fastify http GET /v1/users",
      "CLASSIFIED fastify http GET /v1/users/:id",
      "CLASSIFIED fastify http HEAD /status",
      "CLASSIFIED fastify http POST /hooks/payment",
      "CLASSIFIED nestjs http GET /api/invoices",
      "CLASSIFIED nestjs http GET /api/invoices/:id",
      "CLASSIFIED nestjs http POST /api/invoices",
      "CLASSIFIED nestjs websocket-message quote /live",
      "CLASSIFIED socket.io websocket UPGRADE /socket.io",
      "CLASSIFIED socket.io websocket-message chat /",
      "CLASSIFIED ws websocket UPGRADE /ws",
      "INCONCLUSIVE fastify http GET null",
      "INCONCLUSIVE fastify http GET null",
      "INCONCLUSIVE node-http http null null",
      "INCONCLUSIVE socket.io websocket-message null /",
    ]);
    expect(i.consumers.map((c) => [c.framework, c.source])).toEqual([["nestjs-microservices", "invoice.paid"]]);
  });

  it("unresolvable constructs are explicit: plugin wrapper, regex route, raw http server, dynamic event, unsupported framework, syntax errors", () => {
    const reasons = i.endpoints.filter((e) => e.status === "INCONCLUSIVE").flatMap((e) => e.reasons).join("\n");
    expect(reasons).toMatch(/mount prefix not statically resolvable/);
    expect(reasons).toMatch(/dynamic route path/);
    expect(reasons).toMatch(/raw node:http server/);
    expect(reasons).toMatch(/event name not static/);
    expect(analysis(i, "node.unsupported.koa")).toMatchObject({ status: "INCONCLUSIVE", units: ["src/legacy-koa.ts"] });
    expect(analysis(i, "node.syntax")!.units[0]).toMatch(/^src\/broken\.ts/);
    expect(analysis(i, "node.mounts")!.reason).toMatch(/fastify-plugin/);
    expect(i.inventory.frameworks.find((f) => f.framework === "koa")).toMatchObject({ adapter: "UNSUPPORTED" });
  });

  it("a webhook candidate with no verification indicator stays visible as such", () => {
    const w = find(i, "POST", "/hooks/payment").webhook!;
    expect(w.chain.authentication.status).toBe("NO_INDICATOR_FOUND");
    expect(w.chain.replay.indicators.map((x) => x.indicator)).toContain("timestamp header 'webhook-timestamp'");
  });

  it("a Node native addon is a metadata-level interop boundary; its C++ is NOT_PERFORMED", () => {
    expect(i.inventory.interop.map((x) => x.boundary)).toEqual(["Node.js ↔ native addon / FFI"]);
    expect(analysis(i, "cpp.endpoints")).toMatchObject({ status: "NOT_PERFORMED", units: ["native/math.cc"], deferred_to: "Stage 5B" });
  });
});

describe("C#/ASP.NET: discovered and classified; syntax-only endpoint inventory since Stage 5 (fixture csharp-api)", () => {
  const { inventory: i } = runInventory(repoOf("csharp-api"));

  it("discovers projects, solution, frameworks and entry points as data", () => {
    const projects = i.inventory.projects as { path: string; format: string; frameworks: string[]; toolchain: { key: string; value: string }[] }[];
    expect(projects.map((p) => `${p.format} ${p.path}`)).toEqual(["sln Shop.sln", "msbuild-csproj src/Api/Api.csproj", "msbuild-csproj tests/Api.Tests/Api.Tests.csproj"]);
    expect(projects[1]!.frameworks).toEqual(["aspnetcore", "grpc-aspnetcore"]);
    expect(i.inventory.frameworks.map((f) => [f.framework, f.adapter, f.deferred_to])).toEqual([
      ["aspnetcore", "SUPPORTED", null], ["grpc-aspnetcore", "SUPPORTED", null],
    ]);
  });

  it("lists C# endpoints from syntax only: PARTIAL coverage, semantic model NOT_PERFORMED, nothing claims completeness", () => {
    const a = analysis(i, "csharp.endpoints")!;
    expect(a.status).toBe("PARTIAL");
    expect(a.reason).toMatch(/not evidence that none exist/);
    expect(a.units).toContain("src/Api/Program.cs");
    expect(i.endpoints.map((e) => `${e.status} ${e.method} ${e.path} ${e.registration.path}`)).toEqual([
      "CLASSIFIED POST /api/Orders src/Api/Controllers/OrdersController.cs",
      "CLASSIFIED GET /ping src/Api/Program.cs",
      "CLASSIFIED POST /webhooks/stripe src/Api/Program.cs",
      "INCONCLUSIVE ANY null src/Api/Program.cs",
    ]);
    expect(analysis(i, "csharp.semantic-model")).toMatchObject({ status: "NOT_PERFORMED", deferred_to: "Stage 8" });
    expect(i.gate.complete_endpoint_verification).toBe(false);
    expect(i.gate.blockers.some((b) => b.startsWith("NOT_PERFORMED:csharp.semantic-model"))).toBe(true);
    expect(i.coverage.endpoints).toMatchObject({ discovered: 4, classified: 3, inconclusive: 1, runtime_tested: 0 });
    expect(analysis(i, "csharp.values")!.status).toBe("PARTIAL");
  });

  it("declared RPC contracts stay documented-only while the gRPC service class is not in the analyzed sources", () => {
    expect(i.documented_only.map((d) => `${d.method} ${d.path}`)).toEqual(["RPC /shop.pricing.Pricing/Quote", "RPC-STREAM /shop.pricing.Pricing/Stream"]);
  });
});

describe("C++: metadata as data, semantic analysis NOT_PERFORMED (fixtures cpp-cmake, cpp-vs)", () => {
  const cm = runInventory(repoOf("cpp-cmake")).inventory;
  const vs = runInventory(repoOf("cpp-vs")).inventory;

  it("reads CMake without configuring it: targets, standard, flags, dependencies, unresolved variables", () => {
    expect(cm.inventory.cpp.targets).toEqual([
      { project: "CMakeLists.txt", name: "price_server", kind: "executable", unresolved: false },
      { project: "CMakeLists.txt", name: "native_pricing", kind: "shared", unresolved: false },
      { project: "CMakeLists.txt", name: "${PROJECT_NAME}_tool", kind: "executable", unresolved: true },
    ]);
    expect(cm.inventory.cpp.toolchain).toContainEqual({ path: "CMakeLists.txt", key: "CMAKE_CXX_STANDARD", value: "20" });
    expect(cm.inventory.cpp.flags_of_interest.map((f) => f.flag)).toEqual(["-fno-stack-protector (CMAKE_CXX_FLAGS, line 4)", "-fwrapv (add_compile_options, line 8)"]);
    expect(cm.inventory.cpp.network_frameworks).toEqual(["crow"]);
    expect(cm.inventory.cpp.build_metadata).toEqual([{ path: "CMakeLists.txt", format: "cmake", status: "PARTIAL" }, { path: "vcpkg.json", format: "vcpkg", status: "PARSED" }]);
    expect(analysis(cm, "metadata.partial")!.units[0]).toMatch(/procedural CMake \(if\) not evaluated/);
  });

  it("macro-driven and custom routes are not enumerated: C++ endpoints NOT_PERFORMED, coverage incomplete", () => {
    const a = analysis(cm, "cpp.endpoints")!;
    expect(a).toMatchObject({ status: "NOT_PERFORMED", deferred_to: "Stage 5B" });
    expect(a.reason).toMatch(/network frameworks detected from build metadata: crow/);
    expect(a.reason).toMatch(/macro-driven and custom registrations remain unresolved/);
    expect(a.units).toEqual(expect.arrayContaining(["src/main.cpp", "src/routes.cpp", "include/util.h", "src/routes.h"]));
    expect(cm.endpoints).toEqual([]);
    expect(cm.gate.complete_endpoint_verification).toBe(false);
  });

  it("missing compilation metadata and unavailable analyzers are explicit", () => {
    expect(analysis(cm, "cpp.compile-metadata")).toMatchObject({ status: "INCONCLUSIVE", units: ["src/main.cpp", "src/pricing.cpp", "src/routes.cpp", "src/tool.cpp"] });
    expect(analysis(cm, "cpp.header-language")).toMatchObject({ status: "INCONCLUSIVE", units: ["include/util.h", "src/routes.h"] });
    expect(analysis(cm, "cpp.security")).toMatchObject({ status: "NOT_PERFORMED", deferred_to: "Stage 5B / 10 / 11" });
    expect(analysis(cm, "cpp.values")!.status).toBe("NOT_PERFORMED");
    expect(analysis(vs, "cpp.compile-metadata")).toMatchObject({ status: "INCONCLUSIVE", units: ["Native/parser.cpp"] });
    expect(vs.inventory.cpp.compile_db).toEqual({ present: true, covered_sources: 1, uncovered_sources: ["Native/parser.cpp"] });
  });

  it("reads Visual Studio C++ projects and mixed managed/native solutions as data", () => {
    expect(vs.inventory.cpp.targets).toEqual([{ project: "Native/Native.vcxproj", name: "Native", kind: "DynamicLibrary", unresolved: false }]);
    expect(vs.inventory.cpp.toolchain).toEqual(expect.arrayContaining([{ path: "Native/Native.vcxproj", key: "LanguageStandard", value: "stdcpp17" }, { path: "compile_commands.json", key: "compiler", value: "cl.exe" }]));
    expect(vs.inventory.cpp.flags_of_interest.map((f) => f.flag)).toEqual(["BufferSecurityCheck=false (/GS-)", "/GS-", "AllowUnsafeBlocks=true"]);
    expect(vs.inventory.interop.map((x) => x.boundary)).toEqual([
      "C# ↔ C++ (ProjectReference)", "mixed managed/native solution", "C# unsafe code (pointers / native memory)", "shared library / C ABI export surface", "C# native interop: dllimport",
    ]);
    expect(vs.inventory.cpp.network_frameworks).toEqual(["cpprestsdk"]);
    expect(analysis(vs, "csharp.interop")).toMatchObject({ status: "PARTIAL", units: ["Managed/Interop.cs"] });
    expect(vs.inventory.interop.map((x) => x.boundary)).toContain("C# native interop: dllimport");
    expect(analysis(vs, "metadata.partial")!.units[0]).toMatch(/Condition attributes not evaluated.*<Import> files not evaluated/);
  });

  it("nothing is built: no build directories or artifacts appear", () => {
    expect(cm.inventory.cpp.compile_db.present).toBe(false);
    for (const i of [cm, vs]) expect(i.analyses.every((a) => a.status !== "PERFORMED")).toBe(true);
  });
});
