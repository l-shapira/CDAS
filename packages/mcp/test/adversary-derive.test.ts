import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { compileAdversaryConfig, loadAdversaryConfig, withDerivedDeclaration } from "@cdas/adversary";
import { declarationPath, deriveDeclarations, dotnetFixedPort, NOT_DERIVABLE } from "../src/adversary-derive.js";
import { isLinuxWebProject } from "../src/environment-execution.js";
import { withReviewExport } from "./dede-test-context.js";

const TMP = testTempPath(import.meta.url, "adversary-derive-tests");
const dirs: string[] = [];
function repo(files: Record<string, string>): string {
  mkdirSync(TMP, { recursive: true });
  const d = mkdtempSync(join(TMP, "r-"));
  dirs.push(d);
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(d, rel, ".."), { recursive: true });
    writeFileSync(join(d, rel), content);
  }
  return d;
}
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

describe("derived adversary declarations (no .cdas/adversary.json)", () => {
  it("writes ASP.NET and Express routes as request paths with whole-segment placeholders", () => {
    expect(declarationPath("/api/items/{id:int}")).toEqual({ path: "/api/items/{id}", params: { id: "1" } });
    expect(declarationPath("files/{*rest}")).toEqual({ path: "/files/{rest}", params: { rest: "1" } });
    expect(declarationPath("/u/:userId/posts/:postId?")).toEqual({ path: "/u/{userId}/posts/{postId}", params: { userId: "1", postId: "1" } });
    expect(declarationPath("/a/{_x}")).toEqual({ path: "/a/{p_x}", params: { p_x: "1" } });
    expect(declarationPath("/a b")).toBeNull();
  });

  it("uses the default of a PORT-named environment variable the code reads (GUI_PORT ?? 3737), not 3000", async () => {
    const make = (listenLine: string): string => repo({
      "package.json": JSON.stringify({ name: "svc", main: "server.js" }),
      "server.js": ["const app = require('express')();", listenLine, "app.get('/health', (q, r) => r.send('ok'));", "app.listen(PORT);"].join("\n"),
    });
    const port = async (line: string): Promise<number> => {
      const root = make(line);
      const d = await withReviewExport(root, () => deriveDeclarations({ root, imagePresent: () => true }));
      return (d.services[0]!.declaration.config as { target: { port: number } }).target.port;
    };
    expect(await port("const PORT = parseInt(process.env['GUI_PORT'] ?? '3737', 10);")).toBe(3737);
    expect(await port("const PORT = Number(process.env.PORT || 4100);")).toBe(4100);
    expect(await port("const PORT = parseInt(process.env.OTHER ?? '3737', 10);")).toBe(3000);
    expect(await port("const PORT = parseInt(process.env.GUI_PORT ?? '80', 10);")).toBe(3000);
  });

  it("derives a Node service from its endpoints and loads it only where the repository has no declaration", async () => {
    const root = repo({
      "package.json": JSON.stringify({ name: "svc", main: "server.js" }),
      "server.js": [
        "const express = require('express');",
        "const app = express();",
        "app.get('/health', (req, res) => res.send('ok'));",
        "app.post('/items/:id', (req, res) => res.json({}));",
        "app.listen(8081);",
      ].join("\n"),
    });
    const d = await withReviewExport(root, () => deriveDeclarations({ root, imagePresent: () => true }));
    expect(d.services).toHaveLength(1);
    const s = d.services[0]!;
    const cfg = s.declaration.config as { target: { start: string[]; port: number }; requests: { method: string; path: string; principal: string }[] };
    expect(cfg.target.start).toEqual(["node", "server.js"]);
    expect(cfg.target.port).toBe(8081);
    expect(cfg.requests.map((r) => `${r.method} ${r.path}`).sort()).toEqual(["GET /health", "POST /items/{id}"]);
    expect(compileAdversaryConfig(cfg, ".cdas/adversary.json", null).status).toBe("CONFIGURED");
    expect(d.not_tested.slice(0, NOT_DERIVABLE.length)).toEqual(NOT_DERIVABLE);

    expect(loadAdversaryConfig(root).status).toBe("MISSING");
    const inside = await withDerivedDeclaration(s.declaration, async () => loadAdversaryConfig(root));
    expect(inside.status).toBe("CONFIGURED");
    expect(inside.origin).toBe("DERIVED_FROM_CODE");
    // another root inside the same scope is not affected
    const other = repo({ "x.txt": "x" });
    expect((await withDerivedDeclaration(s.declaration, async () => loadAdversaryConfig(other))).status).toBe("MISSING");
  });

  it("relabels NOT_DERIVABLE[0] as LIMITED with a specific reason when a third-party auth provider has no local identity table", async () => {
    const root = repo({
      "package.json": JSON.stringify({ name: "svc", main: "server.js", dependencies: { "@clerk/nextjs": "^5.0.0" } }),
      "server.js": [
        "const express = require('express');",
        "const app = express();",
        "app.get('/health', (req, res) => res.send('ok'));",
        "app.listen(8081);",
      ].join("\n"),
    });
    const d = await withReviewExport(root, () => deriveDeclarations({ root, imagePresent: () => true }));
    expect(d.not_tested[0]).toContain("LIMITED");
    expect(d.not_tested[0]).toContain("clerk");
    expect(d.not_tested.slice(1, NOT_DERIVABLE.length)).toEqual(NOT_DERIVABLE.slice(1));
  });

  it("lists a .NET service with no published build as not tested, after one build attempt, without stopping", async () => {
    const root = repo({
      "Api/Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
      "Api/Program.cs": [
        "var builder = WebApplication.CreateBuilder(args);",
        "var app = builder.Build();",
        "app.MapGet(\"/api/status\", () => \"ok\");",
        "app.MapPost(\"/api/items/{id:int}\", (int id) => id);",
        "app.Run();",
      ].join("\n"),
    });
    let builds = 0;
    const d = await withReviewExport(root, () => deriveDeclarations({ root, cacheRoot: join(root, "..", "cache-none"), imagePresent: () => true, build: async () => { builds++; return { ok: false, text: JSON.stringify({ status: "AWAITING_APPROVAL", reasons: ["downloads need approval"] }) }; } }));
    expect(builds).toBe(1);
    expect(d.services).toEqual([]);
    expect(d.not_tested.some((n) => n.startsWith("Api/Api (2 endpoints): no published build"))).toBe(true);
    expect(d.notes.some((n) => n.includes("AWAITING_APPROVAL"))).toBe(true);

    const preview = await withReviewExport(root, () => deriveDeclarations({ root, needRuntime: false }));
    const cfg = preview.services[0]!.declaration.config as { target: { start: string[] } };
    expect(cfg.target.start).toEqual(["dotnet", ".cdas-app/Api_Api/Api.dll"]);
    expect(compileAdversaryConfig(cfg, ".cdas/adversary.json", null).status).toBe("CONFIGURED");
  });

  it("finds the port an ASP.NET project sets in its own code, which wins over ASPNETCORE_URLS", () => {
    const at = (src: string) => dotnetFixedPort("Api", new Set(["Api/Program.cs"]), () => src);
    expect(at('var url = Environment.GetEnvironmentVariable("X") ?? "http://127.0.0.1:47831"; await app.RunAsync(url);')?.port).toBe(47831);
    expect(at("builder.WebHost.ConfigureKestrel(o => o.ListenLocalhost(6001));")?.port).toBe(6001);
    expect(at('var docs = "http://localhost:9999"; app.Run();')).toBeNull();
  });

  it("publishes only Web SDK projects that can run on Linux", () => {
    expect(isLinuxWebProject('<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>')).toBe(true);
    expect(isLinuxWebProject('<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0-windows</TargetFramework></PropertyGroup></Project>')).toBe(false);
    expect(isLinuxWebProject('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>')).toBe(false);
  });
});
