import { createHash } from "node:crypto";
import { /* unused: existsSync, */ mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { ENV_DISCOVERY_SCHEMA, discoverEnvironment, type EnvDeclaration, type EnvDiscovery, type EnvUnit } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { planEnvironmentRecipe } from "../src/env-recipe.js";
import { createEnvironmentFetchManifest } from "../src/env-fetch.js";
import { buildAndCacheEnvironment } from "../src/env-cache.js";
import type { DockerCommand, DockerCommandExecutor } from "../src/env-build.js";
import { ENV_DEFAULTS } from "../src/env-defaults.js";

const d = (kind: EnvDeclaration["kind"], value: string): EnvDeclaration => ({ kind, value, path: "package.json", line: 1, conditional: false, unresolved: null, sha256: "a".repeat(64) });
const unit: EnvUnit = { id: "node:package.json", ecosystem: "node", dir: "", manifest: "package.json", declarations: [d("node.version_file", ENV_DEFAULTS.node.version)] };
const discovery: EnvDiscovery = { schema: ENV_DISCOVERY_SCHEMA, units: [unit], repo_declarations: [], unsupported_build_files: [], uncovered_sources: [], problems: [] };
const plan = planEnvironmentRecipe(resolveEnvironment(discovery));
const recipe = plan.recipe!;
const recipeHash = plan.recipe_hash!;
async function withRoot<T>(run: (root: string) => Promise<T>): Promise<T> {
  const root = mkdtempSync(join(tmpdir(), "cdas-env-cache-"));
  try { return await run(root); } finally { rmSync(root, { recursive: true, force: true }); }
}
function dockerMock(localImage = false, probeRecipe: typeof recipe = recipe): DockerCommand {
  let built = false;
  return (args) => {
    if (args[0] === "info") return { stdout: "linux/amd64", stderr: "" };
    if (args[0] === "version") return { stdout: "27.0.1", stderr: "" };
    if (args[0] === "buildx") return { stdout: "buildx v0.20.1", stderr: "" };
    if (args[0] === "build") { built = true; return { stdout: "", stderr: "" }; }
    if (args[0] === "image" && args[1] === "inspect" && args.at(-1)?.startsWith("cdas-env:") && !built && !localImage) throw new Error("No such image");
    if (args[0] === "image" && args[1] === "inspect") return { stdout: JSON.stringify({ Id: `sha256:${"c".repeat(64)}`, Os: "linux", Architecture: "amd64" }), stderr: "" };
    if (args[0] === "run") {
      const executable = args[5];
      const probeArgs = args.slice(6).join(" ");
      const requirements = probeRecipe.ecosystems.flatMap(profile => profile.requirements);
      const expected = (component: string, ecosystem?: string) => (ecosystem ? probeRecipe.ecosystems.find(profile => profile.name === ecosystem)?.requirements : requirements)?.find(requirement => requirement.component === component)?.version ?? "";
      let stdout = "";
      if (executable === "node") stdout = `v${expected("node", "node")}`;
      else if (executable === "npm") stdout = expected("package-manager", "node").replace(/^npm@/, "");
      else if (executable === "clang") stdout = `clang version ${expected("clang")}`;
      else if (executable === "cmake") stdout = `cmake version ${expected("cmake")}`;
      else if (executable === "gcc") stdout = `gcc (GCC) ${expected("gcc")}`;
      else if (executable === "dotnet") stdout = probeArgs.includes("--list-runtimes") ? `Microsoft.NETCore.App ${expected("dotnet-runtime")} [/opt/dotnet/shared/Microsoft.NETCore.App]` : expected("dotnet-sdk");
      else if (executable === "python3" && probeArgs.includes("platform.python_implementation")) stdout = expected("python-implementation");
      else if (executable === "python3" && probeArgs.includes("get_config_var('SOABI')")) stdout = `cpython-${expected("python-abi").replace(/^cp/, "")}-x86_64-linux-gnu`;
      else if (executable === "python3" && probeArgs.includes("import ssl")) stdout = "ok";
      else if (executable === "python3" && probeArgs.includes("ensurepip")) stdout = expected("package-manager", "python").replace(/^pip@/, "pip ");
      else if (executable === "python3") stdout = `Python ${expected("python", "python")}`;
      return { stdout, stderr: "" };
    }
    throw new Error("unexpected Docker invocation");
  };
}
const options = () => ({ ensureBaseImage: async () => "FETCHED" as const, docker: dockerMock() });

describe("Stage 15b cache and provenance", () => {
  it("creates Docker build contexts under the short run root, outside nested recipe staging", async () => {
    await withRoot(async root => {
      let contextPath: string | undefined;
      const delegate = dockerMock();
      const docker: DockerCommandExecutor = (args, env) => {
        if (args[0] === "build") contextPath = args.at(-1);
        return delegate(args, env);
      };
      const built = await buildAndCacheEnvironment(recipe, recipeHash, root, { ensureBaseImage: async () => "FETCHED", docker });
      expect(built.status).toBe("BUILT_UNAPPROVED");
      expect(contextPath).toBeDefined();
      expect(dirname(contextPath!)).toBe(root);
      expect(contextPath!.slice(dirname(contextPath!).length + 1)).toMatch(/^cdas-ctx-/);
    });
  });

  it("atomically publishes a complete unapproved image and refuses cross-call reuse", async () => {
    await withRoot(async (root) => {
      const first = await buildAndCacheEnvironment(recipe, recipeHash, root, options());
      expect(first).toMatchObject({ status: "BUILT_UNAPPROVED", recipe_hash: recipeHash, image_digest: `sha256:${"c".repeat(64)}`, failure_code: null });
      const entry = join(root, "environments", recipeHash);
      expect(readFileSync(join(entry, ".complete"), "utf8")).toContain("cdas.env_cache_complete.v1");
      expect(readFileSync(join(entry, "provenance.json"), "utf8")).toContain("cdas.env_provenance.v2");
      const second = await buildAndCacheEnvironment(recipe, recipeHash, root, options());
      expect(second).toMatchObject({ status: "BLOCKED", failure_code: "RUN_ARTIFACTS_ALREADY_EXIST", image_digest: null });
    });
  });

  it("ignores locally present recipe images and requires fresh base image acquisition", async () => {
    await withRoot(async (root) => {
      const polyglotFiles: Record<string, string> = {
        "native/CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(demo LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 20)\n",
        "web/package.json": '{"name":"web","engines":{"node":"22.23.3"},"packageManager":"npm@10.9.9","dependencies":{"semver":"^7.7.3"}}',
        "api/pyproject.toml": '[project]\nname="api"\nversion="1.0.0"\n',
        "api/.python-version": "3.14.8\n",
        "service/app.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
      };
      const packageBytes = Buffer.from("locked workspace package fixture");
      const packageSha512 = createHash("sha512").update(packageBytes).digest("hex");
      const packageIntegrity = `sha512-${Buffer.from(packageSha512, "hex").toString("base64")}`;
      polyglotFiles["web/package-lock.json"] = JSON.stringify({
        name: "web", lockfileVersion: 3, requires: true,
        packages: {
          "": { name: "web", dependencies: { semver: "^7.7.3" } },
          "node_modules/semver": { version: "7.7.3", resolved: "https://registry.npmjs.org/semver/-/semver-7.7.3.tgz", integrity: packageIntegrity },
        },
      });
      const readPolyglot = (path: string) => polyglotFiles[path] ?? null;
      const polyglotPlan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(polyglotFiles).sort(), read: path => readPolyglot(path) }), readPolyglot), readPolyglot);
      expect(polyglotPlan.status).toBe("READY_FOR_FETCH");
      const polyglotRecipe = polyglotPlan.recipe!;
      const polyglotHash = polyglotPlan.recipe_hash!;
      const manifest = createEnvironmentFetchManifest(polyglotRecipe, polyglotHash);
      expect(manifest.items.filter(item => item.kind === "archive")).toHaveLength(5);
      const fetchedUrls: string[] = [];
      let baseImageCalls = 0;
      const events: Array<{ name: string; fields?: Record<string, unknown> }> = [];
      const result = await buildAndCacheEnvironment(polyglotRecipe, polyglotHash, root, {
        docker: dockerMock(true, polyglotRecipe),
        fetcher: async url => {
          fetchedUrls.push(url);
          return { ok: true, status: 200, url, arrayBuffer: async () => packageBytes.buffer.slice(packageBytes.byteOffset, packageBytes.byteOffset + packageBytes.byteLength) as ArrayBuffer };
        },
        ensureBaseImage: async () => { baseImageCalls++; throw new Error("verified local image must skip image acquisition"); },
      }, { event: (name, fields) => events.push({ name, fields }) });
      expect(result).toMatchObject({ status: "BLOCKED", recipe_hash: polyglotHash, image_digest: null });
      expect(fetchedUrls).toEqual([]);
      expect(baseImageCalls).toBe(1);
      expect(events.map(event => event.name)).toContain("runner.env_image.fresh_build_required");
      expect(events.map(event => event.name)).toContain("runner.env_cache.fetch_start");
      expect(events.find(event => event.name === "runner.env_cache.fetch_start")?.fields).toMatchObject({ decision: "full_manifest_for_fresh_image_build", selected_artifact_count: manifest.items.length, skip_image_acquisition: false });
    });
  });

  it("rejects altered provenance and does not call it a cache hit", async () => {
    await withRoot(async (root) => {
      await buildAndCacheEnvironment(recipe, recipeHash, root, options());
      const provenance = join(root, "environments", recipeHash, "provenance.json");
      writeFileSync(provenance, "{}\n");
      const result = await buildAndCacheEnvironment(recipe, recipeHash, root, options());
      expect(result.status).toBe("BLOCKED");
      expect(result.failure_code).toBe("RUN_ARTIFACTS_ALREADY_EXIST");
    });
  });

  it("enforces the exclusive per-recipe lock", async () => {
    await withRoot(async (root) => {
      const envRoot = join(root, "environments");
      mkdirSync(join(envRoot, `.${recipeHash}.lock`), { recursive: true });
      const result = await buildAndCacheEnvironment(recipe, recipeHash, root, options());
      expect(result.failure_code).toBe("CACHE_LOCKED");
    });
  });
});
