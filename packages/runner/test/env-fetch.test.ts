import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ENV_DISCOVERY_SCHEMA, type EnvDeclaration, type EnvDiscovery, type EnvUnit } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { hashEnvironmentRecipe, planEnvironmentRecipe, type EnvRecipeV1 } from "../src/env-recipe.js";
import { createEnvironmentFetchManifest, environmentFetchManifestHash, fetchEnvironmentArtifacts, validateEnvironmentFetchManifest } from "../src/env-fetch.js";
import { ENV_DEFAULTS } from "../src/env-defaults.js";
import { discoverEnvironment } from "../src/env-discover.js";

const decl = (kind: EnvDeclaration["kind"], value: string): EnvDeclaration => ({ kind, value, path: "package.json", line: 1, conditional: false, unresolved: null, sha256: "a".repeat(64) });
const node: EnvUnit = { id: "node:package.json", ecosystem: "node", dir: "", manifest: "package.json", declarations: [decl("node.version_file", ENV_DEFAULTS.node.version)] };
const discovery: EnvDiscovery = { schema: ENV_DISCOVERY_SCHEMA, units: [node], repo_declarations: [], unsupported_build_files: [], uncovered_sources: [], problems: [] };
async function withTempCache<T>(run: (path: string) => Promise<T>): Promise<T> {
  const path = mkdtempSync(join(tmpdir(), "cdas-env-fetch-"));
  try { return await run(path); } finally { rmSync(path, { recursive: true, force: true }); }
}
const recipeWithDotnetArchive = (): { recipe: EnvRecipeV1; hash: string } => {
  const nodeResolution = resolveEnvironment(discovery);
  const dotnetUnit: EnvUnit = { id: "dotnet:app.csproj", ecosystem: "dotnet", dir: "", manifest: "app.csproj", declarations: [decl("dotnet.global_json_sdk", "8.0.426"), decl("dotnet.target_framework", "net8.0")] };
  // Isolate fetch-manifest behavior from the resolver's separate unresolved project-compatibility limitation.
  const resolvedDotnet = resolveEnvironment({ ...discovery, units: [dotnetUnit] });
  const dotnetResolution = { ...resolvedDotnet, units: resolvedDotnet.units.map((unit) => ({ ...unit, limitations: [] })) };
  const plan = planEnvironmentRecipe({ ...nodeResolution, units: [...nodeResolution.units, ...dotnetResolution.units] });
  if (plan.status !== "READY_FOR_FETCH" || !plan.recipe || !plan.recipe_hash) throw new Error("expected test recipe to resolve");
  return { recipe: plan.recipe, hash: plan.recipe_hash };
};

describe("Stage 15b verified artifact fetching", () => {
  it("stops before base image acquisition when the shared run deadline has expired", async () => {
    const plan = planEnvironmentRecipe(resolveEnvironment(discovery));
    const recipe = plan.recipe!;
    const manifest = createEnvironmentFetchManifest(recipe, plan.recipe_hash!);
    let calls = 0;
    const result = await withTempCache(cache => fetchEnvironmentArtifacts(manifest, recipe, cache, {
      deadlineMs: Date.now() - 1,
      ensureBaseImage: async () => { calls++; return "FETCHED"; },
    }));
    expect(result).toMatchObject({ status: "FETCH_FAILED", failure_code: "RUN_BUDGET_EXHAUSTED" });
    expect(calls).toBe(0);
  });

  it("validates deterministic manifests and acquires only the approved base image", async () => {
    const plan = planEnvironmentRecipe(resolveEnvironment(discovery));
    const recipe = plan.recipe!;
    const hash = plan.recipe_hash!;
    const manifest = createEnvironmentFetchManifest(recipe, hash);
    expect(environmentFetchManifestHash(manifest)).toBe(environmentFetchManifestHash(manifest));
    expect(manifest.items).toEqual([]);
    let baseImageChecked = false;
    const result = await withTempCache((cache) => fetchEnvironmentArtifacts(manifest, recipe, cache, {
      ensureBaseImage: async (reference, digest) => { baseImageChecked = reference === recipe.baseImage.reference && digest === recipe.baseImage.digest; return baseImageChecked ? "FETCHED" : "FAILED"; },
    }));
    expect(result).toMatchObject({ status: "FETCHED", failure_code: null, records: [{ id: "base-image", status: "FETCHED", sha256: recipe.baseImage.digest }] });
    expect(baseImageChecked).toBe(true);
  });

  it("passes the shared absolute run deadline into pinned image pulls", async () => {
    const plan = planEnvironmentRecipe(resolveEnvironment(discovery));
    const recipe = plan.recipe!;
    const manifest = createEnvironmentFetchManifest(recipe, plan.recipe_hash!);
    const deadlineMs = Date.now() + 45 * 60_000;
    const observedDeadlines: Array<number | undefined> = [];
    const result = await withTempCache(cache => fetchEnvironmentArtifacts(manifest, recipe, cache, {
      deadlineMs,
      ensureBaseImage: async (_reference, _digest, _signal, passedDeadline) => { observedDeadlines.push(passedDeadline); return "FETCHED"; },
    }));
    expect(result.status).toBe("FETCHED");
    expect(observedDeadlines).toEqual([deadlineMs]);
  });

  it("rejects unapproved sources, redirects and digest mismatches before writing", async () => {
    const bytes = new TextEncoder().encode("tampered");
    const { recipe, hash } = recipeWithDotnetArchive();
    const badRecipe = { ...recipe, archives: [{ ...recipe.archives[0]!, url: "https://attacker.invalid/payload" }] };
    expect(() => createEnvironmentFetchManifest(badRecipe, hashEnvironmentRecipe(badRecipe))).toThrow("invalid environment recipe");
    const manifest = createEnvironmentFetchManifest(recipe, hash);
    const writes: string[] = [];
    const mismatch = await withTempCache((cache) => fetchEnvironmentArtifacts(manifest, recipe, cache, {
      ensureBaseImage: async () => "FETCHED",
      fetcher: async (url) => ({ ok: true, status: 200, url, arrayBuffer: async () => bytes.buffer as ArrayBuffer }),
      writer: (path) => writes.push(path),
    }));
    expect(mismatch.failure_code).toBe("ARTIFACT_DIGEST_MISMATCH");
    expect(writes).toHaveLength(0);
    const redirected = await withTempCache((cache) => fetchEnvironmentArtifacts(manifest, recipe, cache, {
      ensureBaseImage: async () => "FETCHED",
      fetcher: async () => ({ ok: true, status: 200, url: "https://attacker.invalid/payload", arrayBuffer: async () => bytes.buffer as ArrayBuffer }),
      writer: (path) => writes.push(path),
    }));
    expect(redirected.failure_code).toBe("FETCH_SOURCE_NOT_ALLOWED");
    expect(writes).toHaveLength(0);
    let requests = 0;
    const allowedRedirect = await withTempCache((cache) => fetchEnvironmentArtifacts(manifest, recipe, cache, {
      ensureBaseImage: async () => "FETCHED",
      fetcher: async (url) => {
        requests++;
        return requests === 1
          ? { ok: false, status: 302, url, headers: { get: () => "https://dotnetcli.azureedge.net/release?token=secret" }, arrayBuffer: async () => new ArrayBuffer(0) }
          : { ok: true, status: 200, url, arrayBuffer: async () => bytes.buffer as ArrayBuffer };
      },
      writer: (path) => writes.push(path),
    }));
    expect(allowedRedirect.failure_code).toBe("ARTIFACT_DIGEST_MISMATCH");
    expect(JSON.stringify(allowedRedirect)).not.toContain("secret");
  });

  it("refuses a failed pinned base-image acquisition before artifact requests", async () => {
    const { recipe, hash } = recipeWithDotnetArchive();
    const manifest = createEnvironmentFetchManifest(recipe, hash);
    let requested = false;
    const result = await withTempCache((cache) => fetchEnvironmentArtifacts(manifest, recipe, cache, {
      ensureBaseImage: async () => "FAILED",
      fetcher: async (url) => { requested = true; return { ok: true, status: 200, url, arrayBuffer: async () => new ArrayBuffer(0) }; },
    }));
    expect(result.failure_code).toBe("BASE_IMAGE_FETCH_FAILED");
    expect(requested).toBe(false);
  });

  it.each([
    ["ARTIFACT_DIGEST_MISMATCH", 64, false, 2],
    ["ARTIFACT_SIZE_INVALID", 4, false, 1],
    ["FETCH_CANCELLED", 64, true, 1],
  ] as const)("cleans partial downloads after %s on the streaming path", async (code, maxBytes, cancel, attempts) => {
    const { recipe, hash } = recipeWithDotnetArchive();
    const manifest = createEnvironmentFetchManifest(recipe, hash);
    const abort = new AbortController();
    let requests = 0;
    await withTempCache(async (cache) => {
      const result = await fetchEnvironmentArtifacts(manifest, recipe, cache, {
        ensureBaseImage: async () => "FETCHED",
        maxBytes,
        signal: abort.signal,
        fetcher: async (url) => {
          requests++;
          const body = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(Uint8Array.of(1, 2, 3));
              controller.enqueue(Uint8Array.of(4, 5, 6));
              if (!cancel) controller.close();
              else setTimeout(() => abort.abort(), 20);
            },
          });
          return { ok: true, status: 200, url, body, arrayBuffer: async () => { throw new Error("stream was buffered"); } };
        },
      });
      expect(result.failure_code).toBe(code);
      expect(requests).toBe(attempts);
      expect(readdirSync(cache, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile())).toEqual([]);
    });
  });

  it("downloads a streamed package again instead of reusing a prior artifact", async () => {
    const chunk = Buffer.alloc(64 * 1024, 0x41);
    const pieces = 16;
    const digest = createHash("sha512");
    for (let i = 0; i < pieces; i++) digest.update(chunk);
    const files: Record<string, string> = {
      ".node-version": ENV_DEFAULTS.node.version,
      "package.json": '{"name":"sample","dependencies":{"demo":"1.0.0"}}',
      "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: {
        "": { name: "sample", dependencies: { demo: "1.0.0" } },
        "node_modules/demo": { version: "1.0.0", resolved: "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz", integrity: `sha512-${digest.digest("base64")}` },
      } }),
    };
    const read = (path: string) => files[path] ?? null;
    const plan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read }), read), read);
    expect(plan.status, JSON.stringify(plan.blockers)).toBe("READY_FOR_FETCH");
    const recipe = plan.recipe!;
    const manifest = createEnvironmentFetchManifest(recipe, plan.recipe_hash!);
    expect(manifest.items).toHaveLength(1);
    let requests = 0;
    await withTempCache(async (cache) => {
      const options = {
        ensureBaseImage: async () => "FETCHED" as const,
        fetcher: async (url: string) => {
          requests++;
          let remaining = pieces;
          return { url, ok: true, status: 200, body: new ReadableStream<Uint8Array>({
            pull(controller) {
              if (remaining-- > 0) controller.enqueue(chunk);
              else controller.close();
            },
          }), arrayBuffer: async () => { throw new Error("stream was buffered"); } };
        },
      };
      const bytes = chunk.length * pieces;
      const result = await fetchEnvironmentArtifacts(manifest, recipe, cache, options);
      expect(result.records[1]).toMatchObject({ status: "FETCHED", bytes });
      expect(statSync(join(cache, manifest.items[0]!.destination)).size).toBe(bytes);
      const second = await fetchEnvironmentArtifacts(manifest, recipe, cache, options);
      expect(second.records[1]).toMatchObject({ status: "FETCHED", bytes, sha256: result.records[1]!.sha256 });
      expect(requests).toBe(2);
    });
  });

  it("builds manifest for Node+Python recipe with Node item and round-trips through validateEnvironmentFetchManifest", () => {
    const files: Record<string, string> = {
      "app.js": "console.log('node');\n",
      "calculator.py": "def add(a, b): return a + b\n",
    };
    const disc = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null });
    const res = resolveEnvironment(disc, (p) => files[p] ?? null);
    const plan = planEnvironmentRecipe(res);
    expect(plan.status).toBe("READY_FOR_FETCH");
    const recipe = plan.recipe!;
    const hash = plan.recipe_hash!;
    const manifest = createEnvironmentFetchManifest(recipe, hash);
    const nodeItem = manifest.items.find((item) => item.id.startsWith("node-"));
    expect(nodeItem).toBeDefined();
    expect(nodeItem?.destination).toBe(`archives/node-${ENV_DEFAULTS.node.version}-linux-x64.archive`);
    expect(nodeItem?.allowedHostPolicy).toBe("cdas.fetch.nodejs.v1");
    expect(validateEnvironmentFetchManifest(manifest)).toBe(true);
  });

  it("rejects Node archive with wrong digest or non-nodejs.org URL", () => {
    const files: Record<string, string> = {
      "app.js": "console.log('node');\n",
      "calculator.py": "def add(a, b): return a + b\n",
    };
    const disc = discoverEnvironment({ paths: Object.keys(files).sort(), read: (p) => files[p] ?? null });
    const res = resolveEnvironment(disc, (p) => files[p] ?? null);
    const plan = planEnvironmentRecipe(res);
    const recipe = plan.recipe!;
    const hash = plan.recipe_hash!;
    const manifest = createEnvironmentFetchManifest(recipe, hash);

    const badDigestManifest = {
      ...manifest,
      items: manifest.items.map((item) => item.id.startsWith("node-") ? { ...item, digest: "a".repeat(64) } : item),
    };
    expect(validateEnvironmentFetchManifest(badDigestManifest)).toBe(false);

    const badUrlManifest = {
      ...manifest,
      items: manifest.items.map((item) => item.id.startsWith("node-") ? { ...item, url: "https://evil.com/node.tar.gz" } : item),
    };
    expect(validateEnvironmentFetchManifest(badUrlManifest)).toBe(false);

    const tamperedRecipe = {
      ...recipe,
      archives: recipe.archives.map((a) => a.id.startsWith("node-") ? { ...a, digest: "b".repeat(64) } : a),
    };
    expect(() => createEnvironmentFetchManifest(tamperedRecipe as EnvRecipeV1, hash)).toThrow();

    const tamperedUrlRecipe = {
      ...recipe,
      archives: recipe.archives.map((a) => a.id.startsWith("node-") ? { ...a, url: "https://evil.com/node.tar.gz" } : a),
    };
    expect(() => createEnvironmentFetchManifest(tamperedUrlRecipe as EnvRecipeV1, hash)).toThrow();
  });
});

