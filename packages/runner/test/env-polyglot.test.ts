import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { discoverEnvironment } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { environmentImageStages, hashEnvironmentRecipe, planEnvironmentRecipe, renderEnvironmentDockerfile, validateEnvironmentRecipe } from "../src/env-recipe.js";
import { createEnvironmentFetchManifest, fetchEnvironmentArtifacts, validateEnvironmentFetchManifest, type FetchResult } from "../src/env-fetch.js";
import { buildEnvironmentImage, environmentBuildNetwork } from "../src/env-build.js";
import { CPP_IMAGES } from "../src/cpp-images.js";
import { PYTHON_IMAGES } from "../src/python-images.js";

function fixture(python = "3.14.8", languages = ["cpp", "node", "python", "dotnet"]) {
  const files: Record<string, string> = {};
  if (languages.includes("cpp")) files["native/CMakeLists.txt"] = "cmake_minimum_required(VERSION 3.20)\nproject(demo LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 20)\n";
  if (languages.includes("node")) files["web/package.json"] = '{"name":"web","engines":{"node":"22.23.3"},"packageManager":"npm@10.9.9"}';
  if (languages.includes("python")) { files["api/pyproject.toml"] = '[project]\nname="api"\nversion="1.0.0"\n'; files["api/.python-version"] = python; }
  if (languages.includes("dotnet")) files["service/app.csproj"] = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>';
  const read = (path: string) => files[path] ?? null;
  return planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read }), read), read);
}
async function temporary<T>(run: (path: string) => Promise<T>) {
  const path = mkdtempSync(join(tmpdir(), "cdas-polyglot-"));
  try { return await run(path); } finally { rmSync(path, { recursive: true, force: true }); }
}

describe("P2 pinned polyglot image composition", () => {
  it("plans and binds every non-empty combination of the four supported image languages", () => {
    const languages = ["cpp", "node", "python", "dotnet"];
    for (let mask = 1; mask < (1 << languages.length); mask += 1) {
      const selected = languages.filter((_, bit) => (mask & (1 << bit)) !== 0);
      const plan = fixture("3.14.8", selected);
      expect(plan.status, `${selected.join("+")}: ${JSON.stringify(plan.blockers)}`).toBe("READY_FOR_FETCH");
      const recipe = plan.recipe!;
      const expectedProfiles = selected.map(language => language === "cpp" ? "cpp" : language).sort();
      expect(recipe.ecosystems.map(profile => profile.name).sort(), selected.join("+")).toEqual(expectedProfiles);
      const manifest = createEnvironmentFetchManifest(recipe, plan.recipe_hash!);
      expect(validateEnvironmentFetchManifest(manifest), selected.join("+")).toBe(true);
      const imageStages = manifest.image_stages ?? [];
      expect(imageStages, selected.join("+")).toEqual(environmentImageStages(recipe));
      expect(recipe.dependencyDigests).toEqual(expect.arrayContaining(imageStages.map(stage => `sha256:${stage.digest}`)));
      expect(environmentBuildNetwork(recipe), selected.join("+")).toBe(selected.includes("cpp") ? "default" : "none");
    }
  });

  it("composes four resolved languages with a private Python prefix and every image stage declared", () => {
    const plan = fixture();
    expect(plan.status, JSON.stringify(plan.blockers)).toBe("READY_FOR_FETCH");
    const recipe = plan.recipe!;
    expect(recipe.baseImage.reference).toBe(CPP_IMAGES[0]!.image);
    expect(recipe.ecosystems.map(p => p.name)).toEqual(["cpp", "dotnet", "node", "python"]);
    const python = PYTHON_IMAGES.find(p => p.python === "3.14.8")!;
    expect(recipe.ecosystems.find(p => p.name === "python")!.requirements.find(r => r.component === "python")).toMatchObject({ installMethod: "image-stage", artifactIds: [python.image] });
    const dockerfile = renderEnvironmentDockerfile(recipe);
    expect(dockerfile).toContain(`COPY --from=${python.image} /usr/local/ /opt/python/`);
    expect(dockerfile).toContain("ENV PATH=/opt/python/bin:$PATH");
    expect(dockerfile).toContain("ENV LD_LIBRARY_PATH=/opt/python/lib:$LD_LIBRARY_PATH");
    expect(dockerfile).not.toContain("/usr/lib/x86_64-linux-gnu/libssl.so.3");
    const manifest = createEnvironmentFetchManifest(recipe, plan.recipe_hash!);
    expect(manifest.image_stages).toEqual(environmentImageStages(recipe));
    expect(manifest.image_stages!.some(s => s.reference === python.image)).toBe(true);
    for (const stage of manifest.image_stages!) expect(recipe.dependencyDigests).toContain(`sha256:${stage.digest}`);
    expect(validateEnvironmentFetchManifest(manifest)).toBe(true);
    expect(validateEnvironmentFetchManifest(JSON.parse(JSON.stringify(manifest)))).toBe(true);
    expect(fixture().recipe_hash).toBe(plan.recipe_hash);
  });

  it("preserves incompatible pinned Python versions and blocks mismatched native identities", () => {
    const plan = fixture("3.12.15");
    expect(plan).toMatchObject({ status: "NEEDS_SPECIFICATION", recipe: null });
    expect(plan.blockers).toContainEqual(expect.objectContaining({ code: "ECOSYSTEM_PROFILE_CONFLICT" }));
    const recipe = structuredClone(fixture().recipe!);
    recipe.ecosystems.find(p => p.name === "python")!.requirements.find(r => r.component === "python")!.version = "3.12.15";
    expect(validateEnvironmentRecipe(recipe).valid).toBe(false);
  });

  it("supports C++/.NET and Python/.NET without requiring an incidental Node project", () => {
    for (const languages of [["cpp", "dotnet"], ["python", "dotnet"], ["cpp", "python"]]) {
      const plan = fixture("3.14.8", languages);
      expect(plan.status, JSON.stringify(plan.blockers)).toBe("READY_FOR_FETCH");
      expect(plan.recipe!.ecosystems.some(p => p.name === "node")).toBe(false);
      expect(plan.recipe!.archives.some(a => a.id.startsWith("node-"))).toBe(false);
    }
  });

  it("rejects substituted, omitted or unbound stage identities before fetching", async () => {
    const recipe = fixture().recipe!;
    const manifest = createEnvironmentFetchManifest(recipe, hashEnvironmentRecipe(recipe));
    let calls = 0;
    await temporary(async root => {
      const missing = structuredClone(manifest); delete missing.image_stages;
      const result = await fetchEnvironmentArtifacts(missing, recipe, root, { ensureBaseImage: async () => { calls++; return "FETCHED"; } });
      expect(result.failure_code).toBe("FETCH_MANIFEST_INVALID");
    });
    expect(calls).toBe(0);
    const forged = structuredClone(manifest); forged.image_stages![0]!.digest = "a".repeat(64);
    expect(validateEnvironmentFetchManifest(forged)).toBe(false);
    const duplicate = structuredClone(manifest); duplicate.image_stages!.push(duplicate.image_stages![0]!);
    expect(validateEnvironmentFetchManifest(duplicate)).toBe(false);
    const tampered = structuredClone(recipe);
    tampered.ecosystems.find(p => p.name === "python")!.requirements.find(r => r.component === "python")!.artifactIds = [recipe.baseImage.reference];
    expect(validateEnvironmentRecipe(tampered).valid).toBe(false);
  });

  it("stops acquisition at an unavailable image stage before downloading archives", async () => {
    const recipe = fixture().recipe!;
    const manifest = createEnvironmentFetchManifest(recipe, hashEnvironmentRecipe(recipe));
    const checked: string[] = [];
    const result = await temporary(root => fetchEnvironmentArtifacts(manifest, recipe, root, {
      ensureBaseImage: async reference => { checked.push(reference); return checked.length === 1 ? "FETCHED" : "FAILED"; },
      fetcher: async () => { throw new Error("archives must not be fetched"); },
    }));
    expect(result.failure_code).toBe("IMAGE_STAGE_FETCH_FAILED");
    expect(checked).toEqual([recipe.baseImage.reference, manifest.image_stages![0]!.reference]);
  });

  it("preserves read-only Docker image-store failures as actionable acquisition evidence", async () => {
    const recipe = fixture().recipe!;
    const manifest = createEnvironmentFetchManifest(recipe, hashEnvironmentRecipe(recipe));
    const result = await temporary(root => fetchEnvironmentArtifacts(manifest, recipe, root, {
      ensureBaseImage: async () => { throw new Error("docker image pull: write /var/lib/containerd/meta.db: read-only file system"); },
    }));
    expect(result).toMatchObject({ status: "FETCH_FAILED", failure_code: "DOCKER_STORAGE_READ_ONLY" });
    expect(result.failure_detail).toContain("read-only file system");
  });

  it("refuses offline build without verified stage acquisition records", async () => {
    const recipe = fixture().recipe!;
    const hash = hashEnvironmentRecipe(recipe);
    const manifest = createEnvironmentFetchManifest(recipe, hash);
    const fetched: FetchResult = { schema: "cdas.env_fetch_result.v1", status: "FETCHED", failure_code: null, records: [{ id: "base-image", status: "FETCHED", sha256: recipe.baseImage.digest, bytes: 0 }] };
    let calls = 0;
    const result = await temporary(root => buildEnvironmentImage(recipe, hash, manifest, fetched, root, async () => { calls++; throw new Error("must not build"); }));
    expect(result.failure_code).toBe("IMAGE_STAGE_NOT_VERIFIED");
    expect(calls).toBe(0);
  });
});
