import { expect, it } from "vitest";
import { discoverEnvironment } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { planEnvironmentRecipe, validateEnvironmentRecipe } from "../src/env-recipe.js";
import { createEnvironmentFetchManifest, validateEnvironmentFetchManifest } from "../src/env-fetch.js";

export const wheel = { name: "flit-core", version: "4.1.0", filename: "flit_core-4.1.0-py3-none-any.whl", url: "https://files.pythonhosted.org/packages/38/2a/8ea4bd54734f0fcbb507c28cb6b79d72f528e40498178a01cb35fc5d686f/flit_core-4.1.0-py3-none-any.whl", sha256: "17398cdd2c38b24047a5a9c93089ec5c0bf12ec3d1469bbf69c27ed7965299db" };
export function pythonWheelFiles(prefix = "api/") {
  return { [`${prefix}pyproject.toml`]: '[project]\nname="api"\nversion="1.0.0"\ndependencies=["flit-core==4.1.0"]\n', [`${prefix}.python-version`]: "3.14.8", [`${prefix}pylock.toml`]: `lock-version="1.0"\n[[packages]]\nname="${wheel.name}"\nversion="${wheel.version}"\n[[packages.wheels]]\nname="${wheel.filename}"\nurl="${wheel.url}"\n[packages.wheels.hashes]\nsha256="${wheel.sha256}"\n` };
}
function fixture(files = pythonWheelFiles()) {
  const read = (path: string) => files[path] ?? null;
  const resolution = resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read }), read);
  return { resolution, read, plan: planEnvironmentRecipe(resolution, read) };
}
it("projects a nested PEP751 wheel lock into exact acquisition and immutable bundled-pip identities", () => {
  const { plan } = fixture();
  expect(plan.status, JSON.stringify(plan.blockers)).toBe("READY_FOR_FETCH");
  const recipe = plan.recipe!, manifest = createEnvironmentFetchManifest(recipe, plan.recipe_hash!);
  expect(recipe.ecosystems[0]!.packageSets[0]!.packages).toEqual([wheel]);
  expect(recipe.ecosystems[0]!.requirements.find(r => r.component === "package-manager")?.version).toBe("pip@26.2.1");
  expect(manifest.items).toMatchObject([{ algorithm: "sha256", digest: wheel.sha256, destination: `packages/python/${wheel.sha256}/${wheel.filename}` }]);
  expect(validateEnvironmentFetchManifest(manifest)).toBe(true);
  const forged = structuredClone(manifest); forged.items[0]!.destination = `packages/python/${wheel.sha256}/../escape.whl`;
  expect(validateEnvironmentFetchManifest(forged)).toBe(false);
  const changed = structuredClone(recipe); changed.ecosystems[0]!.requirements.find(r => r.component === "package-manager")!.version = "pip@99.0.0";
  expect(validateEnvironmentRecipe(changed).valid).toBe(false);
});
it("blocks incompatible wheels, unapproved hosts and index-only metadata", () => {
  for (const replacement of [wheel.filename.replace("py3-none-any", "cp310-cp310-win_amd64"), wheel.url.replace("files.pythonhosted.org", "evil.invalid")]) {
    const files = pythonWheelFiles(); files["api/pylock.toml"] = files["api/pylock.toml"]!.replaceAll(replacement.includes("://") ? wheel.url : wheel.filename, replacement);
    expect(fixture(files).plan.status).toBe("NEEDS_SPECIFICATION");
  }
});
