import { describe, expect, it } from "vitest";
import { getApprovedEnvironmentExecution, mintLocalReviewPermit } from "../src/env-approval.js";
import { ENV_DEFAULTS } from "../src/env-defaults.js";
import { ENV_DISCOVERY_SCHEMA, type EnvDeclaration, type EnvDiscovery, type EnvUnit } from "../src/env-discover.js";
import { planEnvironmentRecipe } from "../src/env-recipe.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { DEFAULT_SANDBOX, validateConfig } from "../src/sandbox.js";

const nodeUnit: EnvUnit = { id: "node:package.json", ecosystem: "node", dir: "", manifest: "package.json", declarations: [
  { kind: "node.version_file", path: ".node-version", line: 1, value: ENV_DEFAULTS.node.version, conditional: false, unresolved: null, sha256: "a".repeat(64) } satisfies EnvDeclaration,
] };
const nodeDiscovery: EnvDiscovery = { schema: ENV_DISCOVERY_SCHEMA, units: [nodeUnit], repo_declarations: [], unsupported_build_files: [], uncovered_sources: [], problems: [] };
const recipePlan = planEnvironmentRecipe(resolveEnvironment(nodeDiscovery));

describe("Stage 15c environment execution permit", () => {
  it("mints a local-review permit bound to the exact recipe and image, which the sandbox accepts within the central ceilings", () => {
    if (!recipePlan.recipe || !recipePlan.recipe_hash) throw new Error("recipe fixture did not resolve");
    const imageDigest = `sha256:${"b".repeat(64)}`;
    const permit = mintLocalReviewPermit(recipePlan.recipe, recipePlan.recipe_hash, imageDigest);
    expect(permit).not.toBeNull();
    expect(getApprovedEnvironmentExecution(permit!)).toMatchObject({ recipe_hash: recipePlan.recipe_hash, image_digest: imageDigest, image: `cdas-env:${recipePlan.recipe_hash}`, interpreter: "node" });
    const environment = getApprovedEnvironmentExecution(permit!)!;
    expect(validateConfig({ ...DEFAULT_SANDBOX, image: environment.image, memory_mb: 4096, cpus: 4, pids: 1024, tmpfs_mb: 256 }, permit!)).toEqual([]);
    expect(validateConfig({ ...DEFAULT_SANDBOX, image: environment.image, memory_mb: 4097 }, permit!)).toContain("memory_mb=4097 exceeds the central CDAS ceiling 4096");
  });

  it("an object that was not minted is not a permit", () => {
    expect(getApprovedEnvironmentExecution({})).toBeNull();
  });
});
