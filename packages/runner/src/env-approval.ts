import type { EnvRecipeV1 } from "./env-recipe.js";
import { imageInterpreter } from "./python-images.js";

export interface ApprovedEnvironmentExecution {
  image: string;
  image_digest: string;
  recipe_hash: string;
  base_image: string;
  interpreter: "node" | "python" | "windows";
  os: "linux" | "windows";
  architecture: "amd64";
  image_reason: string;
  ecosystems: Array<{ language: string; requirements: Array<{ component: string; version: string; install_method: string }>; package_managers: string[]; package_count: number }>;
}
const executionPermits = new WeakMap<object, ApprovedEnvironmentExecution>();
export function getApprovedEnvironmentExecution(permit: object): ApprovedEnvironmentExecution | null { return executionPermits.get(permit) ?? null; }
export function mintLocalReviewPermit(recipe: EnvRecipeV1, recipeHash: string, imageDigest: string): object | null {
  const baseImage = (recipe.baseImage as { reference?: unknown })?.reference;
  if (typeof baseImage !== "string") return null;
  const interpreter = imageInterpreter(baseImage);
  if (!interpreter) return null;
  const permit = Object.freeze({});
  executionPermits.set(permit, { image: `cdas-env:${recipeHash}`, image_digest: imageDigest, recipe_hash: recipeHash, base_image: baseImage, interpreter,
    os: "linux", architecture: "amd64", image_reason: "selected by the Stage 15a resolver from the pinned approved image policy and detected environment requirements",
    ecosystems: recipe.ecosystems.map((p) => ({ language: p.name, requirements: p.requirements.map((r) => ({ component: r.component, version: r.version, install_method: r.installMethod })), package_managers: p.packageSets.map((l) => l.manager), package_count: p.packageSets.reduce((n, l) => n + l.packages.length, 0) })) });
  return permit;
}
/** Local-review permit for a Windows container image (Stage 10.11). Only runInWindowsSandbox accepts it; the Linux sandbox refuses it. */
export function mintWindowsLocalReviewPermit(imageTag: string, recipeHash: string, imageDigest: string, baseImage: string,
  ecosystems: ApprovedEnvironmentExecution["ecosystems"] = []): object {
  const permit = Object.freeze({});
  executionPermits.set(permit, { image: imageTag, image_digest: imageDigest, recipe_hash: recipeHash, base_image: baseImage, interpreter: "windows",
    os: "windows", architecture: "amd64", image_reason: "selected by the Stage 15 Windows resolver for the detected Windows-targeted units",
    ecosystems });
  return permit;
}
