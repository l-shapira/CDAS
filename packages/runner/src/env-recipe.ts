import { hashJson, sha256Hex, logSwallowed } from "@cdas/core";
import { ENV_DEFAULTS } from "./env-defaults.js";
import { defaultLogger } from "@cdas/core";
import type { EnvEcosystem } from "./env-discover.js";
import type { EnvResolution, ResolvedComponent, ResolvedUnit } from "./env-resolve.js";
import { parseNpmPackageLock, validLockPath } from "./env-npm-lock.js";
import { parseNugetPackageLock } from "./env-nuget-lock.js";
import { PYTHON_IMAGES } from "./python-images.js";
import { CPP_IMAGES } from "./cpp-images.js";
import { NODE_IMAGES } from "./node-images.js";
import { chooseArtifact, readLockfile, validatePythonProjectLock } from "./python-lock.js";

/** Stage 15b recipe planning. This module does not fetch artifacts or execute project code. */
export const ENV_RECIPE_SCHEMA = "cdas.env_recipe.v2";
export const ENV_RECIPE_TEMPLATE_VERSION = "cdas.environment-template.v2";
export const ENV_RECIPE_GENERATOR_VERSION = "cdas.environment-generator.v5";
export type RecipeEcosystem = "python" | "cpp" | "dotnet" | "node";
export type InstallMethod = "base-image" | "image-stage" | "verified-archive" | "debian-snapshot" | "declarative";
export interface RecipeRequirement { component: string; version: string; sources: string[]; installMethod: InstallMethod; artifactIds: string[] }
/** `paths` records every DEDE-resolved npm installation location; NuGet and Python entries have none. */
export interface RecipePackageArtifact { name: string; version: string; url: string; sha512: string; paths?: string[] }
/** Source-bound package identities exported by DEDE; SHA-512 is verified again at acquisition. */
export interface DedeNpmPackageEvidence { projectIdentity: string; sha256: string; packages: RecipePackageArtifact[] }
/** Policy id of a lock whose packages are the user's own installed files, identified by a manifest hash instead of registry URLs. */
export const USER_INSTALLED_POLICY = "cdas.user-installed.v1";
export interface RecipeWheelArtifact { name: string; version: string; url: string; sha256: string; filename: string; sha512?: never; paths?: never }
export interface RecipePackageSet { manager: string; projectIdentity: string; sha256: string; registryPolicyId: string; packages: Array<RecipePackageArtifact | RecipeWheelArtifact> }
export interface RecipeEcosystemProfile { name: RecipeEcosystem; requirements: RecipeRequirement[]; packageSets: RecipePackageSet[] }
export interface RecipeDebianPackage { name: string; version: string; architecture: string; filename: string; sha256: string; packagesIndexSha256: string; snapshotUrl: string }
export interface EnvRecipeV1 {
  schemaVersion: typeof ENV_RECIPE_SCHEMA;
  templateVersion: string;
  platform: { os: "linux"; architecture: "amd64" };
  baseImage: { reference: string; digest: string };
  ecosystems: RecipeEcosystemProfile[];
  debianPackages: RecipeDebianPackage[];
  archives: Array<{ id: string; url: string; algorithm: "sha256" | "sha512"; digest: string; destination: string }>;
  d6Locks: Array<{ ecosystem: RecipeEcosystem; sha256: string; registryPolicyId: string }>;
  dependencyDigests: string[];
}
export interface RecipePlan {
  schema: "cdas.env_recipe_plan.v1";
  status: "READY_FOR_FETCH" | "NEEDS_SPECIFICATION";
  recipe: EnvRecipeV1 | null;
  recipe_hash: string | null;
  blockers: Array<{ code: string; message: string }>;
}
export interface RecipeValidation { valid: boolean; errors: string[] }

export function hashEnvironmentRecipe(recipe: EnvRecipeV1): string {
  const validation = validateEnvironmentRecipe(recipe);
  if (!validation.valid) throw new TypeError(`invalid environment recipe: ${validation.errors.join("; ")}`);
  const dockerfileSha256 = sha256Hex(renderEnvironmentDockerfile(recipe));
  return hashJson({ schemaVersion: "cdas.env_recipe_identity.v1", recipe, templateVersion: recipe.templateVersion, generatorVersion: ENV_RECIPE_GENERATOR_VERSION, dependencyDigests: recipe.dependencyDigests, dockerfileSha256 });
}

const SHA256 = /^[0-9a-f]{64}$/;
const IMAGE = /^([^@\s]+)@sha256:([0-9a-f]{64})$/;
const SHA512 = /^[0-9a-f]{128}$/;
function npmPackageUrl(value: string): string | null {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.hostname.toLowerCase() === "registry.npmjs.org" && !url.username && !url.password && !url.port && !url.search && !url.hash ? url.toString() : null;
  } catch (e) { logSwallowed("env_recipe.npm_package_url_failed", e, {}, "INFO"); return null; }
}
function nugetPackageUrl(value: string): string | null {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.hostname.toLowerCase() === "api.nuget.org" && url.pathname.startsWith("/v3-flatcontainer/") && url.pathname.endsWith(".nupkg") && !url.username && !url.password && !url.port && !url.search && !url.hash ? url.toString() : null;
  } catch (e) { logSwallowed("env_recipe.nuget_package_url_failed", e, {}, "INFO"); return null; }
}
function pypiWheelUrl(value: string): string | null {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.hostname.toLowerCase() === "files.pythonhosted.org" && url.pathname.startsWith("/packages/") && (url.pathname.endsWith(".whl") || url.pathname.endsWith(".tar.gz") || url.pathname.endsWith(".zip")) && !url.username && !url.password && !url.port && !url.search && !url.hash ? url.toString() : null;
  } catch (e) { logSwallowed("env_recipe.pypi_wheel_url_failed", e, {}, "INFO"); return null; }
}
const ECOSYSTEMS = ["python", "cpp", "dotnet", "node"] as const;
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const cmp = (a: string, b: string): number => a < b ? -1 : a > b ? 1 : 0;
const exactKeys = (v: Record<string, unknown>, keys: readonly string[], path: string, errors: string[]): void => {
  for (const k of Object.keys(v)) if (!keys.includes(k)) errors.push(`${path}: unknown field '${k}'`);
  for (const k of keys) if (!(k in v)) errors.push(`${path}: missing field '${k}'`);
};

/** Strict runtime schema and cross-field validation; unknown fields are rejected. */
export function validateEnvironmentRecipe(value: unknown): RecipeValidation {
  const errors: string[] = [];
  if (!isRecord(value)) return { valid: false, errors: ["recipe must be an object"] };
  exactKeys(value, ["schemaVersion", "templateVersion", "platform", "baseImage", "ecosystems", "debianPackages", "archives", "d6Locks", "dependencyDigests"], "recipe", errors);
  if (value.schemaVersion !== ENV_RECIPE_SCHEMA) errors.push("recipe.schemaVersion is unsupported");
  if (typeof value.templateVersion !== "string" || value.templateVersion.length === 0) errors.push("recipe.templateVersion must be non-empty");
  if (!isRecord(value.platform)) errors.push("recipe.platform must be an object");
  else { exactKeys(value.platform, ["os", "architecture"], "recipe.platform", errors); if (value.platform.os !== "linux" || value.platform.architecture !== "amd64") errors.push("recipe.platform must be linux/amd64 for the supported profile"); }
  if (!isRecord(value.baseImage)) errors.push("recipe.baseImage must be an object");
  else {
    const baseImage = value.baseImage;
    exactKeys(baseImage, ["reference", "digest"], "recipe.baseImage", errors);
    if (typeof baseImage.reference !== "string" || typeof baseImage.digest !== "string") errors.push("recipe.baseImage fields must be strings");
    else {
      const m = IMAGE.exec(baseImage.reference);
      if (!m || m[2] !== baseImage.digest) errors.push("recipe.baseImage reference must be digest-pinned and match digest");
      const nodeImage = NODE_IMAGES.find((image) => image.image === baseImage.reference);
      const cppImage = CPP_IMAGES.find((image) => image.image === baseImage.reference);
      if (nodeImage && Array.isArray(value.ecosystems)) {
        const nodeProfile = value.ecosystems.find((e) => isRecord(e) && e.name === "node");
        if (nodeProfile !== undefined) {
          const runtime = isRecord(nodeProfile) && Array.isArray(nodeProfile.requirements) ? nodeProfile.requirements.find((r) => isRecord(r) && r.component === "node") : undefined;
          if (!isRecord(runtime) || runtime.version !== nodeImage.version) errors.push("approved Node base image requires the matching exact Node runtime profile");
        }
      } else if (cppImage && Array.isArray(value.ecosystems)) {
        const cppProfile = value.ecosystems.find((e) => isRecord(e) && e.name === "cpp");
        if (!cppProfile) errors.push("approved C++ base image requires the matching exact C++ runtime profile");
        else {
          const runtime = isRecord(cppProfile) && Array.isArray(cppProfile.requirements) ? cppProfile.requirements.find((r) => isRecord(r) && r.component === "gcc") : undefined;
          if (!isRecord(runtime) || runtime.version !== cppImage.gcc) errors.push("approved C++ base image requires the matching exact GCC runtime profile");
        }
      } else {
        const pythonImage = PYTHON_IMAGES.find((image) => image.image === baseImage.reference);
        if (!pythonImage || !Array.isArray(value.ecosystems)) errors.push("recipe.baseImage is not in a supported approved image profile");
        else {
          const pythonProfile = value.ecosystems.find((e) => isRecord(e) && e.name === "python");
          const runtime = isRecord(pythonProfile) && Array.isArray(pythonProfile.requirements) ? pythonProfile.requirements.find((r) => isRecord(r) && r.component === "python") : undefined;
          if (!isRecord(runtime) || runtime.version !== pythonImage.python) errors.push("approved Python base image requires the matching exact Python runtime profile");
        }
      }
    }
  }
  if (!Array.isArray(value.ecosystems) || value.ecosystems.length === 0) errors.push("recipe.ecosystems must be a non-empty array");
  else {
    const names = new Set<string>();
    value.ecosystems.forEach((entry, i) => {
      const p = `recipe.ecosystems[${i}]`;
      if (!isRecord(entry)) { errors.push(`${p} must be an object`); return; }
      exactKeys(entry, ["name", "requirements", "packageSets"], p, errors);
      if (typeof entry.name !== "string" || !(ECOSYSTEMS as readonly string[]).includes(entry.name)) errors.push(`${p}.name is unsupported`);
      else if (names.has(entry.name)) errors.push(`${p}.name duplicates ${entry.name}`); else names.add(entry.name);
      if (!Array.isArray(entry.requirements)) errors.push(`${p}.requirements must be an array`);
      else {
        const components = new Set<string>();
        entry.requirements.forEach((r, j) => {
          const q = `${p}.requirements[${j}]`;
          if (!isRecord(r)) { errors.push(`${q} must be an object`); return; }
          exactKeys(r, ["component", "version", "sources", "installMethod", "artifactIds"], q, errors);
          for (const k of ["component", "version"] as const) if (typeof r[k] !== "string" || (r[k] as string).trim() === "") errors.push(`${q}.${k} must be non-empty`);
          if (!Array.isArray(r.sources) || !r.sources.length || r.sources.some((s) => typeof s !== "string" || (!/^cdas\.env_defaults\.v1#[A-Za-z0-9_.-]+$/.test(s) && !/^[A-Za-z0-9_./-]+(?::\d+)?$/.test(s))) || (Array.isArray(r.sources) && [...new Set(r.sources)].sort().join("\0") !== r.sources.join("\0"))) errors.push(`${q}.sources must be sorted unique repository declarations or CDAS policy IDs`);
          if (typeof r.component === "string" && typeof r.version === "string") {
            const allowed: Record<string, string[]> = { python: ["python", "python-implementation", "python-abi", "package-manager"], cpp: ["gcc", "cmake", "make", "clang", "cxx-standard", "node"], dotnet: ["dotnet-sdk", "dotnet-runtime", "target-framework"], node: ["node", "package-manager"] };
            if (!allowed[String(entry.name)]?.includes(r.component)) errors.push(`${q}.component is not supported by the ${String(entry.name)} profile`);
            const exactVersion = r.component === "target-framework" ? /^net\d+\.\d+(-windows(?:\d+(?:\.\d+)*)?)?$/ : r.component === "cxx-standard" ? /^(98|11|14|17|20|23)$/ : r.component === "gcc" || r.component === "make" ? /^\d+\.\d+\.\d+$/ : r.component === "package-manager" ? /^(?:(?:npm|pnpm|yarn)@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?|pip@\d+\.\d+(?:\.\d+)?)$/ : r.component === "python-implementation" ? /^(CPython|PyPy)$/ : r.component === "python-abi" ? /^(cp\d+|pp\d+_pypy\d+)$/ : /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
            if (!exactVersion.test(r.version)) errors.push(`${q}.version is not an exact supported identity for ${r.component}`);
          }
          if (!["base-image", "image-stage", "verified-archive", "debian-snapshot", "declarative"].includes(String(r.installMethod))) errors.push(`${q}.installMethod is unsupported`);
          if (!Array.isArray(r.artifactIds) || r.artifactIds.some((x) => typeof x !== "string" || x.trim() === "") || (Array.isArray(r.artifactIds) && [...new Set(r.artifactIds)].length !== r.artifactIds.length)) errors.push(`${q}.artifactIds must be unique non-empty strings`);
          if (typeof r.component === "string" && typeof r.installMethod === "string") {
            const isNodeArchive = r.component === "node" && Array.isArray(value.archives) && value.archives.some((a) => isRecord(a) && typeof a.id === "string" && a.id.startsWith("node-"));
            const isPythonStage = r.component === "python" && entry.name === "python" && isRecord(value.baseImage) && CPP_IMAGES.some(c => c.image === (value.baseImage as Record<string, unknown>).reference);
            const expectedMethod = isPythonStage ? "image-stage" : isNodeArchive ? "verified-archive" : r.component === "node" || r.component === "package-manager" || (r.component === "python" && entry.name === "python") || ((r.component === "gcc" || r.component === "make") && entry.name === "cpp") ? "base-image" : r.component === "cmake" || r.component === "clang" || r.component === "dotnet-sdk" || r.component === "dotnet-runtime" ? "verified-archive" : "declarative";
            if (r.installMethod !== expectedMethod) errors.push(`${q}.installMethod for ${r.component} must be ${expectedMethod}`);
            if (isPythonStage) {
              const base = CPP_IMAGES.find(c => c.image === (value.baseImage as Record<string, unknown>).reference);
              const stage = PYTHON_IMAGES.find(p => p.python === r.version);
              if (!base || !stage || stage.debian !== base.debian || stage.glibc.join('.') !== base.glibc.join('.')) errors.push(`${q}: Python image stage must match the C++ Debian and glibc identities`);
              if (!stage || !Array.isArray(r.artifactIds) || r.artifactIds.length !== 1 || r.artifactIds[0] !== stage.image) errors.push(`${q}: Python image stage must name its exact approved runtime image`);
              if (stage && (!Array.isArray(value.dependencyDigests) || !value.dependencyDigests.includes(`sha256:${stage.image.split('@sha256:')[1]}`))) errors.push(`${q}: dependencyDigests must include the Python image stage digest`);
            }
          }
          if (r.installMethod === "declarative" && Array.isArray(r.artifactIds) && r.artifactIds.length) errors.push(`${q}: declarative requirements cannot name install artifacts`);
          if (r.installMethod !== "declarative" && Array.isArray(r.artifactIds) && !r.artifactIds.length) errors.push(`${q}: provisioned requirements must name their artifacts`);
          if (typeof r.component === "string") { if (r.component !== "target-framework" && components.has(r.component)) errors.push(`${q}.component duplicates ${r.component}`); components.add(r.component); }
        });
        const required: Record<string, string[]> = { python: ["python", "python-implementation", "python-abi"], cpp: ["gcc", "clang", "cxx-standard"], dotnet: ["dotnet-sdk", "target-framework"], node: ["node"] };
        for (const c of required[String(entry.name)] ?? []) if (!components.has(c)) errors.push(`${p} is missing required ${c} requirement`);
        if (entry.name === "cpp" && !components.has("cmake") && !components.has("make")) errors.push(`${p} is missing required cmake or make requirement`);
        if (entry.name === "dotnet" && Array.isArray(entry.requirements) && !entry.requirements.some((r) => isRecord(r) && r.component === "target-framework" && typeof r.version === "string" && /^net\d+\.\d+(-windows(?:\d+(?:\.\d+)*)?)?$/.test(r.version))) errors.push(`${p} needs a declared .NET target framework`);
      }
      if (!Array.isArray(entry.packageSets)) errors.push(`${p}.packageSets must be an array`);
      else entry.packageSets.forEach((l, j) => {
        const q = `${p}.packageSets[${j}]`;
        if (!isRecord(l)) { errors.push(`${q} must be an object`); return; }
        exactKeys(l, ["manager", "projectIdentity", "sha256", "registryPolicyId", "packages"], q, errors);
        for (const k of ["manager", "projectIdentity", "registryPolicyId"] as const) if (typeof l[k] !== "string" || (l[k] as string).trim() === "") errors.push(`${q}.${k} must be non-empty`);
        if (typeof l.projectIdentity === "string" && (!/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(l.projectIdentity) || l.projectIdentity.split("/").some((part) => part === "." || part === ".."))) errors.push(`${q}.projectIdentity must be a safe repository-relative path`);
        if (typeof l.sha256 !== "string" || !SHA256.test(l.sha256)) errors.push(`${q}.sha256 must be a lowercase SHA-256 digest`);
        if (!Array.isArray(l.packages)) errors.push(`${q}.packages must be an array of package identities`);
        else {
          let previous = "";
          for (const [k, pkg] of l.packages.entries()) {
            const z = `${q}.packages[${k}]`;
            if (!isRecord(pkg)) { errors.push(`${z} must be an object`); continue; }
            // "paths" (every installation location of an npm package) is optional and exists only for npm package sets.
            const hasPaths = l.registryPolicyId === "cdas.registry.npm.v1" && "paths" in pkg;
            const wheel = l.registryPolicyId === "cdas.registry.pypi.v1" && "sha256" in pkg;
            exactKeys(pkg, wheel ? ["name", "version", "url", "sha256", "filename"] : hasPaths ? ["name", "version", "url", "sha512", "paths"] : ["name", "version", "url", "sha512"], z, errors);
            if (wheel && (typeof pkg.sha256 !== "string" || !SHA256.test(pkg.sha256) || typeof pkg.filename !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._+-]*\.(?:whl|tar\.gz|zip)$/.test(pkg.filename) || typeof pkg.url !== "string" || !pkg.url.endsWith(`/${String(pkg.filename)}`))) errors.push(`${z}: wheel requires its locked SHA-256 and safe original filename`);
            if (hasPaths) {
              const paths = pkg.paths;
              if (!Array.isArray(paths) || paths.length === 0 || paths.some((x) => typeof x !== "string")) errors.push(`${z}.paths must be a non-empty array of strings`);
              else {
                for (const [m, x] of (paths as string[]).entries()) {
                  if (typeof pkg.name === "string" && !validLockPath(x, pkg.name)) errors.push(`${z}.paths[${m}] is not a safe node_modules location`);
                  if (m > 0 && x <= (paths as string[])[m - 1]!) errors.push(`${z}.paths must be sorted and unique`);
                }
              }
            }
            if (typeof pkg.name !== "string" || !/^(?:@[A-Za-z0-9._-]+\/)?[A-Za-z0-9._-]+$/.test(pkg.name)) errors.push(`${z}.name is not a valid package identity`);
            const exactVerOk = wheel
              ? typeof pkg.version === "string" && /^(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)?(?:\+[0-9A-Za-z.-]+)?$/i.test(pkg.version)
              : typeof pkg.version === "string" && /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){1,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(pkg.version);
            if (!exactVerOk) errors.push(`${z}.version must be an exact semantic version`);
            const validUrl = typeof pkg.url === "string" && (l.registryPolicyId === "cdas.registry.nuget.v1" ? nugetPackageUrl(pkg.url) !== null : l.registryPolicyId === "cdas.registry.pypi.v1" ? pypiWheelUrl(pkg.url) !== null : npmPackageUrl(pkg.url) !== null);
            if (!validUrl) errors.push(`${z}.url must be an approved HTTPS registry artifact`);
            if (!wheel && (typeof pkg.sha512 !== "string" || !SHA512.test(pkg.sha512))) errors.push(`${z}.sha512 must be a lowercase SHA-512 digest`);
            const identity = `${String(pkg.name)}\0${String(pkg.version)}\0${String(pkg.url)}`;
            if (previous && identity <= previous) errors.push(`${q}.packages must be sorted by unique name, version, and URL`);
            previous = identity;
          }
        }
      });
      if (Array.isArray(entry.packageSets) && entry.packageSets.length) {
        const packageManagerPresent = Array.isArray(entry.requirements) && entry.requirements.some((r) => isRecord(r) && r.component === "package-manager");
        if ((entry.name === "node" || entry.name === "python") && !packageManagerPresent) errors.push(`${p} requires an exact package-manager requirement when package locks are present`);
      }
      if (entry.name === "node" && Array.isArray(entry.packageSets) && Array.isArray(entry.requirements)) {
        const manager = entry.requirements.find((r) => isRecord(r) && r.component === "package-manager");
        for (const [j, lock] of entry.packageSets.entries()) if (isRecord(lock)) {
          if (typeof lock.manager !== "string" || !/^npm@(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$/.test(lock.manager)) errors.push(`${p}.packageSets[${j}].manager is not a supported exact npm version`);
          if (isRecord(manager) && lock.manager !== manager.version) errors.push(`${p}.packageSets[${j}].manager does not match the profile's package-manager requirement`);
          if (lock.registryPolicyId !== "cdas.registry.npm.v1" && lock.registryPolicyId !== USER_INSTALLED_POLICY) errors.push(`${p}.packageSets[${j}].registryPolicyId is not the approved npm registry policy`);
        }
      }
      if (entry.name === "dotnet" && Array.isArray(entry.packageSets)) {
        for (const [j, lock] of entry.packageSets.entries()) if (isRecord(lock)) {
          if (lock.manager !== "nuget@lock-v1") errors.push(`${p}.packageSets[${j}].manager is not a supported NuGet lock manager`);
          if (lock.registryPolicyId !== "cdas.registry.nuget.v1" && lock.registryPolicyId !== USER_INSTALLED_POLICY) errors.push(`${p}.packageSets[${j}].registryPolicyId is not the approved NuGet registry policy`);
        }
      }
      if (entry.name === "python" && Array.isArray(entry.packageSets)) {
        const runtime = Array.isArray(entry.requirements) ? entry.requirements.find(r => isRecord(r) && r.component === "python") : null;
        const manager = Array.isArray(entry.requirements) ? entry.requirements.find(r => isRecord(r) && r.component === "package-manager") : null;
        const image = isRecord(runtime) ? PYTHON_IMAGES.find(i => i.python === runtime.version) : undefined;
        if (entry.packageSets.length && (!image || !isRecord(manager) || manager.version !== `pip@${image.pip}`)) errors.push(`${p}: Python installer must match the immutable runtime image's bundled pip`);
        for (const [j, lock] of entry.packageSets.entries()) if (isRecord(lock)) {
          if (lock.manager !== "pip@wheel-lock-v1") errors.push(`${p}.packageSets[${j}].manager is not a supported Python wheel lock manager`);
          if (lock.registryPolicyId !== "cdas.registry.pypi.v1") errors.push(`${p}.packageSets[${j}].registryPolicyId is not the approved PyPI registry policy`);
        }
      }
    });
  }
  if (!Array.isArray(value.debianPackages)) errors.push("recipe.debianPackages must be an array");
  else value.debianPackages.forEach((pkg, i) => {
    const p = `recipe.debianPackages[${i}]`;
    if (!isRecord(pkg)) { errors.push(`${p} must be an object`); return; }
    exactKeys(pkg, ["name", "version", "architecture", "filename", "sha256", "packagesIndexSha256", "snapshotUrl"], p, errors);
    for (const k of ["name", "version", "architecture", "filename"] as const) if (typeof pkg[k] !== "string" || (pkg[k] as string).trim() === "") errors.push(`${p}.${k} must be non-empty`);
    if (typeof pkg.filename === "string" && !/^[A-Za-z0-9.+~_-]+\.deb$/.test(pkg.filename)) errors.push(`${p}.filename is not a safe Debian archive name`);
    if (typeof pkg.filename === "string" && (pkg.filename.includes("..") || pkg.filename.includes("/") || pkg.filename.includes("\\"))) errors.push(`${p}.filename must be a basename`);
    if (typeof pkg.sha256 !== "string" || !SHA256.test(pkg.sha256)) errors.push(`${p}.sha256 must be a lowercase SHA-256 digest`);
    if (typeof pkg.packagesIndexSha256 !== "string" || !SHA256.test(pkg.packagesIndexSha256)) errors.push(`${p}.packagesIndexSha256 must be a lowercase SHA-256 digest`);
    if (typeof pkg.snapshotUrl === "string") { try { if (new URL(pkg.snapshotUrl).host !== "snapshot.debian.org") errors.push(`${p}.snapshotUrl must use the approved Debian snapshot host`); } catch (e) { logSwallowed("env_recipe.validate_environment_recipe_failed", e, {}, "INFO");  errors.push(`${p}.snapshotUrl must be an absolute URL`); } }
  });
  if (!Array.isArray(value.archives)) errors.push("recipe.archives must be an array");
  else value.archives.forEach((a, i) => {
    const p = `recipe.archives[${i}]`;
    if (!isRecord(a)) { errors.push(`${p} must be an object`); return; }
    exactKeys(a, ["id", "url", "algorithm", "digest", "destination"], p, errors);
    for (const k of ["id", "url", "destination"] as const) if (typeof a[k] !== "string" || (a[k] as string).trim() === "") errors.push(`${p}.${k} must be non-empty`);
    if (typeof a.url === "string") { try { if (new URL(a.url).protocol !== "https:") errors.push(`${p}.url must use HTTPS`); } catch (e) { logSwallowed("env_recipe.validate_environment_recipe_failed_2", e, {}, "INFO");  errors.push(`${p}.url must be an absolute HTTPS URL`); } }
    if (a.algorithm !== "sha256" && a.algorithm !== "sha512") errors.push(`${p}.algorithm is unsupported`);
    if (typeof a.digest !== "string" || !(a.algorithm === "sha256" ? SHA256 : SHA512).test(a.digest)) errors.push(`${p}.digest does not match its algorithm`);
    if (typeof a.destination === "string" && (!a.destination.startsWith("/opt/") || a.destination.includes(".."))) errors.push(`${p}.destination must be a safe /opt path`);
    const dotnetDefault = ENV_DEFAULTS.dotnet_sdk.find((sdk) => a.id === `dotnet-sdk-${sdk.sdk}-linux-x64`);
    const dotnetRuntimeDefault = ENV_DEFAULTS.dotnet_sdk.find((sdk) => a.id === `dotnet-runtime-${sdk.runtime_artifact_version}-linux-x64` && sdk.runtime_artifact);
    const matchingNode = NODE_IMAGES.find((n) => a.id === `node-${n.version}-linux-x64`);
    const nodeDefault = matchingNode ? matchingNode.artifact : null;
    const isClang = a.id === ENV_DEFAULTS.clang.id;
    const expected = a.id === "cmake-3.31.12-linux-x86_64"
      ? { url: ENV_DEFAULTS.cmake.artifacts["linux-x86_64"].url, algorithm: "sha256", digest: ENV_DEFAULTS.cmake.artifacts["linux-x86_64"].digest, destination: "/opt/cmake" }
      : isClang
        ? { url: ENV_DEFAULTS.clang.url, algorithm: ENV_DEFAULTS.clang.algorithm, digest: ENV_DEFAULTS.clang.digest, destination: ENV_DEFAULTS.clang.destination }
        : dotnetDefault
          ? { url: dotnetDefault.artifacts["linux-x64"].url, algorithm: "sha512", digest: dotnetDefault.artifacts["linux-x64"].digest, destination: "/opt/dotnet" }
          : dotnetRuntimeDefault?.runtime_artifact
            ? { url: dotnetRuntimeDefault.runtime_artifact.url, algorithm: "sha512", digest: dotnetRuntimeDefault.runtime_artifact.digest, destination: "/opt/dotnet" }
          : nodeDefault
            ? { url: nodeDefault.url, algorithm: nodeDefault.algorithm, digest: nodeDefault.digest, destination: "/opt/node" }
            : null;
    if (!expected || a.url !== expected.url || a.algorithm !== expected.algorithm || a.digest !== expected.digest || a.destination !== expected.destination) errors.push(`${p} is not a documented exact CDAS toolchain artifact`);
  });
  if (!Array.isArray(value.d6Locks)) errors.push("recipe.d6Locks must be an array");
  else value.d6Locks.forEach((d, i) => {
    const p = `recipe.d6Locks[${i}]`;
    if (!isRecord(d)) { errors.push(`${p} must be an object`); return; }
    exactKeys(d, ["ecosystem", "sha256", "registryPolicyId"], p, errors);
    if (typeof d.ecosystem !== "string" || !(ECOSYSTEMS as readonly string[]).includes(d.ecosystem)) errors.push(`${p}.ecosystem is unsupported`);
    if (typeof d.sha256 !== "string" || !SHA256.test(d.sha256)) errors.push(`${p}.sha256 must be a lowercase SHA-256 digest`);
    if (typeof d.registryPolicyId !== "string" || d.registryPolicyId.trim() === "") errors.push(`${p}.registryPolicyId must be non-empty`);
    if (typeof d.ecosystem === "string" && Array.isArray(value.ecosystems)) {
      const profile = value.ecosystems.find((e) => isRecord(e) && e.name === d.ecosystem);
      const boundLock = isRecord(profile) && Array.isArray(profile.packageSets) && profile.packageSets.some((l) => isRecord(l) && l.sha256 === d.sha256 && l.registryPolicyId === d.registryPolicyId);
      if (!boundLock) errors.push(`${p} does not bind to a package lock for ${d.ecosystem}`);
    }
  });
  if (!Array.isArray(value.dependencyDigests) || value.dependencyDigests.some((d) => typeof d !== "string" || !/^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$/.test(d)) || (Array.isArray(value.dependencyDigests) && [...new Set(value.dependencyDigests)].sort().join("\0") !== value.dependencyDigests.join("\0"))) errors.push("recipe.dependencyDigests must be sorted unique algorithm-prefixed digests");
  if (Array.isArray(value.dependencyDigests)) {
    const identities = new Set(value.dependencyDigests.filter((d): d is string => typeof d === "string"));
    if (isRecord(value.baseImage) && typeof value.baseImage.digest === "string" && !identities.has(`sha256:${value.baseImage.digest}`)) errors.push("recipe.dependencyDigests must include the base image digest");
    if (Array.isArray(value.archives)) value.archives.forEach((a) => { if (isRecord(a) && (a.algorithm === "sha256" || a.algorithm === "sha512") && typeof a.digest === "string" && !identities.has(`${a.algorithm}:${a.digest}`)) errors.push("recipe.dependencyDigests must include every archive digest"); });
    if (Array.isArray(value.ecosystems)) value.ecosystems.forEach((e) => { if (isRecord(e) && Array.isArray(e.packageSets)) e.packageSets.forEach((l) => {
      if (isRecord(l) && typeof l.sha256 === "string" && !identities.has(`sha256:${l.sha256}`)) errors.push("recipe.dependencyDigests must include every package lock digest");
      if (isRecord(l) && Array.isArray(l.packages)) l.packages.forEach((pkg) => { if (isRecord(pkg) && !identities.has(typeof pkg.sha256 === "string" ? `sha256:${pkg.sha256}` : `sha512:${String(pkg.sha512)}`)) errors.push("recipe.dependencyDigests must include every locked package artifact digest"); });
    }); });
    if (Array.isArray(value.d6Locks)) value.d6Locks.forEach((d) => { if (isRecord(d) && typeof d.sha256 === "string" && !identities.has(`sha256:${d.sha256}`)) errors.push("recipe.dependencyDigests must include every D6 lock digest"); });
    if (Array.isArray(value.debianPackages)) value.debianPackages.forEach((pkg) => {
      if (isRecord(pkg) && typeof pkg.sha256 === "string" && !identities.has(`sha256:${pkg.sha256}`)) errors.push("recipe.dependencyDigests must include every Debian package digest");
      if (isRecord(pkg) && typeof pkg.packagesIndexSha256 === "string" && !identities.has(`sha256:${pkg.packagesIndexSha256}`)) errors.push("recipe.dependencyDigests must include every Debian Packages index digest");
    });
  }
  if (Array.isArray(value.ecosystems)) value.ecosystems.forEach((e) => {
    if (!isRecord(e) || !Array.isArray(e.requirements)) return;
    e.requirements.forEach((r) => {
      if (!isRecord(r) || !Array.isArray(r.artifactIds)) return;
      for (const id of r.artifactIds) {
        if (id === "base-image" && isRecord(value.baseImage)) continue;
        const archiveExists = Array.isArray(value.archives) && value.archives.some((a) => isRecord(a) && a.id === id);
        const debExists = Array.isArray(value.debianPackages) && value.debianPackages.some((p) => isRecord(p) && p.name === id);
        if (r.installMethod === "verified-archive" && !archiveExists) errors.push(`archive requirement artifact '${String(id)}' is not declared by recipe archives`);
        if (r.installMethod === "debian-snapshot" && !debExists) errors.push(`Debian requirement artifact '${String(id)}' is not declared by recipe.debianPackages`);
        if (r.installMethod === "base-image" && id !== "base-image") errors.push(`base-image requirement artifact '${String(id)}' must be 'base-image'`);
      }
    });
  });
  if (Array.isArray(value.archives)) value.archives.forEach((a) => {
    if (!isRecord(a) || typeof a.id !== "string") return;
    const archiveId = a.id;
    const referenced = Array.isArray(value.ecosystems) && value.ecosystems.some((e) => isRecord(e) && Array.isArray(e.requirements) && e.requirements.some((r) => isRecord(r) && Array.isArray(r.artifactIds) && (r.artifactIds.includes(archiveId) || (archiveId.startsWith("node-") && r.component === "node"))));
    if (!referenced) errors.push(`recipe archive '${archiveId}' is not required by any ecosystem toolchain`);
  });
  return { valid: errors.length === 0, errors };
}

const declarationSource = (d: { path: string; line: number | null }): string => d.line === null ? d.path : `${d.path}:${d.line}`;
const sourcesOf = (component: ResolvedComponent, ecosystem: EnvEcosystem): string[] => component.decided_by === "default" || component.declarations.length === 0
  ? [`cdas.env_defaults.v1#${ecosystem}.${component.name}`]
  : [...new Set(component.declarations.map(declarationSource))].sort();
const requirement = (component: ResolvedComponent, name = component.name): RecipeRequirement => {
  const ecosystem: EnvEcosystem = component.name.startsWith("dotnet-") ? "dotnet" : component.name === "node" || component.name === "package-manager" ? "node" : component.name === "python" ? "python" : component.name === "make" ? "make" : "cmake";
  const installMethod: InstallMethod = name === "node" || (name === "package-manager" && ecosystem === "node") || (name === "python" && ecosystem === "python") || (name === "gcc" && ecosystem === "cmake") || name === "make" ? "base-image" : ["cmake", "clang", "dotnet-sdk", "dotnet-runtime"].includes(name) || (name === "package-manager" && ecosystem === "python") ? "verified-archive" : "declarative";
  const artifactIds = name === "node" || (name === "package-manager" && ecosystem === "node") || (name === "python" && ecosystem === "python") || (name === "gcc" && ecosystem === "cmake") || name === "make" ? ["base-image"] : name === "cmake" ? ["cmake-3.31.12-linux-x86_64"] : name === "clang" ? [ENV_DEFAULTS.clang.id] : name === "dotnet-sdk" && component.version ? [`dotnet-sdk-${component.version}-linux-x64`] : name === "dotnet-runtime" && component.version ? [`dotnet-runtime-${component.version}-linux-x64`] : [];
  return { component: name, version: component.version!, sources: sourcesOf(component, ecosystem), installMethod, artifactIds };
};
const componentNamed = (unit: ResolvedUnit, name: string): ResolvedComponent | undefined => unit.components.find((c) => c.name === name);

/** Projects each Stage 15a ecosystem unit to its explicit Stage 15b profile. */
export function profileFromResolvedUnit(unit: ResolvedUnit, readBoundFile?: (path: string) => string | null, npmEvidence?: ReadonlyMap<string, DedeNpmPackageEvidence>): { profile: RecipeEcosystemProfile | null; blockers: RecipePlan["blockers"] } {
  const blockers: RecipePlan["blockers"] = [];
  const name: RecipeEcosystem = unit.ecosystem === "cmake" || unit.ecosystem === "make" ? "cpp" : unit.ecosystem;
  const reqs: RecipeRequirement[] = [];
  const pythonLocksResolved: RecipePackageSet[] = [];
  const add = (component: string, required = true, alias = component): void => {
    const item = componentNamed(unit, component);
    if (item?.status === "RESOLVED" && item.version) reqs.push(requirement(item, alias));
    else if (required) blockers.push({ code: "NEEDS_SPECIFICATION", message: `${unit.id}: missing resolved ${component} identity` });
  };
  if (unit.ecosystem === "node") {
    add("node");
    if (componentNamed(unit, "package-manager")) add("package-manager");
    else if (unit.dependencies.lockfiles.length || unit.dependencies.status !== "EVIDENCE_AVAILABLE") {
      const manifestPath = unit.id.slice(unit.id.indexOf(":") + 1);
      if (!npmEvidence?.has(manifestPath)) blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: exact package-manager identity is unresolved` });
    }
  } else if (unit.ecosystem === "dotnet") {
    add("dotnet-sdk");
    const sdk = componentNamed(unit, "dotnet-sdk");
    const frameworks = new Set(sdk?.declarations.filter((d) => d.kind === "dotnet.target_framework").map((d) => d.value) ?? []);
    const addedRuntimeLines = new Set<string>();
    for (const framework of [...frameworks].sort()) {
      const d = sdk?.declarations.find((x) => x.kind === "dotnet.target_framework" && x.value === framework);
      reqs.push({ component: "target-framework", version: framework, sources: d ? [declarationSource(d)] : [], installMethod: "declarative", artifactIds: [] });
      const targetLine = /^net(\d+\.\d+)(?:-windows(?:\d+(?:\.\d+)*)?)?$/i.exec(framework)?.[1];
      const runtimeLine = targetLine ? ENV_DEFAULTS.dotnet_sdk.find((candidate) => candidate.line === targetLine) : undefined;
      if (!runtimeLine) blockers.push({ code: "UNSUPPORTED_ARTIFACT", message: `${unit.id}: no approved Linux .NET runtime is catalogued for target framework ${framework}` });
      else if (!addedRuntimeLines.has(runtimeLine.line) && (runtimeLine.runtime_artifact_version ?? runtimeLine.runtime) !== ENV_DEFAULTS.dotnet_sdk.find((candidate) => candidate.sdk === sdk?.version)?.runtime) {
        if (!runtimeLine.runtime_artifact || !runtimeLine.runtime_artifact_version) blockers.push({ code: "UNSUPPORTED_ARTIFACT", message: `${unit.id}: current runtime ${targetLine} is not provisioned by the selected SDK and has no approved archive` });
        else {
          const runtimeVersion = runtimeLine.runtime_artifact_version;
          const artifactId = `dotnet-runtime-${runtimeVersion}-linux-x64`;
          reqs.push({ component: "dotnet-runtime", version: runtimeVersion, sources: [`cdas.env_defaults.v1#dotnet_sdk.${runtimeLine.line}.runtime_artifact`], installMethod: "verified-archive", artifactIds: [artifactId] });
          addedRuntimeLines.add(runtimeLine.line);
        }
      }
    }
    if (!frameworks.size) blockers.push({ code: "NEEDS_SPECIFICATION", message: `${unit.id}: target framework declaration is absent` });
  } else if (unit.ecosystem === "cmake") {
    add("gcc"); add("cmake"); add("clang");
    const standard = componentNamed(unit, "cxx-standard");
    if (standard) add("cxx-standard", false);
  } else if (unit.ecosystem === "make") {
    add("gcc"); add("cmake"); add("make"); add("clang");
    // The source-bound Makefile auditor is a Node program; install its runtime
    // from a verified archive in the isolated C++ worker.
    const node = NODE_IMAGES[0]!;
    reqs.push({ component: "node", version: node.version, sources: ["cdas.env_defaults.v1#node.audit_runtime"], installMethod: "verified-archive", artifactIds: [`node-${node.version}-linux-x64`] });
    defaultLogger.event("env_recipe.make_auditor_runtime", { project: unit.id, node_version: node.version, artifact: `node-${node.version}-linux-x64`, install_method: "verified-archive" }, "DEBUG");
    const standard = componentNamed(unit, "cxx-standard");
    if (standard) add("cxx-standard", false);
  } else {
    add("python");
    add("python-implementation"); add("python-abi");
    if (componentNamed(unit, "python")?.status !== "RESOLVED") blockers.push({ code: "NEEDS_SPECIFICATION", message: `${unit.id}: Python exact runtime is not resolved by Stage 15a` });
    const runtime = componentNamed(unit, "python")?.version;
    const image = PYTHON_IMAGES.find((candidate) => candidate.python === runtime);
    if (image && unit.dependencies.lockfiles.length) reqs.push({ component: "package-manager", version: `pip@${image.pip}`, sources: ["cdas.env_defaults.v1#python-bundled-pip"], installMethod: "base-image", artifactIds: ["base-image"] });
    const pythonLocks = unit.dependencies.lockfiles;
    if (pythonLocks.length > 1) blockers.push({ code: "PYTHON_LOCK_ASSOCIATION_REQUIRED", message: `${unit.id}: multiple Python locks require an explicit installation scope` });
    if (pythonLocks.length && (!image || !readBoundFile)) {
      blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: Python lock validation needs the exact approved interpreter image and Stage 4a bound file reader` });
    } else if (pythonLocks.length && image && readBoundFile) {
      const boundReader = (path: string): Buffer | null => {
        const text = readBoundFile(path);
        return text === null ? null : Buffer.from(text, "utf8");
      };
      for (const path of pythonLocks) {
        const result = readLockfile(path, boundReader, image);
        if (!result.ok) {
          blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: ${result.reasons.join("; ")}` });
          continue;
        }
        const metadataGaps = validatePythonProjectLock(unit.id.slice(unit.id.indexOf(":") + 1), result.plan, boundReader, image);
        if (metadataGaps.length) { blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: ${metadataGaps.join("; ")}` }); continue; }
        if (result.plan.packages.length === 0) {
          blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: ${path} contains no package identities; Stage 15a does not establish that the lock covers all declared dependencies` });
          continue;
        }
        const packages: RecipeWheelArtifact[] = [];
        for (const pkg of result.plan.packages) {
          const choice = chooseArtifact(pkg, image);
          if (!choice.ok || (choice.kind !== "wheel" && choice.kind !== "sdist") || !choice.file.url || !pypiWheelUrl(choice.file.url)) {
            blockers.push({ code: "PYTHON_WHEEL_METADATA_REQUIRED", message: `${unit.id}: ${pkg.name}@${pkg.version} requires a compatible locked wheel with an approved explicit URL; index-only hashes and source builds need acquisition metadata` });
            continue;
          }
          packages.push({ name: pkg.name, version: pkg.version, url: choice.file.url, sha256: choice.file.sha256, filename: choice.file.filename });
        }
        if (packages.length === result.plan.packages.length) pythonLocksResolved.push({ manager: "pip@wheel-lock-v1", projectIdentity: path, sha256: result.plan.sha256, registryPolicyId: "cdas.registry.pypi.v1", packages: packages.sort((a, b) => cmp(`${a.name}\0${a.version}\0${a.url}`, `${b.name}\0${b.version}\0${b.url}`)) });
      }
    }
  }
  const locks: RecipePackageSet[] = [...pythonLocksResolved];
  if (unit.dependencies.status !== "EVIDENCE_AVAILABLE" && unit.ecosystem !== "cmake" && !(unit.ecosystem === "node" && npmEvidence?.has(unit.id.slice(unit.id.indexOf(":") + 1)))) blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: DEDE has not exported resolved package identities with artifact SHA hashes; no repository lock is required, but package integrity evidence is needed for installation` });
  // npm acquisition consumes DEDE's resolved package identities and artifact
  // hashes directly. The project manifest anchors this set; no package-lock
  // file or CDAS-generated lock is needed.
  if (unit.ecosystem === "node" && npmEvidence !== undefined) {
    const manifestPath = unit.id.slice(unit.id.indexOf(":") + 1);
    const evidence = npmEvidence.get(manifestPath);
    const manifest = readBoundFile?.(manifestPath) ?? null;
    const manager = componentNamed(unit, "package-manager");
    const invalid = evidence && manifest !== null && evidence.sha256 !== sha256Hex(manifest) ? "DEDE package identities are not bound to the reviewed manifest"
      : evidence && (!evidence.packages.length || evidence.packages.some(pkg => !pkg.name || !pkg.version || !/^https:\/\/registry\.npmjs\.org\//.test(pkg.url) || !/^[a-f0-9]{128}$/.test(pkg.sha512) || !pkg.paths?.length || pkg.paths.some(location => !validLockPath(location, pkg.name)))) ? "DEDE exported an invalid npm package identity, source, location, or SHA-512"
      : null;
    if (evidence && manifest !== null && invalid) blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: ${invalid}` });
    else if (evidence && manifest !== null) {
      if (manager?.status !== "RESOLVED" || !manager.version?.startsWith("npm@")) blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: an exact npm version is needed to install DEDE's verified package artifacts` });
      else locks.push({ manager: manager.version, projectIdentity: manifestPath, sha256: evidence.sha256, registryPolicyId: "cdas.registry.npm.v1", packages: evidence.packages });
    }
  }
  for (const path of unit.dependencies.lockfiles) {
    if (unit.ecosystem === "python") continue;
    if (unit.ecosystem === "node" && npmEvidence !== undefined) continue;
    const isNodeLock = unit.ecosystem === "node" && (path.endsWith("package-lock.json") || path.endsWith("npm-shrinkwrap.json"));
    const isNugetLock = unit.ecosystem === "dotnet" && path.endsWith("packages.lock.json");
    const text = readBoundFile?.(path) ?? null;
    if ((!isNodeLock && !isNugetLock) || text === null) {
      blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: lock '${path}' lacks a supported, bound package identity and integrity adapter` });
      continue;
    }
    if (isNugetLock) {
      const csprojPath = unit.id.startsWith("dotnet:") ? unit.id.slice("dotnet:".length) : "";
      const csprojXml = csprojPath && csprojPath !== "<repository>" ? readBoundFile?.(csprojPath) ?? null : null;
      const parsed = parseNugetPackageLock(text, csprojXml ?? undefined);
      if (!parsed.ok) {
        blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: ${path}: ${parsed.reasons.join("; ")}` });
        continue;
      }
      locks.push({ manager: "nuget@lock-v1", projectIdentity: path, sha256: parsed.sha256, registryPolicyId: "cdas.registry.nuget.v1", packages: parsed.packages });
      continue;
    }
    const manifestPath = unit.id.startsWith("node:") ? unit.id.slice("node:".length) : "";
    const packageManifest = manifestPath ? readBoundFile?.(manifestPath) ?? null : null;
    if (packageManifest === null) {
      blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: bound package.json is unavailable to compare with ${path}` });
      continue;
    }
    let npmLock: DedeNpmPackageEvidence;
    if (npmEvidence !== undefined) {
      const evidence = npmEvidence.get(path);
      const actualDigest = sha256Hex(text);
      const invalid = !evidence ? "DEDE did not export resolved package evidence for this repository file"
        : evidence.sha256 !== actualDigest ? "DEDE package evidence does not match the bound repository file digest"
        : evidence.packages.length === 0 ? "DEDE exported no resolved npm packages for this repository dependency file"
        : evidence.packages.some(pkg => !pkg.name || !pkg.version || !/^https:\/\/registry\.npmjs\.org\//.test(pkg.url) || !/^[a-f0-9]{128}$/.test(pkg.sha512) || !pkg.paths?.length || pkg.paths.some(location => !validLockPath(location, pkg.name)));
      if (invalid) {
        blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: ${path}: ${typeof invalid === "string" ? invalid : "DEDE package evidence contains an invalid npm identity, source, location, or SHA-512"}` });
        continue;
      }
      npmLock = evidence!;
    } else {
      const parsed = parseNpmPackageLock(text, packageManifest);
      if (!parsed.ok) {
        blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: ${path}: ${parsed.reasons.join("; ")}` });
        continue;
      }
      npmLock = { projectIdentity: path, sha256: parsed.sha256, packages: parsed.packages };
    }
    const manager = componentNamed(unit, "package-manager");
    if (manager?.status !== "RESOLVED" || manager.version === null || !manager.version.startsWith("npm@")) {
      blockers.push({ code: "DEPENDENCY_INTEGRITY_MISSING", message: `${unit.id}: npm lock requires an exact npm package-manager version from project configuration` });
      continue;
    }
    locks.push({ manager: manager.version, projectIdentity: path, sha256: npmLock.sha256, registryPolicyId: "cdas.registry.npm.v1", packages: npmLock.packages });
  }
  if (unit.status !== "RESOLVED") blockers.push({ code: unit.status === "UNSUPPORTED_PLATFORM" ? "UNSUPPORTED_PLATFORM" : "NEEDS_SPECIFICATION", message: `${unit.id}: Stage 15a status is ${unit.status}` });
  const recipeLimitations = unit.limitations.filter((l) => !l.startsWith("placeholder scripts.test") && !l.startsWith("SDK selection was matched to declared target frameworks") && !(componentNamed(unit, "python")?.execution_relationship === "SAME_LINE_PATCH_SELECTION" && /^\d+\.\d+$/.test(componentNamed(unit, "python")?.requested_version ?? "") && l.startsWith("Python requested ")));
  if (recipeLimitations.length) blockers.push({ code: "NEEDS_SPECIFICATION", message: `${unit.id}: ${recipeLimitations.join("; ")}` });
  return { profile: reqs.length ? { name, requirements: reqs, packageSets: locks } : null, blockers };
}

function mergeProfiles(profiles: RecipeEcosystemProfile[]): { profiles: RecipeEcosystemProfile[]; blockers: RecipePlan["blockers"] } {
  const groups = new Map<RecipeEcosystem, RecipeEcosystemProfile[]>();
  for (const profile of profiles) groups.set(profile.name, [...(groups.get(profile.name) ?? []), profile]);
  const merged: RecipeEcosystemProfile[] = [];
  const blockers: RecipePlan["blockers"] = [];
  for (const [name, group] of [...groups.entries()].sort(([a], [b]) => cmp(a, b))) {
    const requirements = new Map<string, RecipeRequirement>();
    const locks = new Map<string, RecipePackageSet>();
    for (const profile of group) {
      for (const req of profile.requirements) {
        const key = req.component === "target-framework" ? `${req.component}:${req.version}` : req.component;
        const old = requirements.get(key);
        if (old && (old.version !== req.version || old.installMethod !== req.installMethod || old.artifactIds.join("\0") !== req.artifactIds.join("\0"))) {
          blockers.push({ code: "ECOSYSTEM_PROFILE_CONFLICT", message: `${name} ${req.component} has incompatible resolved identities ${old.version} and ${req.version}` });
          continue;
        }
        requirements.set(key, old ? { ...old, sources: [...new Set([...old.sources, ...req.sources])].sort(cmp) } : req);
      }
      for (const lock of profile.packageSets) {
        const key = `${lock.manager}:${lock.projectIdentity}`;
        const old = locks.get(key);
        if (old && hashJson(old) !== hashJson(lock)) blockers.push({ code: "ECOSYSTEM_PROFILE_CONFLICT", message: `${name} lock ${lock.projectIdentity} has conflicting identities` });
        else locks.set(key, lock);
      }
    }
    merged.push({ name, requirements: [...requirements.values()].sort((a, b) => cmp(a.component, b.component) || cmp(a.version, b.version)), packageSets: [...locks.values()].sort((a, b) => cmp(`${a.manager}:${a.projectIdentity}`, `${b.manager}:${b.projectIdentity}`)) });
  }
  return { profiles: merged, blockers };
}

/** Turns a fully specified Stage 15a result into a recipe or precise blockers. */
export function planEnvironmentRecipe(resolution: EnvResolution, readBoundFile?: (path: string) => string | null, npmEvidence?: ReadonlyMap<string, DedeNpmPackageEvidence>): RecipePlan {
  const blockers: RecipePlan["blockers"] = [];
  if (resolution.schema !== "cdas.env_resolution.v2") blockers.push({ code: "NEEDS_SPECIFICATION", message: "Unsupported Stage 15a resolution schema" });
  if (resolution.problems.length) blockers.push({ code: "NEEDS_SPECIFICATION", message: `Stage 15a reported ${resolution.problems.length} unreadable or invalid evidence item(s)` });
  if (!resolution.units.length) blockers.push({ code: "NEEDS_SPECIFICATION", message: "Stage 15a supplied no ecosystem units" });
  const profiles = resolution.units.map((unit) => profileFromResolvedUnit(unit, readBoundFile, npmEvidence));
  blockers.push(...profiles.flatMap((p) => p.blockers));
  const merged = mergeProfiles(profiles.flatMap((p) => p.profile ? [p.profile] : []));
  blockers.push(...merged.blockers);
  const recipeProfiles = merged.profiles;
  let baseImage = ENV_DEFAULTS.node.image;
  const cppProfile = recipeProfiles.find((p) => p.name === "cpp");
  const pythonProfile = recipeProfiles.find((p) => p.name === "python");
  const cppNode = cppProfile?.requirements.find(r => r.component === "node");
  const nodeOverlay = (recipeProfiles.some(p => p.name === "node") || cppNode !== undefined) && (cppProfile !== undefined || pythonProfile !== undefined);
  const nodeRequirement = recipeProfiles.find(p => p.name === "node")?.requirements.find(r => r.component === "node") ?? cppNode;
  const pythonStage = cppProfile && pythonProfile ? PYTHON_IMAGES.find(p => p.python === pythonProfile.requirements.find(r => r.component === "python")?.version) : undefined;
  if (cppProfile) {
    baseImage = CPP_IMAGES[0]!.image;
    if (pythonProfile && (!pythonStage || pythonStage.debian !== CPP_IMAGES[0]!.debian || pythonStage.glibc.join('.') !== CPP_IMAGES[0]!.glibc.join('.'))) blockers.push({ code: "ECOSYSTEM_PROFILE_CONFLICT", message: "Python and C++ composition requires matching approved Debian and glibc identities; the requested Python version is preserved" });
  } else if (pythonProfile) {
    const pythonVersion = pythonProfile.requirements.find((r) => r.component === "python")?.version;
    const image = PYTHON_IMAGES.find((candidate) => candidate.python === pythonVersion);
    if (image) baseImage = image.image;
    else blockers.push({ code: "UNSUPPORTED_ARTIFACT", message: `no approved Python base image provides exact runtime ${pythonVersion ?? "(unresolved)"}` });
  } else {
    const nodeRequirement = recipeProfiles.find((p) => p.name === "node")?.requirements.find((r) => r.component === "node");
    if (nodeRequirement) {
      const image = NODE_IMAGES.find((candidate) => candidate.version === nodeRequirement.version);
      if (image) baseImage = image.image;
      else blockers.push({ code: "TOOLCHAIN_IMAGE_MISMATCH", message: `The approved image contains Node.js ${ENV_DEFAULTS.node.version}, but Stage 15a resolved ${nodeRequirement.version}` });
    } else {
      baseImage = ENV_DEFAULTS.node.image;
    }
  }
  const imageMatch = IMAGE.exec(baseImage);
  if (!imageMatch) blockers.push({ code: "BASE_IMAGE_NOT_PINNED", message: "The approved base image must be repository@sha256 digest-pinned" });
  const nodeImage = NODE_IMAGES.find((candidate) => candidate.image === baseImage);
  const cppImage = CPP_IMAGES.find((candidate) => candidate.image === baseImage);
  if (nodeImage) {
    const nodeRequirement = recipeProfiles.find((p) => p.name === "node")?.requirements.find((r) => r.component === "node");
    if (nodeRequirement && nodeRequirement.version !== nodeImage.version) blockers.push({ code: "TOOLCHAIN_IMAGE_MISMATCH", message: `The approved image contains Node.js ${nodeImage.version}, but Stage 15a resolved ${nodeRequirement.version}` });
  } else if (cppImage) {
    if (nodeOverlay) {
      const matchingNode = nodeRequirement ? NODE_IMAGES.find((candidate) => candidate.version === nodeRequirement.version) : undefined;
      if (!nodeRequirement || !matchingNode) {
        blockers.push({ code: "TOOLCHAIN_IMAGE_MISMATCH", message: `The approved image contains Node.js ${ENV_DEFAULTS.node.version}, but Stage 15a resolved ${nodeRequirement?.version}` });
      }
    }
  } else {
    const image = PYTHON_IMAGES.find((candidate) => candidate.image === baseImage);
    const runtime = recipeProfiles.find((p) => p.name === "python")?.requirements.find((r) => r.component === "python");
    if (!image || !runtime || runtime.version !== image.python) blockers.push({ code: "BASE_IMAGE_PROFILE_MISMATCH", message: "approved Python base image must match the exact resolved interpreter identity" });
    if (nodeOverlay) {
      const matchingNode = nodeRequirement ? NODE_IMAGES.find((candidate) => candidate.version === nodeRequirement.version) : undefined;
      if (!nodeRequirement || !matchingNode) {
        blockers.push({ code: "TOOLCHAIN_IMAGE_MISMATCH", message: `The approved image contains Node.js ${ENV_DEFAULTS.node.version}, but Stage 15a resolved ${nodeRequirement?.version}` });
      }
    }
  }
  const uniqueBlockers = [...new Map(blockers.map((b) => [`${b.code}:${b.message}`, b])).values()];
  if (uniqueBlockers.length || !imageMatch) return { schema: "cdas.env_recipe_plan.v1", status: "NEEDS_SPECIFICATION", recipe: null, recipe_hash: null, blockers: uniqueBlockers };

  const archives: EnvRecipeV1["archives"] = [];
  if (recipeProfiles.some((p) => p.name === "cpp")) {
    const cpp = recipeProfiles.find((p) => p.name === "cpp")!;
    if (cpp.requirements.some((r) => r.component === "cmake")) {
      const a = ENV_DEFAULTS.cmake.artifacts["linux-x86_64"];
      archives.push({ id: "cmake-3.31.12-linux-x86_64", url: a.url, algorithm: "sha256", digest: a.digest, destination: "/opt/cmake" });
    }
    archives.push({ id: ENV_DEFAULTS.clang.id, url: ENV_DEFAULTS.clang.url, algorithm: ENV_DEFAULTS.clang.algorithm, digest: ENV_DEFAULTS.clang.digest, destination: ENV_DEFAULTS.clang.destination });
  }
  if (recipeProfiles.some((p) => p.name === "dotnet")) {
    const sdk = ENV_DEFAULTS.dotnet_sdk.find((x) => x.sdk === recipeProfiles.find((p) => p.name === "dotnet")?.requirements.find((r) => r.component === "dotnet-sdk")?.version);
    if (!sdk) blockers.push({ code: "UNSUPPORTED_ARTIFACT", message: "Resolved .NET SDK has no approved digest-verified archive in CDAS policy" });
    else archives.push({ id: `dotnet-sdk-${sdk.sdk}-linux-x64`, url: sdk.artifacts["linux-x64"].url, algorithm: "sha512", digest: sdk.artifacts["linux-x64"].digest, destination: "/opt/dotnet" });
    for (const runtime of recipeProfiles.find((p) => p.name === "dotnet")?.requirements.filter((r) => r.component === "dotnet-runtime") ?? []) {
      const catalog = ENV_DEFAULTS.dotnet_sdk.find((entry) => entry.runtime_artifact_version === runtime.version && entry.runtime_artifact);
      if (!catalog?.runtime_artifact) blockers.push({ code: "UNSUPPORTED_ARTIFACT", message: `Resolved .NET runtime ${runtime.version} has no approved digest-verified archive in CDAS policy` });
      else archives.push({ id: `dotnet-runtime-${runtime.version}-linux-x64`, url: catalog.runtime_artifact.url, algorithm: "sha512", digest: catalog.runtime_artifact.digest, destination: "/opt/dotnet" });
    }
  }
  if (nodeOverlay) {
    const nodeEntry = NODE_IMAGES.find((x) => x.version === nodeRequirement?.version) ?? NODE_IMAGES[0]!;
    const a = nodeEntry.artifact;
    archives.push({ id: `node-${nodeEntry.version}-linux-x64`, url: a.url, algorithm: a.algorithm, digest: a.digest, destination: "/opt/node" });
  }
  const dependencyDigests = [...new Set([
    `sha256:${imageMatch[2]}`,
    ...(pythonStage ? [`sha256:${pythonStage.image.split('@sha256:')[1]}`] : []),
    ...archives.map((a) => `${a.algorithm}:${a.digest}`),
    ...recipeProfiles.flatMap((p) => p.packageSets.flatMap((l) => [`sha256:${l.sha256}`, ...l.packages.map((pkg) => "sha256" in pkg ? `sha256:${pkg.sha256}` : `sha512:${pkg.sha512}`)])),
  ])].sort();
  const finalProfiles = nodeOverlay
    ? recipeProfiles.map((p) => p.name === "node" || (p.name === "cpp" && p.requirements.some(r => r.component === "node")) ? {
        ...p,
        requirements: p.requirements.map((r) => {
          if (r.component === "node") {
            const nodeEntry = NODE_IMAGES.find((x) => x.version === r.version) ?? NODE_IMAGES[0]!;
            return { ...r, installMethod: "verified-archive" as const, artifactIds: [`node-${nodeEntry.version}-linux-x64`] };
          }
          return r;
        })
      } : p)
    : recipeProfiles;
  if (pythonStage) for (const p of finalProfiles) if (p.name === "python") p.requirements = p.requirements.map(r => r.component === "python" ? { ...r, installMethod: "image-stage", artifactIds: [pythonStage.image] } : r);
  const recipe: EnvRecipeV1 = {
    schemaVersion: ENV_RECIPE_SCHEMA, templateVersion: ENV_RECIPE_TEMPLATE_VERSION,
    platform: { os: "linux", architecture: "amd64" },
    baseImage: { reference: baseImage, digest: imageMatch[2]! }, ecosystems: finalProfiles, debianPackages: [], archives, d6Locks: [], dependencyDigests,
  };
  const validation = validateEnvironmentRecipe(recipe);
  if (!validation.valid) return { schema: "cdas.env_recipe_plan.v1", status: "NEEDS_SPECIFICATION", recipe: null, recipe_hash: null, blockers: validation.errors.map((message) => ({ code: "NEEDS_SPECIFICATION", message })) };
  recipe.dependencyDigests = [...new Set([...recipe.dependencyDigests, ...environmentImageStages(recipe).map(stage => `sha256:${stage.digest}`)])].sort();
  return { schema: "cdas.env_recipe_plan.v1", status: "READY_FOR_FETCH", recipe, recipe_hash: hashEnvironmentRecipe(recipe), blockers: [] };
}

/** Renders fixed local-copy instructions only after strict schema validation. */
export function renderEnvironmentDockerfile(recipe: EnvRecipeV1): string {
  const validation = validateEnvironmentRecipe(recipe);
  if (!validation.valid) throw new TypeError(`invalid environment recipe: ${validation.errors.join("; ")}`);
  const lines = [`FROM ${recipe.baseImage.reference}`, "USER root", "WORKDIR /opt/cdas"];
  const cppImage = CPP_IMAGES.find(image => image.image === recipe.baseImage.reference);
  if (recipe.ecosystems.some(profile => profile.name === "cpp") && cppImage) {
    const packages = cppImage.buildPackages.map(packageLock => `${packageLock.name}=${packageLock.version}`).join(" ");
    lines.push(`RUN apt-get -o Acquire::Retries=8 update && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends ${packages} && rm -rf /var/lib/apt/lists/*`);
  }
  const pythonStage = recipe.ecosystems.find(p => p.name === "python")?.requirements.find(r => r.component === "python" && r.installMethod === "image-stage");
  if (pythonStage) lines.push(`COPY --from=${pythonStage.artifactIds[0]} /usr/local/ /opt/python/`, "ENV PATH=/opt/python/bin:$PATH", "ENV LD_LIBRARY_PATH=/opt/python/lib:$LD_LIBRARY_PATH");
  for (const [i, archive] of recipe.archives.entries()) {
    const file = `artifact-${i}.archive`;
    lines.push(`COPY archives/${archive.id}.archive /tmp/${file}`);
    const destination = archive.id.startsWith("cmake-") ? "/opt/cmake" : archive.id.startsWith("clang-") ? "/opt/clang" : archive.id.startsWith("dotnet-") ? "/opt/dotnet" : archive.id.startsWith("node-") ? "/opt/node" : null;
    if (!destination) throw new TypeError(`unsupported archive profile: ${archive.id}`);
    const strip = destination === "/opt/cmake" || destination === "/opt/node" || destination === "/opt/clang" ? " --strip-components=1" : "";
    const tarFlags = archive.url.endsWith(".tar.xz") || archive.id.startsWith("clang-") ? "-xJf" : "-xzf";
    lines.push(`RUN echo '${archive.digest}  /tmp/${file}' | ${archive.algorithm}sum -c - && mkdir -p ${destination} && tar ${tarFlags} /tmp/${file}${strip} -C ${destination}`);
  }
  // The context contains only manifest-listed artifacts, verified against the lock before it is generated.
  // Copy each ecosystem directory in one layer; a COPY per package creates hundreds of layers for large NuGet locks.
  if (recipe.ecosystems.some((p) => p.name === "node" && p.packageSets.some((l) => l.packages.length > 0))) lines.push("COPY packages/npm/ /opt/cdas/packages/npm/");
  if (recipe.ecosystems.some((p) => p.name === "dotnet" && p.packageSets.some((l) => l.packages.length > 0))) lines.push("COPY packages/nuget/ /opt/cdas/packages/nuget/");
  if (recipe.ecosystems.some((p) => p.name === "python" && p.packageSets.some((l) => l.packages.length > 0))) lines.push("COPY packages/python/ /opt/cdas/packages/python/");
  if (recipe.archives.some((a) => a.id.startsWith("dotnet-"))) {
    if (!PYTHON_IMAGES.some((p) => p.image === recipe.baseImage.reference) && !CPP_IMAGES.some(p => p.image === recipe.baseImage.reference)) lines.push("COPY --from=python@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70 /usr/lib/x86_64-linux-gnu/libssl.so.3 /usr/lib/x86_64-linux-gnu/libcrypto.so.3 /usr/lib/x86_64-linux-gnu/");
    lines.push("COPY --from=mcr.microsoft.com/dotnet/sdk@sha256:d344d0c2551d7ebab37feeaf88fa170bc5f343241a5271fdbc06abde515e9290 /usr/share/dotnet/packs /opt/dotnet/packs", "ENV DOTNET_ROOT=/opt/dotnet DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1", "ENV PATH=/opt/dotnet:$PATH");
  }
  if (recipe.archives.some((a) => a.id.startsWith("cmake-"))) lines.push("ENV PATH=/opt/cmake/bin:$PATH");
  if (recipe.archives.some((a) => a.id.startsWith("clang-"))) lines.push("ENV PATH=/opt/clang/bin:$PATH");
  const isPythonBase = PYTHON_IMAGES.some((p) => p.image === recipe.baseImage.reference);
  const nodeArchive = recipe.archives.find((a) => a.id.startsWith("node-"));
  if (isPythonBase && nodeArchive) {
    const nodeImage = NODE_IMAGES.find((candidate) => nodeArchive.id === `node-${candidate.version}-linux-x64`);
    if (nodeImage?.version === "26.12.1") {
      lines.push(`COPY --from=${nodeImage.image} /lib/x86_64-linux-gnu/libatomic.so.1 /usr/local/lib/libatomic.so.1`);
      lines.push("ENV LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH");
    }
  }
  if (recipe.archives.some((a) => a.id.startsWith("node-"))) lines.push("ENV PATH=/opt/node/bin:$PATH");
  return `${lines.join("\n")}\n`;
}

/** Every external COPY stage is a pinned acquisition input, including support libraries. */
export function environmentImageStages(recipe: EnvRecipeV1): Array<{ reference: string; digest: string }> {
  return [...new Set([...renderEnvironmentDockerfile(recipe).matchAll(/^COPY --from=(\S+) /gm)].map(m => m[1]!))].sort().filter(reference => reference !== recipe.baseImage.reference).map(reference => {
    const match = IMAGE.exec(reference);
    if (!match) throw new TypeError("image stage is not digest-pinned");
    return { reference, digest: match[2]! };
  });
}
