import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseNpmPackageLock } from "../src/env-npm-lock.js";
import { discoverEnvironment } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { planEnvironmentRecipe, renderEnvironmentDockerfile } from "../src/env-recipe.js";
import { createEnvironmentFetchManifest, fetchEnvironmentArtifacts, validateEnvironmentFetchManifest } from "../src/env-fetch.js";
import { buildEnvironmentImage } from "../src/env-build.js";
import type { DockerCommand } from "../src/env-build.js";
import { ENV_DEFAULTS } from "../src/env-defaults.js";

const packageBytes = Buffer.from("locked npm package tarball fixture");
const packageDigestBytes = createHash("sha512").update(packageBytes).digest();
const packageSha512 = packageDigestBytes.toString("hex");
const packageIntegrity = `sha512-${packageDigestBytes.toString("base64")}`;
const lockText = JSON.stringify({
  name: "locked-app", lockfileVersion: 3, requires: true,
  packages: {
    "": { name: "locked-app", version: "1.0.0", dependencies: { "@scope/tool": "^2.0.0" } },
    "node_modules/@scope/tool": { version: "2.3.4", resolved: "https://registry.npmjs.org/@scope/tool/-/tool-2.3.4.tgz", integrity: packageIntegrity },
  },
});

describe("Stage 15 npm lock identity", () => {
  it("extracts deterministic package identities and SHA-512 artifacts from npm lock v3", () => {
    const result = parseNpmPackageLock(lockText);
    expect(result).toMatchObject({ ok: true, packages: [{ name: "@scope/tool", version: "2.3.4", url: "https://registry.npmjs.org/@scope/tool/-/tool-2.3.4.tgz", sha512: packageSha512 }] });
    if (!result.ok) throw new Error("expected npm lock to resolve");
    expect(result.sha256).toBe(createHash("sha256").update(lockText).digest("hex"));
    expect(parseNpmPackageLock(lockText, JSON.stringify({ dependencies: { "@scope/tool": "^3.0.0" } }))).toMatchObject({ ok: false, reasons: [expect.stringContaining("does not match bound package.json")] });
  });

  it.each([
    ["untrusted resolved URL", { version: "1.0.0", resolved: "https://evil.example/pkg.tgz", integrity: packageIntegrity }],
    ["missing integrity", { version: "1.0.0", resolved: "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz" }],
  ])("rejects %s", (_label, packageEntry) => {
    const raw = { lockfileVersion: 3, packages: { "node_modules/pkg": packageEntry } };
    expect(parseNpmPackageLock(JSON.stringify(raw)).ok).toBe(false);
  });

  it("binds lock and package digests into an actual Stage 15a to recipe plan", async () => {
    const files: Record<string, string> = {
      "package.json": JSON.stringify({ name: "locked-app", packageManager: ENV_DEFAULTS.node.package_manager, engines: { node: ">=20" }, dependencies: { "@scope/tool": "^2.0.0" } }),
      "package-lock.json": lockText,
    };
    const discovery = discoverEnvironment({ paths: Object.keys(files).sort(), read: (path) => files[path] ?? null });
    const resolution = resolveEnvironment(discovery);
    const read = (path: string) => files[path] ?? null;
    const plan = planEnvironmentRecipe(resolution, read);
    expect(plan.blockers).toEqual([]);
    expect(plan.status).toBe("READY_FOR_FETCH");
    expect(plan.recipe?.dependencyDigests).toContain(`sha512:${packageSha512}`);
    expect(plan.recipe?.ecosystems.find((p) => p.name === "node")?.packageSets[0]?.packages).toHaveLength(1);
    expect(renderEnvironmentDockerfile(plan.recipe!)).toContain("COPY packages/npm/ /opt/cdas/packages/npm/");
    const manifest = createEnvironmentFetchManifest(plan.recipe!, plan.recipe_hash!);
    expect(manifest.items).toEqual([expect.objectContaining({ kind: "npm-package", algorithm: "sha512", digest: packageSha512, allowedHostPolicy: "cdas.fetch.npm.v1" })]);
    expect(validateEnvironmentFetchManifest(manifest)).toBe(true);
    const cache = mkdtempSync(join(tmpdir(), "cdas-npm-fetch-"));
    try {
      const fetched = await fetchEnvironmentArtifacts(manifest, plan.recipe!, join(cache, "environments", plan.recipe_hash!), {
        ensureBaseImage: async () => "FETCHED",
        fetcher: async (url) => ({ ok: true, status: 200, url, arrayBuffer: async () => packageBytes.buffer.slice(packageBytes.byteOffset, packageBytes.byteOffset + packageBytes.byteLength) as ArrayBuffer }),
      });
      expect(fetched.status).toBe("FETCHED");
      expect(fetched.failure_code).toBeNull();
      expect(fetched.records.find((r) => r.id === `npm:@scope/tool@2.3.4:${packageSha512}`)).toMatchObject({ sha256: createHash("sha256").update(packageBytes).digest("hex"), status: "FETCHED" });
      const docker: DockerCommand = (args) => {
        if (args[0] === "info") return { stdout: "linux/amd64", stderr: "" };
        if (args[0] === "version") return { stdout: "27.0.1", stderr: "" };
        if (args[0] === "buildx") return { stdout: "buildx fixture", stderr: "" };
        if (args[0] === "build") {
          expect(args).toContain("--network=none");
          expect(readFileSync(join(args.at(-1)!, "Dockerfile"), "utf8")).toContain("COPY packages/npm/ /opt/cdas/packages/npm/");
          expect(readFileSync(join(args.at(-1)!, "packages", "npm", `${packageSha512}.tgz`))).toEqual(packageBytes);
          return { stdout: "", stderr: "" };
        }
        if (args[0] === "image") return { stdout: JSON.stringify({ Id: `sha256:${"b".repeat(64)}`, Os: "linux", Architecture: "amd64" }), stderr: "" };
        if (args[0] === "run") return { stdout: args[5] === "node" ? `v${ENV_DEFAULTS.node.version}` : ENV_DEFAULTS.node.package_manager.replace(/^[^@]+@/, ""), stderr: "" };
        throw new Error(`unexpected Docker command ${args.join(" ")}`);
      };
      const built = await buildEnvironmentImage(plan.recipe!, plan.recipe_hash!, manifest, fetched, cache, docker);
      expect(built.status).toBe("IMAGE_VALIDATED");
      expect(built.probe).toEqual(expect.arrayContaining([
        { component: "node", expected: ENV_DEFAULTS.node.version, actual: ENV_DEFAULTS.node.version, status: "PASS" },
        { component: "package-manager", expected: ENV_DEFAULTS.node.package_manager.replace(/^[^@]+@/, ""), actual: ENV_DEFAULTS.node.package_manager.replace(/^[^@]+@/, ""), status: "PASS" },
      ]));
      const tampered = { ...manifest, items: manifest.items.map((item) => ({ ...item, url: "https://evil.example/payload" })) };
      expect(validateEnvironmentFetchManifest(tampered)).toBe(false);
    } finally { rmSync(cache, { recursive: true, force: true }); }
  });
});

describe("npm lock paths", () => {
  const entry = (version: string, tag: string) => ({ version, resolved: `https://registry.npmjs.org/ajv/-/ajv-${version}.tgz`, integrity: `sha512-${createHash("sha512").update(tag).digest("base64")}` });
  const parse = (packages: Record<string, unknown>) => parseNpmPackageLock(JSON.stringify({ lockfileVersion: 3, packages }));

  it("keeps different versions of one package as separate entries, each with its own location", () => {
    const out = parse({ "node_modules/ajv": entry("6.15.0", "six"), "node_modules/ajv-formats/node_modules/ajv": entry("8.20.0", "eight") });
    expect(out.ok).toBe(true);
    if (out.ok) expect(out.packages.map((p) => [p.version, p.paths])).toEqual([["6.15.0", ["node_modules/ajv"]], ["8.20.0", ["node_modules/ajv-formats/node_modules/ajv"]]]);
  });

  it("merges one name, version and URL found at several locations into one entry with every location, sorted", () => {
    const same = entry("8.20.0", "eight");
    const out = parse({ "node_modules/z/node_modules/ajv": same, "node_modules/a/node_modules/ajv": same, "node_modules/m/node_modules/ajv": same });
    expect(out.ok).toBe(true);
    if (out.ok) {
      expect(out.packages).toHaveLength(1);
      expect(out.packages[0]!.paths).toEqual(["node_modules/a/node_modules/ajv", "node_modules/m/node_modules/ajv", "node_modules/z/node_modules/ajv"]);
    }
  });

  it.each([
    ["a parent-folder segment", "node_modules/../../x/node_modules/ajv"],
    ["a current-folder segment", "node_modules/./ajv"],
    ["a path that does not end with its package", "node_modules/ajv/extra"],
    ["an odd character", "node_modules/a b/node_modules/ajv"],
  ])("rejects a lock path with %s", (_label, path) => {
    const out = parse({ [path]: entry("8.20.0", "eight") });
    expect(out.ok).toBe(false);
  });
});

describe("Stage 10.9 workspace links", () => {
  it("a linked workspace entry is the project's own code: skipped, never locked or fetched", () => {
    const raw = { lockfileVersion: 3, packages: { "node_modules/pkg": { version: "1.0.0", resolved: "packages/pkg", link: true } } };
    const out = parseNpmPackageLock(JSON.stringify(raw));
    expect(out.ok).toBe(true);
    if (out.ok) expect(out.packages).toEqual([]);
  });
});
