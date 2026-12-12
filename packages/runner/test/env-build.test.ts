import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Logger } from "@cdas/core";
import { ENV_DISCOVERY_SCHEMA, type EnvDeclaration, type EnvDiscovery, type EnvUnit } from "../src/env-discover.js";
import { discoverEnvironment } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { planEnvironmentRecipe, renderEnvironmentDockerfile } from "../src/env-recipe.js";
import { createEnvironmentFetchManifest, fetchEnvironmentArtifacts, type FetchResult } from "../src/env-fetch.js";
import { buildEnvironmentImage, environmentBuildNetwork, environmentDockerfilePolicyAllows, MAX_IMAGE_BUILD_TIMEOUT_MS, type DockerCommand, type DockerCommandExecutor } from "../src/env-build.js";
import { ENV_DEFAULTS } from "../src/env-defaults.js";
import { DockerActionUnverified } from "../src/docker-queue.js";

const d = (kind: EnvDeclaration["kind"], value: string): EnvDeclaration => ({ kind, value, path: "package.json", line: 1, conditional: false, unresolved: null, sha256: "a".repeat(64) });
const unit: EnvUnit = { id: "node:package.json", ecosystem: "node", dir: "", manifest: "package.json", declarations: [d("node.version_file", ENV_DEFAULTS.node.version)] };
const discovery: EnvDiscovery = { schema: ENV_DISCOVERY_SCHEMA, units: [unit], repo_declarations: [], unsupported_build_files: [], uncovered_sources: [], problems: [] };
async function withTempCache<T>(run: (path: string) => Promise<T> | T): Promise<T> {
  const path = mkdtempSync(join(tmpdir(), "cdas-env-build-"));
  try { return await run(path); } finally { rmSync(path, { recursive: true, force: true }); }
}
function fixture(): { recipe: NonNullable<ReturnType<typeof planEnvironmentRecipe>["recipe"]>; hash: string; manifest: ReturnType<typeof createEnvironmentFetchManifest>; fetch: FetchResult } {
  const plan = planEnvironmentRecipe(resolveEnvironment(discovery));
  const recipe = plan.recipe!;
  const hash = plan.recipe_hash!;
  const manifest = createEnvironmentFetchManifest(recipe, hash);
  const fetch: FetchResult = { schema: "cdas.env_fetch_result.v1", status: "FETCHED", failure_code: null, records: [{ id: "base-image", status: "FETCHED", sha256: recipe.baseImage.digest, bytes: 0 }] };
  return { recipe, hash, manifest, fetch };
}
function dockerMock(nodeVersion = `v${ENV_DEFAULTS.node.version}`, calls: string[][] = [], npmVersion = ENV_DEFAULTS.node.package_manager.replace(/^[^@]+@/, "")): DockerCommand {
  let built = false;
  return (args, env) => {
    calls.push(args);
    if (args[0] === "info") return { stdout: "linux/amd64", stderr: "" };
    if (args[0] === "version") return { stdout: "27.0.1", stderr: "" };
    if (args[0] === "buildx") return { stdout: "github.com/docker/buildx v0.20.1", stderr: "" };
    if (args[0] === "build") { expect(args).toContain("--network=none"); expect(args).toContain("--pull=false"); expect(env?.DOCKER_BUILDKIT).toBe("1"); built = true; return { stdout: "", stderr: "" }; }
    if (args[0] === "image" && args[1] === "inspect" && !built) throw new Error("No such image");
    if (args[0] === "image" && args[1] === "inspect") return { stdout: JSON.stringify({ Id: `sha256:${"b".repeat(64)}`, Os: "linux", Architecture: "amd64" }), stderr: "" };
    if (args[0] === "run") return { stdout: args[5] === "node" ? nodeVersion : npmVersion, stderr: "" };
    throw new Error("unexpected Docker invocation");
  };
}

describe("Stage 15b offline image build and tool probe", () => {
  it("allows only pinned Debian build prerequisites for C++ image recipes", () => {
    const files: Record<string, string> = {
      "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(demo LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 20)\n",
    };
    const plan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read: path => files[path] ?? null })));
    const recipe = plan.recipe!;
    const dockerfile = renderEnvironmentDockerfile(recipe);
    expect(dockerfile).toContain("apt-get install --yes --no-install-recommends autoconf-archive=20220903-3 bison=2:3.8.2+dfsg-1+b2 flex=2.6.4-8.2+b4 libxinerama-dev=2:1.1.4-3+b4 libxcursor-dev=1:1.2.3-1 xorg-dev=1:7.7+24+deb13u1 libglu1-mesa-dev=9.0.2-1.1+b3 pkg-config=1.8.1-4");
    expect(environmentDockerfilePolicyAllows(recipe, dockerfile)).toBe(true);
    expect(environmentDockerfilePolicyAllows(recipe, `${dockerfile}\\nRUN apt-get install curl`)).toBe(false);
    expect(environmentBuildNetwork(recipe)).toBe("default");
    expect(environmentBuildNetwork(fixture().recipe)).toBe("none");
  });

  it("fails closed when the daemon OS cannot be queried", async () => {
    const { recipe, hash, manifest, fetch } = fixture();
    const calls: string[][] = [];
    const output = await withTempCache(root => buildEnvironmentImage(recipe, hash, manifest, fetch, root, args => {
      calls.push(args);
      throw new Error("selected engine unreachable");
    }));
    expect(output.failure_code).toContain("DOCKER_OS_CHECK_FAILED");
    expect(calls.map(args => args[0])).toEqual(["info"]);
  });
  it("does not start environment acquisition after the run deadline", async () => {
    const { recipe, hash, manifest, fetch } = fixture();
    let calls = 0;
    const result = await withTempCache(root => buildEnvironmentImage(recipe, hash, manifest, fetch, root, () => {
      calls++;
      return { stdout: "linux/amd64", stderr: "" };
    }, undefined, root, {}, undefined, { deadlineMs: Date.now() - 1 }));
    expect(result.failure_code).toBe("RUN_BUDGET_EXHAUSTED");
    expect(calls).toBe(0);
  });
  it.each([{ minutes: 10, minimumMinutes: 0 }, { minutes: 45, minimumMinutes: 30 }])("bounds image-build timeout by the remaining $minutes minute run deadline", async ({ minutes, minimumMinutes }) => {
    const { recipe, hash, manifest, fetch } = fixture();
    const deadlineMs = Date.now() + minutes * 60_000;
    let imageBuildTimeout: number | undefined;
    const delegate = dockerMock();
    const executor: DockerCommandExecutor = (args, env, signal, timeoutMs) => {
      if (args[0] === "build") imageBuildTimeout = timeoutMs;
      return delegate(args, env);
    };
    const result = await withTempCache(root => buildEnvironmentImage(recipe, hash, manifest, fetch, root, executor, undefined, root, {}, undefined, { deadlineMs }));
    expect(result.status).toBe("IMAGE_VALIDATED");
    expect(imageBuildTimeout).toBeGreaterThan(0);
    expect(imageBuildTimeout).toBeGreaterThan(minimumMinutes * 60_000);
    expect(imageBuildTimeout).toBeLessThanOrEqual(minutes * 60_000);
  });
  it("reports an unverified Docker lease separately from a daemon OS failure", async () => {
    const { recipe, hash, manifest, fetch } = fixture();
    const calls: string[][] = [];
    const output = await withTempCache(root => buildEnvironmentImage(recipe, hash, manifest, fetch, root, args => {
      calls.push(args);
      throw new DockerActionUnverified("Docker cleanup is unverified; retained lease could not be recovered");
    }));
    expect(output.failure_code).toBe("DOCKER_ACTION_LEASE_BLOCKED: Docker cleanup is unverified; retained lease could not be recovered");
    expect(calls.map(args => args[0])).toEqual(["info"]);
  });
  it.each(["windows/amd64", "", "unknown"])("blocks daemon platform %j before build or runtime probes", async (platform) => {
    const { recipe, hash, manifest, fetch } = fixture();
    const calls: string[][] = [];
    const output = await withTempCache(root => buildEnvironmentImage(recipe, hash, manifest, fetch, root, args => {
      calls.push(args);
      if (args[0] === "info") return { stdout: platform, stderr: "" };
      throw new Error("must stop before build");
    }));
    expect(output.status).toBe("BUILD_FAILED");
    expect(output.failure_code).toContain("DOCKER_OS_MISMATCH");
    expect(output.failure_code).toContain("Please switch Docker Desktop to Linux containers");
    expect(calls.map(args => args[0])).toEqual(["info"]);
  });

  it("builds only a generated artifact context with networking disabled and validates tool versions", async () => {
    const { recipe, hash, manifest, fetch } = fixture();
    const calls: string[][] = [];
    let contextRemains = true;
    const result = await withTempCache(async (root) => {
      const output = await buildEnvironmentImage(recipe, hash, manifest, fetch, root, dockerMock(`v${ENV_DEFAULTS.node.version}`, calls));
      contextRemains = existsSync(join(root, "environments", hash, "context"));
      return output;
    });
    expect(result).toMatchObject({ status: "IMAGE_VALIDATED", image_digest: `sha256:${"b".repeat(64)}`, platform: "linux/amd64", probe: [
      { component: "node", expected: ENV_DEFAULTS.node.version, actual: ENV_DEFAULTS.node.version, status: "PASS" },
      { component: "package-manager", expected: ENV_DEFAULTS.node.package_manager.replace(/^[^@]+@/, ""), actual: ENV_DEFAULTS.node.package_manager.replace(/^[^@]+@/, ""), status: "PASS" },
    ] });
    const build = calls.find((args) => args[0] === "build")!;
    expect(build).toContain("--network=none");
    expect(build.at(-1)).toContain("cdas-ctx-");
    expect(calls.some((args) => args[0] === "run" && args.includes("--network=none"))).toBe(true);
    expect(contextRemains).toBe(false);
  });

  it("does not reuse an existing recipe-tagged image and performs a fresh build", async () => {
    const { recipe, hash, manifest, fetch } = fixture();
    const calls: string[][] = [];
    const docker: DockerCommand = (args) => {
      calls.push(args);
      if (args[0] === "info") return { stdout: "linux/amd64", stderr: "" };
      if (args[0] === "version") return { stdout: "27.0.1", stderr: "" };
      if (args[0] === "buildx") return { stdout: "buildx fixture", stderr: "" };
      if (args[0] === "build") return { stdout: "", stderr: "" };
      if (args[0] === "image") return { stdout: JSON.stringify({ Id: `sha256:${"b".repeat(64)}`, Os: "linux", Architecture: "amd64" }), stderr: "" };
      if (args[0] === "run") return { stdout: args[5] === "node" ? `v${ENV_DEFAULTS.node.version}` : ENV_DEFAULTS.node.package_manager.replace(/^[^@]+@/, ""), stderr: "" };
      throw new Error(`unexpected Docker invocation: ${args.join(" ")}`);
    };
    const result = await withTempCache(root => buildEnvironmentImage(recipe, hash, manifest, fetch, root, docker));
    expect(result).toMatchObject({ status: "IMAGE_VALIDATED", image_source: "docker-build", image_digest: `sha256:${"b".repeat(64)}` });
    expect(calls.some(args => args[0] === "build")).toBe(true);
    expect(calls.filter(args => args[0] === "run")).toHaveLength(2);
  });

  it("builds an approved Python runtime offline and verifies CPython implementation and SOABI", async () => {
    const files: Record<string, string> = {
      ".python-version": "3.12.15\n",
      "pyproject.toml": "[project]\nname='python-only'\nversion='1.0.0'\nrequires-python='>=3.12,<3.13'\n",
    };
    const resolution = resolveEnvironment(discoverEnvironment({ paths: Object.keys(files).sort(), read: (path) => files[path] ?? null }), (path) => files[path] ?? null);
    const plan = planEnvironmentRecipe(resolution);
    expect(plan.status).toBe("READY_FOR_FETCH");
    const recipe = plan.recipe!;
    const hash = plan.recipe_hash!;
    const manifest = createEnvironmentFetchManifest(recipe, hash);
    const result = await withTempCache(async (root) => {
      const fetched = await fetchEnvironmentArtifacts(manifest, recipe, join(root, "environments", hash), { ensureBaseImage: async () => "FETCHED" });
      const docker: DockerCommand = (args) => {
        if (args[0] === "info") return { stdout: "linux/amd64", stderr: "" };
        if (args[0] === "version") return { stdout: "27.0.1", stderr: "" };
        if (args[0] === "buildx") return { stdout: "buildx fixture", stderr: "" };
        if (args[0] === "build") { expect(args).toContain("--network=none"); return { stdout: "", stderr: "" }; }
        if (args[0] === "image") return { stdout: JSON.stringify({ Id: `sha256:${"d".repeat(64)}`, Os: "linux", Architecture: "amd64" }), stderr: "" };
        if (args[0] === "run") {
          const command = String(args[8] ?? "");
          const stdout = args[7] === "--version" ? "Python 3.12.15" : command.includes("platform.python_implementation") ? "CPython" : "cpython-312-x86_64-linux-gnu";
          return { stdout, stderr: "" };
        }
        throw new Error(`unexpected Docker invocation: ${args.join(" ")}`);
      };
      return await buildEnvironmentImage(recipe, hash, manifest, fetched, root, docker);
    });
    expect(result.status).toBe("IMAGE_VALIDATED");
    expect(result.probe).toEqual([
      { component: "python", expected: "3.12.15", actual: "3.12.15", status: "PASS" },
      { component: "python-abi", expected: "cp312", actual: "cp312", status: "PASS" },
      { component: "python-implementation", expected: "CPython", actual: "CPython", status: "PASS" },
    ]);
  });

  it("does not accept an image when the in-image version probe differs", async () => {
    const { recipe, hash, manifest, fetch } = fixture();
    const result = await withTempCache((root) => buildEnvironmentImage(recipe, hash, manifest, fetch, root, dockerMock("v20.11.1")));
    expect(result.status).toBe("BUILD_FAILED");
    expect(result.failure_code).toBe("IMAGE_PROBE_FAILED");
  });

  it("refuses incomplete fetch evidence before invoking Docker", async () => {
    const { recipe, hash, manifest, fetch } = fixture();
    let called = false;
    const result = await withTempCache((root) => buildEnvironmentImage(recipe, hash, manifest, { ...fetch, status: "FETCH_FAILED", failure_code: "ARTIFACT_DIGEST_MISMATCH" }, root, () => { called = true; return { stdout: "", stderr: "" }; }));
    expect(result.failure_code).toBe("FETCH_INCOMPLETE");
    expect(called).toBe(false);
  });

  it("stores complete build output in its sidecar and omits it from structured events", async () => {
    const { recipe, hash, manifest, fetch } = fixture();
    const events: Array<{ event: string; fields?: Record<string, unknown>; level?: string }> = [];
    const logger: Logger = { event: (event, fields, level) => events.push({ event, fields, level }) };
    const docker: DockerCommandExecutor = async (args) => {
      if (args[0] === "info") return { stdout: "linux/amd64", stderr: "" };
      if (args[0] === "version") return { stdout: "27.0.1", stderr: "" };
      if (args[0] === "buildx") return { stdout: "buildx fixture", stderr: "" };
      if (args[0] === "build") throw new Error("docker build timed out", { cause: {
        commandId: "docker-command-123", status: null, signal: "SIGTERM", code: "ETIMEDOUT_IDLE", timedOut: true,
        timeoutKind: "inactivity", inactivityTimeoutMs: 240_000, stdout: "secret-token-should-not-be-logged", stderr: "sensitive diagnostic output",
      } });
      throw new Error(`unexpected Docker invocation: ${args.join(" ")}`);
    };
    let buildLog = "";
    const result = await withTempCache(async (root) => {
      const result = await buildEnvironmentImage(recipe, hash, manifest, fetch, root, docker, logger);
      const dir = join(root, "docker-diagnostics");
      const logFile = readdirSync(dir).find(name => name.endsWith(".build.log"));
      if (logFile) buildLog = readFileSync(join(dir, logFile), "utf8");
      return result;
    });
    const error = events.find((entry) => entry.event === "runner.env_build.command_failed");
    expect(result.failure_code).toBe("CLEANUP_UNVERIFIED");
    expect(error?.level).toBe("ERROR");
    expect(error?.fields).toMatchObject({
      command_id: "docker-command-123", command_type: "image-build", elapsed_ms: expect.any(Number), timeout_ms: MAX_IMAGE_BUILD_TIMEOUT_MS,
      timeout_kind: "inactivity", inactivity_timeout_ms: 240_000, exit_code: null, signal: "SIGTERM", timed_out: true,
      cleanup_status: "CLEANUP_UNVERIFIED", diagnostic_reference: expect.any(String), build_log_reference: expect.any(String),
    });
    expect(JSON.stringify(events)).not.toContain("secret-token-should-not-be-logged");
    expect(JSON.stringify(events)).not.toContain("sensitive diagnostic output");
    expect(buildLog).toContain("secret-token-should-not-be-logged");
    expect(buildLog).toContain("sensitive diagnostic output");
  });
});
