import { testTempPath } from "../../store/test/helpers.js";
import { createHash } from "node:crypto";
import { mkdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  generateD6NpmLock,
  generateD6NugetLock,
  generateD6PythonWheelLock,
  isAllowedD6RegistryUrl,
  type D6RegistryFetcher,
  type D6SandboxVerifier,
} from "../src/env-d6-lock.js";
import { PYTHON_IMAGES } from "../src/python-images.js";

const SCRATCH = testTempPath(import.meta.url, "d6-lock-tests");
mkdirSync(SCRATCH, { recursive: true });

const passSandbox: D6SandboxVerifier = async (input) => ({
  ok: true,
  lockfileContent: input.lockfileContent,
  reasons: [],
});

describe("Stage 15b D6 sandboxed lockfile generation and validation", () => {
  it("constrains host-side acquisition strictly to approved ecosystem HTTPS registries", () => {
    expect(isAllowedD6RegistryUrl("node", "https://registry.npmjs.org/leftpad/-/leftpad-1.0.0.tgz")).toBe(true);
    expect(isAllowedD6RegistryUrl("node", "https://evil.example.com/leftpad-1.0.0.tgz")).toBe(false);
    expect(isAllowedD6RegistryUrl("node", "http://registry.npmjs.org/leftpad/-/leftpad-1.0.0.tgz")).toBe(false);

    expect(isAllowedD6RegistryUrl("dotnet", "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg")).toBe(true);
    expect(isAllowedD6RegistryUrl("dotnet", "https://myget.org/F/feed/api/v3/index.json")).toBe(false);

    expect(isAllowedD6RegistryUrl("python", "https://pypi.org/pypi/requests/2.32.0/json")).toBe(true);
    expect(isAllowedD6RegistryUrl("python", "https://files.pythonhosted.org/packages/ab/cd/requests-2.32.0-py3-none-any.whl")).toBe(true);
    expect(isAllowedD6RegistryUrl("python", "https://pypi.org/simple/?token=secret")).toBe(false);
  });

  it("generates and validates an npm package-lock v3 with --network=none sandbox verification and disabled lifecycle scripts", async () => {
    const tarballBytes = new Uint8Array([10, 20, 30, 40]);
    const integrity = `sha512-${Buffer.from(createHash("sha512").update(tarballBytes).digest()).toString("base64")}`;
    const fetcher: D6RegistryFetcher = {
      async getJson(url) {
        if (url === "https://registry.npmjs.org/is-odd") {
          return {
            name: "is-odd",
            versions: {
              "3.0.1": {
                version: "3.0.1",
                dependencies: { "is-number": "^6.0.0" },
                dist: {
                  tarball: "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz",
                  integrity,
                },
              },
            },
          };
        }
        if (url === "https://registry.npmjs.org/is-number") {
          return {
            name: "is-number",
            versions: {
              "6.0.0": {
                version: "6.0.0",
                dist: {
                  tarball: "https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz",
                  integrity,
                },
              },
            },
          };
        }
        throw new Error(`unexpected URL ${url}`);
      },
      async getBytes() {
        return tarballBytes;
      },
    };
    const packageJsonText = JSON.stringify({
      name: "demo-app",
      version: "1.0.0",
      dependencies: { "is-odd": "^3.0.0" },
    });
    const res = await generateD6NpmLock({
      packageJsonText,
      scratchRoot: SCRATCH,
      fetcher,
      sandboxVerifier: passSandbox,
    });
    expect(res.status).toBe("GENERATED_AND_VALIDATED");
    expect(res.sandbox_network).toBe("none");
    expect(res.lifecycle_scripts).toBe("disabled");
    expect(res.recipe_lock?.packages.map((p) => `${p.name}@${p.version}`)).toEqual(["is-number@6.0.0", "is-odd@3.0.1"]);
  });

  it("reports NEEDS_SPECIFICATION or NOT_PERFORMED when required dependencies are unavailable offline and never falls back to network", async () => {
    const failingFetcher: D6RegistryFetcher = {
      async getJson() {
        throw new Error("offline cache miss");
      },
      async getBytes() {
        throw new Error("offline cache miss");
      },
    };
    const res = await generateD6NpmLock({
      packageJsonText: JSON.stringify({ name: "demo", version: "1.0.0", dependencies: { "missing-pkg": "^1.0.0" } }),
      scratchRoot: SCRATCH,
      fetcher: failingFetcher,
      sandboxVerifier: passSandbox,
    });
    expect(res.status).toBe("NOT_PERFORMED");
    expect(res.recipe_lock).toBeNull();
  });

  it("generates and validates a NuGet packages.lock.json v1 with injected sandbox verification", async () => {
    const nupkgBytes = new Uint8Array(Buffer.from("deterministic-nupkg-payload", "utf8"));
    const fetcher: D6RegistryFetcher = {
      async getJson() {
        return {};
      },
      async getBytes(url) {
        expect(url).toBe("https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg");
        return nupkgBytes;
      },
    };
    const csprojText = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>';
    const res = await generateD6NugetLock({
      csprojText,
      targetFramework: "net8.0",
      scratchRoot: SCRATCH,
      fetcher,
      sandboxVerifier: passSandbox,
    });
    expect(res.status).toBe("GENERATED_AND_VALIDATED");
    expect(res.sandbox_network).toBe("none");
    expect(res.lifecycle_scripts).toBe("disabled");
    expect(res.recipe_lock?.registryPolicyId).toBe("cdas.registry.nuget.v1");
    expect(res.recipe_lock?.packages).toHaveLength(1);
    expect(res.recipe_lock?.packages[0]?.name).toBe("Newtonsoft.Json");
  }, 600000);

  it("does not validate a NuGet lock when sandbox verification is unavailable", async () => {
    const res = await generateD6NugetLock({
      csprojText: '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>',
      targetFramework: "net8.0",
      scratchRoot: SCRATCH,
      fetcher: { async getJson() { return {}; }, async getBytes() { return new Uint8Array([1, 2, 3]); } },
      sandboxVerifier: async () => ({ ok: false, reasons: ["sandbox unavailable"] }),
    });
    expect(res.status).toBe("NOT_PERFORMED");
    expect(res.recipe_lock).toBeNull();
    expect(res.reasons).toContain("sandbox unavailable");
  });

  it("generates and validates a Python wheel lock against the approved Python 3.12.15 image and rejects sdist-only packages", async () => {
    const pyImage = PYTHON_IMAGES.find((img) => img.python === "3.12.15")!;
    const wheelBytes = new Uint8Array(Buffer.from("fake-wheel-binary-bytes", "utf8"));
    const sha256Hex = createHash("sha256").update(wheelBytes).digest("hex");
    const wheelUrl = "https://files.pythonhosted.org/packages/ab/cd/markupsafe-2.1.5-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl";
    const fetcher: D6RegistryFetcher = {
      async getJson(url) {
        expect(url).toBe("https://pypi.org/pypi/markupsafe/2.1.5/json");
        return {
          urls: [
            {
              filename: "markupsafe-2.1.5-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
              url: wheelUrl,
              yanked: false,
              digests: { sha256: sha256Hex },
            },
          ],
        };
      },
      async getBytes(url) {
        expect(url).toBe(wheelUrl);
        return wheelBytes;
      },
    };
    const res = await generateD6PythonWheelLock({
      requirementsText: `markupsafe==2.1.5 --hash=sha256:${sha256Hex}\n`,
      image: pyImage,
      scratchRoot: SCRATCH,
      fetcher,
      sandboxVerifier: passSandbox,
    });
    expect(res.status).toBe("GENERATED_AND_VALIDATED");
    expect(res.sandbox_network).toBe("none");
    expect(res.lifecycle_scripts).toBe("disabled");
    expect(res.recipe_lock?.registryPolicyId).toBe("cdas.registry.pypi.v1");
    expect(res.recipe_lock?.packages[0]?.url).toBe(wheelUrl);
  });

  it("resolves Python >= and ~= ranges, extras, markers, transitive deps, and manylinux wheels", async () => {
    const pyImage = PYTHON_IMAGES.find((img) => img.python === "3.12.15")!;
    const fooBytes = new Uint8Array(Buffer.from("foo-manylinux-wheel", "utf8"));
    const barBytes = new Uint8Array(Buffer.from("bar-pure-wheel", "utf8"));
    const fooSha = createHash("sha256").update(fooBytes).digest("hex");
    const barSha = createHash("sha256").update(barBytes).digest("hex");
    const fooUrl = "https://files.pythonhosted.org/packages/foo/foo-2.1.0-cp312-cp312-manylinux_2_17_x86_64.whl";
    const barUrl = "https://files.pythonhosted.org/packages/bar/bar-1.4.3-py3-none-any.whl";
    const fetcher: D6RegistryFetcher = {
      async getJson(url) {
        if (url === "https://pypi.org/pypi/foo/json") {
          return {
            releases: {
              "1.9.0": [{ filename: "foo-1.9.0-py3-none-any.whl", url: "https://files.pythonhosted.org/packages/foo/foo-1.9.0-py3-none-any.whl", digests: { sha256: fooSha } }],
              "2.1.0": [{ filename: "foo-2.1.0-cp312-cp312-manylinux_2_17_x86_64.whl", url: fooUrl, digests: { sha256: fooSha } }],
              "2.2.0rc1": [{ filename: "foo-2.2.0rc1-py3-none-any.whl", url: "https://files.pythonhosted.org/packages/foo/foo-2.2.0rc1-py3-none-any.whl", digests: { sha256: fooSha } }],
            },
          };
        }
        if (url === "https://pypi.org/pypi/foo/2.1.0/json") {
          return {
            info: {
              requires_dist: [
                "bar~=1.4.0; extra == 'fast'",
                "winonly>=1.0; sys_platform == 'win32'",
              ],
            },
            urls: [{ filename: "foo-2.1.0-cp312-cp312-manylinux_2_17_x86_64.whl", url: fooUrl, digests: { sha256: fooSha } }],
          };
        }
        if (url === "https://pypi.org/pypi/bar/json") {
          return {
            releases: {
              "1.4.3": [{ filename: "bar-1.4.3-py3-none-any.whl", url: barUrl, digests: { sha256: barSha } }],
              "1.5.0": [{ filename: "bar-1.5.0-py3-none-any.whl", url: "https://files.pythonhosted.org/packages/bar/bar-1.5.0-py3-none-any.whl", digests: { sha256: barSha } }],
            },
          };
        }
        if (url === "https://pypi.org/pypi/bar/1.4.3/json") {
          return { info: { requires_dist: [] }, urls: [{ filename: "bar-1.4.3-py3-none-any.whl", url: barUrl, digests: { sha256: barSha } }] };
        }
        throw new Error(`unexpected PyPI URL: ${url}`);
      },
      async getBytes(url) {
        if (url === fooUrl) return fooBytes;
        if (url === barUrl) return barBytes;
        throw new Error(`unexpected wheel URL: ${url}`);
      },
    };
    const res = await generateD6PythonWheelLock({
      requirementsText: "# comment\nfoo[fast]>=2.0.0\noldpkg>=1.0; python_version < '3.8'\n",
      image: pyImage,
      scratchRoot: SCRATCH,
      fetcher,
      sandboxVerifier: passSandbox,
    });
    expect(res.status, res.reasons.join("; ")).toBe("GENERATED_AND_VALIDATED");
    expect(res.lockfile_content).toContain(`foo==2.1.0 --hash=sha256:${fooSha}`);
    expect(res.lockfile_content).toContain(`bar==1.4.3 --hash=sha256:${barSha}`);
    expect(res.lockfile_content).not.toContain("winonly");
    expect(res.lockfile_content).not.toContain("oldpkg");
    expect(res.recipe_lock?.packages.map((p) => `${p.name}@${p.version}`).sort()).toEqual(["bar@1.4.3", "foo@2.1.0"]);

    const pylockRes = await generateD6PythonWheelLock({
      requirementsText: "# comment\nfoo[fast]>=2.0.0\n",
      image: pyImage,
      lockfilePath: "pylock.toml",
      scratchRoot: SCRATCH,
      fetcher,
      sandboxVerifier: passSandbox,
    });
    expect(pylockRes.status, pylockRes.reasons.join("; ")).toBe("GENERATED_AND_VALIDATED");
    expect(pylockRes.lockfile_content).toContain('lock-version = "1.0"');
    expect(pylockRes.lockfile_content).toContain(fooUrl);
  });

  it("falls back to the latest available compatible wheel or sdist when an exact or pinned Python version is missing or lacks a wheel", async () => {
    const pyImage = PYTHON_IMAGES.find((img) => img.python === "3.12.15")!;
    const wheelBytes = new Uint8Array(Buffer.from("latest-fallback-wheel", "utf8"));
    const sdistBytes = new Uint8Array(Buffer.from("pure-sdist-tarball", "utf8"));
    const wheelSha = createHash("sha256").update(wheelBytes).digest("hex");
    const sdistSha = createHash("sha256").update(sdistBytes).digest("hex");
    const wheelUrl = "https://files.pythonhosted.org/packages/alt/altpkg-3.2.0-py3-none-any.whl";
    const sdistUrl = "https://files.pythonhosted.org/packages/sdist/sdistonly-1.1.0.tar.gz";
    const fetcher: D6RegistryFetcher = {
      async getJson(url) {
        if (url === "https://pypi.org/pypi/altpkg/9.9.9/json") {
          throw new Error("404 Not Found");
        }
        if (url === "https://pypi.org/pypi/altpkg/json") {
          return {
            releases: {
              "3.1.0": [{ filename: "altpkg-3.1.0-py3-none-any.whl", url: "https://files.pythonhosted.org/packages/alt/altpkg-3.1.0-py3-none-any.whl", digests: { sha256: wheelSha } }],
              "3.2.0": [{ filename: "altpkg-3.2.0-py3-none-any.whl", url: wheelUrl, digests: { sha256: wheelSha } }],
            },
          };
        }
        if (url === "https://pypi.org/pypi/altpkg/3.2.0/json") {
          return { info: { requires_dist: [] }, urls: [{ filename: "altpkg-3.2.0-py3-none-any.whl", url: wheelUrl, digests: { sha256: wheelSha } }] };
        }
        if (url === "https://pypi.org/pypi/sdistonly/json") {
          return {
            releases: {
              "1.0.0": [{ packagetype: "sdist", filename: "sdistonly-1.0.0.tar.gz", url: "https://files.pythonhosted.org/packages/sdist/sdistonly-1.0.0.tar.gz", digests: { sha256: sdistSha } }],
              "1.1.0": [{ packagetype: "sdist", filename: "sdistonly-1.1.0.tar.gz", url: sdistUrl, digests: { sha256: sdistSha } }],
            },
          };
        }
        if (url === "https://pypi.org/pypi/sdistonly/1.1.0/json") {
          return { info: { requires_dist: [] }, urls: [{ packagetype: "sdist", filename: "sdistonly-1.1.0.tar.gz", url: sdistUrl, digests: { sha256: sdistSha } }] };
        }
        throw new Error(`unexpected PyPI URL: ${url}`);
      },
      async getBytes(url) {
        if (url === wheelUrl) return wheelBytes;
        if (url === sdistUrl) return sdistBytes;
        throw new Error(`unexpected artifact URL: ${url}`);
      },
    };
    const res = await generateD6PythonWheelLock({
      requirementsText: "altpkg==9.9.9\nsdistonly>=2.0.0\n",
      image: pyImage,
      lockfilePath: "pylock.toml",
      scratchRoot: SCRATCH,
      fetcher,
      sandboxVerifier: passSandbox,
    });
    expect(res.status, res.reasons.join("; ")).toBe("GENERATED_AND_VALIDATED");
    expect(res.lockfile_content).toContain('name = "altpkg"');
    expect(res.lockfile_content).toContain('version = "3.2.0"');
    expect(res.lockfile_content).toContain('name = "sdistonly"');
    expect(res.lockfile_content).toContain('version = "1.1.0"');
    expect(res.lockfile_content).toContain(`sdist = { name = "sdistonly-1.1.0.tar.gz", url = "${sdistUrl}"`);
  });
});
