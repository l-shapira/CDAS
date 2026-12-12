import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CONAN_HOSTS, VCPKG_HOSTS, faucetNames, toolContainerArgs, toolName } from "../src/fetch-faucet.js";
import { CONAN_SCRIPT, VCPKG_SCRIPT, cppToolImage, planConan, planVcpkg, stageNativePackages, vcpkgCmakeIntegrationArgs } from "../src/native-fetch.js";

describe("native fetch planners", () => {
  it("plans nothing when the project has no Conan or vcpkg files", () => {
    expect(planConan(["src/main.cpp"])).toBeNull();
    expect(planVcpkg(["src/main.cpp"], null)).toBeNull();
  });

  it("Conan: pinned only with a conan.lock, and the approval text says which", () => {
    const pinned = planConan(["conanfile.txt", "conan.lock"])!;
    const unpinned = planConan(["conanfile.py"])!;
    expect(pinned.pinned).toBe(true);
    expect(unpinned.pinned).toBe(false);
    expect(pinned.approval).toContain("exactly the locked versions");
    expect(unpinned.approval).toContain("newest matching versions");
    expect(unpinned.note).toContain("not pinned");
    expect(unpinned.hosts).toContain("center2.conan.io");
    expect(unpinned.hosts).toContain("pypi.org");
    expect(unpinned.approval).toContain('"approveDownload": true');
  });

  it("vcpkg: pinned only with a builtin-baseline; bad JSON counts as unpinned", () => {
    expect(planVcpkg(["vcpkg.json"], JSON.stringify({ "builtin-baseline": "abc" }))!.pinned).toBe(true);
    expect(planVcpkg(["vcpkg.json"], "{}")!.pinned).toBe(false);
    expect(planVcpkg(["vcpkg.json"], "not json")!.pinned).toBe(false);
    expect(planVcpkg(["vcpkg.json"], "{}")!.note).toContain("latest supported versions");
    expect(planVcpkg(["vcpkg.json"], "{}")!.hosts).toEqual([...VCPKG_HOSTS]);
  });

  it("the Conan and vcpkg hosts never leak into the default registry list", () => {
    expect(planConan(["conanfile.txt"])!.hosts).toEqual(expect.arrayContaining([...CONAN_HOSTS]));
    expect(planVcpkg(["vcpkg.json"], "{}")!.hosts).not.toContain("pypi.org");
  });

  it("allows the observed official vcpkg source hosts", () => {
    expect(VCPKG_HOSTS).toEqual(expect.arrayContaining(["gitlab.freedesktop.org", "sourceware.org", "www.mirrorservice.org"]));
  });

  it("the tool container is on the internal network only, read-only, with no source mounted and no host network", () => {
    const names = faucetNames("t1");
    const a = toolContainerArgs(names, { image: cppToolImage("a".repeat(64)), manifestsDir: "/m", outDir: "/o", script: "echo hi" });
    expect(a).toContain("--read-only");
    expect(a[a.indexOf("--network") + 1]).toBe(names.network);
    expect(a).toContain("--cap-drop");
    expect(a.filter((x) => x === "-v")).toHaveLength(2);
    expect(a).toContain("/m:/manifests:ro");
    expect(a).toContain("/o:/out:rw");
    expect(a).toContain(toolName(names));
    expect(a.join(" ")).toContain(`HTTPS_PROXY=http://${names.proxy}:3128`);
    expect(a.join(" ")).not.toContain("--network host");
  });

  it("the fetch scripts are fixed text and take nothing from the project", () => {
    expect(CONAN_SCRIPT).toContain("--build=never");
    expect(CONAN_SCRIPT).toContain("--lockfile=/manifests/conan.lock");
    expect(VCPKG_SCRIPT).toContain("--only-downloads");
    expect(VCPKG_SCRIPT).toContain("--binarysource=clear");
    expect(VCPKG_SCRIPT).toContain("vcpkg_download_distfile");
    expect(VCPKG_SCRIPT).toContain("hashlib.sha512");
    expect(VCPKG_SCRIPT).toContain("package_versions = {name: version for name, version in plan_entries}");
    expect(VCPKG_SCRIPT).toContain("text.replace('$' + '{VERSION}', package_versions[package])");
    expect(VCPKG_SCRIPT).toContain("target.lstat().st_mode");
    expect(VCPKG_SCRIPT).toContain("cached.read(1024 * 1024)");
    expect(VCPKG_SCRIPT).toContain("vcpkg --only-downloads exit code");
    expect(VCPKG_SCRIPT).not.toContain("${");
  });
});

describe("stageNativePackages", () => {
  const mk = (tool: "conan" | "vcpkg", dir: string) => ({ tool, status: "FETCHED" as const, pinned: true, cache_dir: dir, tree_sha256: "x", note: "", reasons: [] });

  it("Conan: copies the tool and cache into the workspace and builds the offline steps", () => {
    const root = mkdtempSync(join(tmpdir(), "nf-"));
    const cache = join(root, "cache"); const ws = join(root, "ws");
    mkdirSync(join(cache, "py"), { recursive: true }); mkdirSync(join(cache, "result"), { recursive: true }); mkdirSync(ws);
    writeFileSync(join(cache, "result", "gcc13"), "");
    const s = stageNativePackages(ws, [mk("conan", cache)], "[generators]\nCMakeToolchain\n", "conanfile.txt");
    expect(existsSync(join(ws, ".cdas-native", "conan", "result", "gcc13"))).toBe(true);
    expect(s.env.CMAKE_TOOLCHAIN_FILE).toContain("conan_toolchain.cmake");
    expect(s.env.PYTHONPATH).toBe("/work/.cdas-native/conan/py");
    expect(s.pre).toHaveLength(3);
    expect(s.pre[2]!.args.join(" ")).toContain("--no-remote");
    expect(s.pre[2]!.args.join(" ")).toContain("compiler.version=13");
  });

  it("Conan: no toolchain variable unless the conanfile asks for CMakeToolchain", () => {
    const root = mkdtempSync(join(tmpdir(), "nf-"));
    const cache = join(root, "cache"); const ws = join(root, "ws");
    mkdirSync(join(cache, "py"), { recursive: true }); mkdirSync(join(cache, "result"), { recursive: true }); mkdirSync(ws);
    const s = stageNativePackages(ws, [mk("conan", cache)], "[requires]\nzlib/1.3.1\n", "conanfile.txt");
    expect(s.env.CMAKE_TOOLCHAIN_FILE).toBeUndefined();
    expect(s.pre[2]!.args.join(" ")).not.toContain("compiler.version");
  });

  it("vcpkg: copies the tool without .git and reads assets from the workspace only", () => {
    const root = mkdtempSync(join(tmpdir(), "nf-"));
    const cache = join(root, "cache"); const ws = join(root, "ws");
    mkdirSync(join(cache, "vcpkg-tool", ".git"), { recursive: true }); mkdirSync(join(cache, "assets"), { recursive: true }); mkdirSync(ws);
    writeFileSync(join(cache, "vcpkg-tool", ".git", "HEAD"), "x"); writeFileSync(join(cache, "vcpkg-tool", "vcpkg"), "x");
    const s = stageNativePackages(ws, [mk("vcpkg", cache)], null, "conanfile.txt");
    expect(existsSync(join(ws, ".cdas-native", "vcpkg", "tool", "vcpkg"))).toBe(true);
    expect(existsSync(join(ws, ".cdas-native", "vcpkg", "tool", ".git"))).toBe(false);
    expect(s.env.X_VCPKG_ASSET_SOURCES).toContain("x-block-origin");
    expect(s.env.VCPKG_BINARY_SOURCES).toBe("clear");
    expect(s.pre).toHaveLength(2);
    expect(s.pre[0]!.args).toContain("--binarysource=clear");
    expect(vcpkgCmakeIntegrationArgs()).toEqual([
      "-DVCPKG_MANIFEST_DIR=/work/.cdas-native/vcpkg",
      "-DVCPKG_INSTALLED_DIR=/work/.cdas-native/vcpkg/vcpkg_installed",
      "-DCMAKE_TOOLCHAIN_FILE=/work/.cdas-native/vcpkg/tool/scripts/buildsystems/vcpkg.cmake",
    ]);
  });

  it("skips fetches that failed", () => {
    const s = stageNativePackages("/nowhere", [{ ...mk("conan", "/x"), status: "FAILED", cache_dir: null }], null, "conanfile.txt");
    expect(s.env).toEqual({}); expect(s.pre).toEqual([]);
  });
});
