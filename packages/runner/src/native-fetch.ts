import { existsSync, lstatSync, readdirSync, readlinkSync, rmSync } from "node:fs";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { CONAN_HOSTS, REGISTRY_HOSTS, VCPKG_HOSTS, withFaucet, type FaucetOutcome } from "./fetch-faucet.js";
import { treeDigest } from "./tree-digest.js";
import type { DockerCli } from "./docker.js";
import { defaultLogger, guardedCopyDir, hashJson, logSwallowed } from "@cdas/core";
import { fileSha256 } from "./tree-digest.js";

/**
 * Stage 10.11: fetching C++ dependency packages (Conan, vcpkg) so a C++ review has the packages it needs.
 * The fetch runs in the faucet's tool container (the current review's freshly built C++ image) on the --internal network, through the allowlisting proxy.
 * Nothing reviewed runs there: only /manifests (read-only copies of conanfile.* / conan.lock / vcpkg.json) and /out (the cache) are mounted.
 */

export interface NativeFetchPlan {
  tool: "conan" | "vcpkg";
  /** True when the project carries a pin (conan.lock, vcpkg builtin-baseline). Unpinned fetches still happen and are noted. */
  pinned: boolean;
  hosts: readonly string[];
  /** The plain-language approval question (shown when downloads is ask_each_time). */
  approval: string;
  /** The plain note recorded with the result. */
  note: string;
}

export interface NativeFetchResult {
  tool: "conan" | "vcpkg";
  status: "FETCHED" | "FAILED";
  pinned: boolean;
  /** Cache folder on the host, mounted read-only into the run container later. */
  cache_dir: string | null;
  /** Tree digest of the cache folder, recorded in generated_locks. */
  tree_sha256: string | null;
  /** Exact upstream vcpkg checkout used to resolve the registry and package ports. */
  provider_revision?: string | null;
  note: string;
  reasons: string[];
}

export function cppToolImage(recipeHash: string): string {
  if (!/^[0-9a-f]{64}$/.test(recipeHash)) throw new Error("native fetch requires the current review's recipe hash");
  return `cdas-env:${recipeHash}`;
}

/** Fixed scripts; no project text is ever interpolated into them. */
export const CONAN_SCRIPT = String.raw`set -eu
cd /out
mkdir -p /out/tmp
export TMPDIR=/out/tmp
python3 - <<'PY'
import json, hashlib, urllib.request, os
meta = json.load(urllib.request.urlopen("https://pypi.org/pypi/pip/json", timeout=60))
f = next(x for x in meta["urls"] if x["filename"].endswith("-py3-none-any.whl"))
data = urllib.request.urlopen(f["url"], timeout=120).read()
if hashlib.sha256(data).hexdigest() != f["digests"]["sha256"]: raise SystemExit("pip wheel hash mismatch")
open("/out/pip.whl", "wb").write(data)
PY
python3 /out/pip.whl/pip install --quiet --no-cache-dir --disable-pip-version-check --target /out/py conan
export PYTHONPATH=/out/py
conan() { python3 -c 'import sys; from conan.cli.cli import main; main(sys.argv[1:])' "$@"; }
conan profile detect --force
LOCK=""
if [ -f /manifests/conan.lock ]; then LOCK="--lockfile=/manifests/conan.lock"; fi
SRC=/manifests/conanfile.txt
if [ ! -f "$SRC" ]; then SRC=/manifests/conanfile.py; fi
mkdir -p /out/result
if ! conan install "$SRC" --build=never --output-folder=/out/gen $LOCK; then
  echo "no prebuilt package for the image compiler; trying the closest older compiler binaries" >&2
  conan install "$SRC" --build=never --output-folder=/out/gen $LOCK -s compiler.version=13
  touch /out/result/gcc13
fi
conan cache save "*:*" --file=/out/result/conan-cache.tgz
`;

export const VCPKG_SCRIPT = String.raw`set -eu
cd /out
mkdir -p /out/tmp
export TMPDIR=/out/tmp
git clone -q --depth 1 https://github.com/microsoft/vcpkg.git /out/vcpkg-tool
git -C /out/vcpkg-tool rev-parse HEAD > /out/vcpkg-revision.txt
mkdir -p /out/assets /out/work
cp /manifests/vcpkg.json /out/work/vcpkg.json
if [ -f /manifests/vcpkg-configuration.json ]; then cp /manifests/vcpkg-configuration.json /out/work/; fi
mkdir -p /out/bin
printf '#!/bin/sh\nexit 0\n' > /out/bin/zip
chmod +x /out/bin/zip
export PATH=/out/bin:/opt/cmake/bin:$PATH
/out/vcpkg-tool/bootstrap-vcpkg.sh -disableMetrics
cd /out/work
set +e
X_VCPKG_ASSET_SOURCES="x-azurl,file:///out/assets,,readwrite" /out/vcpkg-tool/vcpkg install --only-downloads --disable-metrics --binarysource=clear > /out/vcpkg-download.log 2>&1
download_status=$?
set -e
cat /out/vcpkg-download.log >&2
# vcpkg --only-downloads misses some late portfile downloads (for example,
# imgui's license files). Resolve literal, checksum-pinned declarations from
# every port in the selected package plan and place those bytes in vcpkg's
# SHA512 asset cache. This evaluates no portfile code and permits only the
# same fixed upstream hosts as the primary vcpkg fetch.
VCPKG_DOWNLOAD_STATUS="$download_status" python3 - <<'PY'
import hashlib, os, pathlib, re, stat, tempfile, time, urllib.parse, urllib.request

root = pathlib.Path('/out/vcpkg-tool/ports')
assets = pathlib.Path('/out/assets')
log = pathlib.Path('/out/vcpkg-download.log').read_text(errors='replace')
hosts = set(${JSON.stringify(VCPKG_HOSTS)})
plan = log.split('The following packages will be built and installed:', 1)
if len(plan) != 2:
    raise SystemExit('vcpkg download output did not contain a resolved package plan')
plan_text = plan[1].split('Additional packages (*) will be modified', 1)[0]
plan_entries = re.findall(r'^\s*(?:\*\s*)?([A-Za-z0-9_.+-]+)(?:\[[^\]\r\n]*\])?:[^@\r\n]+@([^\s#]+)(?:#\d+)?\s*$', plan_text, re.M)
packages = sorted({name for name, _ in plan_entries})
package_versions = {name: version for name, version in plan_entries}
if not packages:
    raise SystemExit('vcpkg download output contained no resolved package names')

def calls(text, name):
    pattern = re.compile(r'\b' + re.escape(name) + r'\s*\(', re.I)
    for match in pattern.finditer(text):
        start = match.end()
        depth, quoted, escaped, i = 1, False, False, start
        body = []
        while i < len(text) and depth:
            ch = text[i]
            if quoted:
                body.append(ch)
                if escaped: escaped = False
                elif ch == '\\': escaped = True
                elif ch == '"': quoted = False
            elif ch == '"': quoted = True; body.append(ch)
            elif ch == '#':
                newline = text.find('\n', i)
                if newline < 0: break
                body.append('\n'); i = newline
            elif ch == '(': depth += 1; body.append(ch)
            elif ch == ')':
                depth -= 1
                if depth: body.append(ch)
            else: body.append(ch)
            i += 1
        if depth:
            raise SystemExit('unclosed vcpkg_download_distfile call in selected port')
        yield ''.join(body)

keywords = {'URLS', 'FILENAME', 'SHA512', 'SHA256', 'SHA1', 'MD5', 'SKIP_SHA512', 'ALWAYS_REDOWNLOAD'}
token_re = re.compile(r'"(?:\\.|[^"\\])*"|[^\s()]+')
downloaded = set()
for package in packages:
    port = root / package / 'portfile.cmake'
    if not port.is_file():
        continue
    text = port.read_text(errors='replace')
    # vcpkg ports commonly interpolate the exact selected version in their
    # download URLs. Resolve only this known value from vcpkg's package plan;
    # never evaluate CMake or arbitrary portfile expressions here.
    if package in package_versions:
        text = text.replace('$' + '{VERSION}', package_versions[package])
    for body in calls(text, 'vcpkg_download_distfile'):
        tokens = [token[1:-1] if token.startswith('"') and token.endswith('"') else token for token in token_re.findall(body)]
        fields, i = {}, 0
        while i < len(tokens):
            key = tokens[i].upper()
            i += 1
            if key not in keywords: continue
            values = []
            while i < len(tokens) and tokens[i].upper() not in keywords:
                values.append(tokens[i]); i += 1
            fields[key] = values
        hashes = fields.get('SHA512', [])
        urls = [url for value in fields.get('URLS', []) for url in value.split(';') if value]
        if len(hashes) != 1 or not re.fullmatch(r'[0-9a-fA-F]{128}', hashes[0]):
            continue
        digest = hashes[0].lower()
        target = assets / digest
        if target.exists() or target.is_symlink():
            if not stat.S_ISREG(target.lstat().st_mode):
                raise SystemExit('vcpkg asset cache target is not a regular file')
            cached_hash = hashlib.sha512()
            with target.open('rb') as cached:
                while True:
                    chunk = cached.read(1024 * 1024)
                    if not chunk: break
                    cached_hash.update(chunk)
            if cached_hash.hexdigest() == digest:
                continue
        candidates = []
        for value in urls:
            if '$' in value: continue
            parsed = urllib.parse.urlparse(value)
            if parsed.scheme == 'https' and parsed.hostname and parsed.hostname.lower() in hosts:
                candidates.append(value)
        if not candidates:
            raise SystemExit('selected port declares a SHA512 asset without a literal URL on an approved host')
        last = 'no URL attempted'
        for url in candidates:
            for attempt in range(4):
                part = None
                try:
                    request = urllib.request.Request(url, headers={'User-Agent': 'CDAS-vcpkg-asset-fetch/1'})
                    with urllib.request.urlopen(request, timeout=120) as response:
                        fd, part = tempfile.mkstemp(prefix='.asset-', dir=str(assets))
                        h = hashlib.sha512()
                        with os.fdopen(fd, 'wb') as output:
                            while True:
                                chunk = response.read(1024 * 1024)
                                if not chunk: break
                                h.update(chunk); output.write(chunk)
                        if h.hexdigest() != digest:
                            raise RuntimeError('download SHA512 did not match the portfile')
                    os.replace(part, target); part = None
                    downloaded.add(digest)
                    last = ''
                    break
                except Exception as error:
                    last = str(error)
                    if attempt < 3: time.sleep(2 ** attempt)
                finally:
                    if part and os.path.exists(part): os.unlink(part)
            if not last: break
        if last:
            raise SystemExit('could not fetch a selected portfile asset: ' + last)
print('Supplemental vcpkg assets fetched and SHA512-verified: ' + str(len(downloaded)))
print('vcpkg --only-downloads exit code: ' + os.environ.get('VCPKG_DOWNLOAD_STATUS', 'unknown'))
PY
`;

export function planConan(files: readonly string[]): NativeFetchPlan | null {
  if (!files.some((f) => /^conanfile\.(txt|py)$/.test(f))) return null;
  const pinned = files.some((f) => f === "conan.lock");
  return {
    tool: "conan", pinned, hosts: [...REGISTRY_HOSTS, ...CONAN_HOSTS],
    approval: `Permission Required: to review this C++ project's tests CDAS needs to download its Conan packages from center2.conan.io, and the Conan tool itself from PyPI. These are fetched in an isolated step with no access to your source code, never while your code runs.${pinned ? " The project has a conan.lock, so exactly the locked versions are fetched." : " The project has no conan.lock, so the newest matching versions are fetched and CDAS records what it got."} Reply 'Approve' to allow the download. [Parameter: {"approveDownload": true}]`,
    note: pinned ? "Conan packages were fetched exactly as locked in conan.lock." : "Conan packages were fetched without a conan.lock, so they are the newest versions that match. They were not pinned. CDAS recorded the versions it got.",
  };
}

export function planVcpkg(files: readonly string[], manifestText: string | null): NativeFetchPlan | null {
  if (!files.includes("vcpkg.json")) return null;
  let pinned = false;
  try { pinned = typeof (JSON.parse(manifestText ?? "{}") as { "builtin-baseline"?: unknown })["builtin-baseline"] === "string"; } catch (e) { logSwallowed("native_fetch.plan_vcpkg_failed", e, {}, "INFO");  pinned = false; }
  return {
    tool: "vcpkg", pinned, hosts: [...VCPKG_HOSTS],
    approval: `Permission Required: to review this C++ project's tests CDAS needs to download the vcpkg tool from github.com and the source archives of the packages listed in vcpkg.json from their project sites (GitHub, GitLab, SourceForge, GNU). vcpkg checks every archive against the SHA512 recorded in its port file. This is fetched in an isolated step with no access to your source code, never while your code runs.${pinned ? " The project has a builtin-baseline, so the package versions are fixed." : " No package versions are specified, so vcpkg selects the latest supported versions in the fetched registry revision; CDAS records that revision and the verified asset hashes."} Reply 'Approve' to allow the download. [Parameter: {"approveDownload": true}]`,
    note: pinned ? "vcpkg packages were fetched at the project's builtin-baseline." : "No package versions were specified; vcpkg selected the latest supported versions in the fetched registry revision. CDAS recorded the registry revision and the fetched asset tree digest.",
  };
}

export interface NativeStaging {
  env: Record<string, string>;
  /** Offline steps to run (in the --network=none sandbox) before the review commands. */
  pre: Array<{ executable: string; args: string[]; text: string; purpose?: "prepare" | "install" }>;
}

/** Hash a vcpkg installed tree without following symlinks. Package installs
 * commonly contain library symlinks, so record their literal targets as data. */
export function nativeInstalledTreeDigest(root: string): { ok: true; sha256: string; files: number } | { ok: false; reason: string } {
  const entries: Array<{ path: string; kind: "file" | "symlink"; size?: number; executable?: boolean; sha256?: string; target?: string }> = [];
  let bytes = 0;
  const walk = (relative: string): string | null => {
    let names: string[];
    try { names = readdirSync(join(root, relative)).sort(); }
    catch (error) { logSwallowed("native_fetch.installed_tree_list_failed", error, { relative }, "WARN"); return `cannot list '${relative || "."}'`; }
    for (const name of names) {
      const path = relative ? `${relative}/${name}` : name;
      if (entries.length >= 250_000) return "installed package tree exceeds the hashing limit";
      let stat;
      try { stat = lstatSync(join(root, path)); }
      catch (error) { logSwallowed("native_fetch.installed_tree_stat_failed", error, { path }, "WARN"); return `cannot inspect '${path}'`; }
      if (stat.isSymbolicLink()) {
        let target: string;
        try { target = readlinkSync(join(root, path)); }
        catch (error) { logSwallowed("native_fetch.installed_tree_link_failed", error, { path }, "WARN"); return `cannot read link '${path}'`; }
        entries.push({ path, kind: "symlink", target });
      } else if (stat.isDirectory()) {
        const error = walk(path);
        if (error) return error;
      } else if (stat.isFile()) {
        bytes += stat.size;
        if (bytes > 20 * 1024 * 1024 * 1024) return "installed package tree exceeds the hashing limit";
        try { entries.push({ path, kind: "file", size: stat.size, executable: (stat.mode & 0o111) !== 0, sha256: fileSha256(join(root, path)) }); }
        catch (error) { logSwallowed("native_fetch.installed_tree_hash_failed", error, { path }, "WARN"); return `cannot hash '${path}'`; }
      } else return `'${path}' is not a regular file, directory, or symlink`;
    }
    return null;
  };
  let stat;
  try { stat = lstatSync(root); }
  catch (error) { logSwallowed("native_fetch.installed_tree_root_failed", error, {}, "WARN"); return { ok: false, reason: "installed package tree is unavailable" }; }
  if (stat.isSymbolicLink() || !stat.isDirectory()) return { ok: false, reason: "installed package tree root is not a plain directory" };
  const error = walk("");
  if (error) return { ok: false, reason: error };
  const sha256 = hashJson({ schema: "cdas.native_installed_tree.v1", entries });
  defaultLogger.event("native_fetch.installed_tree_hashed", { files: entries.length, bytes, sha256 }, "DEBUG");
  return { ok: true, sha256, files: entries.length };
}

const NATIVE_DIR = ".cdas-native";
const CONAN_ENTRY = "import sys; from conan.cli.cli import main; main(sys.argv[1:])";

export const VCPKG_WORKSPACE_ROOT = `/work/${NATIVE_DIR}/vcpkg`;
export function vcpkgCmakeIntegrationArgs(): string[] {
  return [
    `-DVCPKG_MANIFEST_DIR=${VCPKG_WORKSPACE_ROOT}`,
    `-DVCPKG_INSTALLED_DIR=${VCPKG_WORKSPACE_ROOT}/vcpkg_installed`,
    `-DCMAKE_TOOLCHAIN_FILE=${VCPKG_WORKSPACE_ROOT}/tool/scripts/buildsystems/vcpkg.cmake`,
  ];
}

/** Copies fetched packages into the workspace (mounted at /work) and returns the environment and offline steps that use them. */
export function stageNativePackages(workspaceDir: string, fetched: readonly NativeFetchResult[], conanfileText: string | null, conanfileName: string): NativeStaging {
  const out: NativeStaging = { env: {}, pre: [] };
  for (const f of fetched) {
    if (f.status !== "FETCHED" || !f.cache_dir) continue;
    if (f.tool === "conan") {
      const dest = join(workspaceDir, NATIVE_DIR, "conan");
      guardedCopyDir("native_fetch.copy_conan_py", join(f.cache_dir, "py"), join(dest, "py"));
      guardedCopyDir("native_fetch.copy_conan_result", join(f.cache_dir, "result"), join(dest, "result"));
      const gcc13 = existsSync(join(f.cache_dir, "result", "gcc13")) ? ["-s", "compiler.version=13"] : [];
      out.env.PYTHONPATH = `/work/${NATIVE_DIR}/conan/py`;
      out.env.CONAN_HOME = `/work/${NATIVE_DIR}/conan/home`;
      out.env.CMAKE_PREFIX_PATH = `/work/${NATIVE_DIR}/conan/gen`;
      out.env.CMAKE_BUILD_TYPE = "Release"; // the generated CMakeDeps files are for the Release profile and refuse an unset build type
      if (/CMakeToolchain/.test(conanfileText ?? "")) out.env.CMAKE_TOOLCHAIN_FILE = `/work/${NATIVE_DIR}/conan/gen/conan_toolchain.cmake`;
      const conan = (args: string[]) => ({ executable: "python3", args: ["-c", CONAN_ENTRY, ...args], text: `conan ${args.join(" ")}` });
      out.pre.push(conan(["profile", "detect", "--force"]),
        conan(["cache", "restore", `/work/${NATIVE_DIR}/conan/result/conan-cache.tgz`]),
        { ...conan(["install", `/work/${conanfileName}`, "--build=never", "--no-remote", `--output-folder=/work/${NATIVE_DIR}/conan/gen`, ...gcc13]), purpose: "install" });
    } else {
      const dest = join(workspaceDir, NATIVE_DIR, "vcpkg");
      guardedCopyDir("native_fetch.copy_vcpkg_tool", join(f.cache_dir, "vcpkg-tool"), join(dest, "tool"), { filter: (p) => !/[\\/]\.git([\\/]|$)/.test(p) });
      guardedCopyDir("native_fetch.copy_vcpkg_assets", join(f.cache_dir, "assets"), join(dest, "assets"));
      out.env.VCPKG_ROOT = `${VCPKG_WORKSPACE_ROOT}/tool`;
      out.env.VCPKG_DISABLE_METRICS = "1";
      out.env.VCPKG_BINARY_SOURCES = "clear";
      out.env.X_VCPKG_ASSET_SOURCES = `x-azurl,file://${VCPKG_WORKSPACE_ROOT}/assets,,read;x-block-origin`;
      out.env.CMAKE_TOOLCHAIN_FILE = `${VCPKG_WORKSPACE_ROOT}/tool/scripts/buildsystems/vcpkg.cmake`;
      const executable = `${VCPKG_WORKSPACE_ROOT}/tool/vcpkg`;
      const run = (args: string[], text: string) => ({ executable: "cmake", args: ["-E", "env", "--", executable, ...args], text, purpose: "install" as const });
      defaultLogger.event("native_fetch.vcpkg_install_planned", { manifest: "vcpkg.json", operation: "install latest supported versions from verified local assets; network disabled in worker" }, "DEBUG");
      out.pre.push(run(["install", `--x-manifest-root=/work/${NATIVE_DIR}/vcpkg`, "--disable-metrics", "--binarysource=clear"], "Install latest supported vcpkg manifest dependencies from the verified local asset cache"),
        run(["list"], "Record installed vcpkg package names, versions, and triplets"));
    }
  }
  return out;
}

/** Runs one native fetch. `manifests` are the exact project files (name to text), `cacheDir` is where the result is kept. */
export async function runNativeFetch(cli: DockerCli, plan: NativeFetchPlan, o: { scratchDir: string; manifests: Record<string, string>; cacheDir: string; recipeHash: string; signal?: AbortSignal; timeoutMs?: number }): Promise<FaucetOutcome<NativeFetchResult>> {
  const result = await withFaucet<NativeFetchResult>(cli, { scratchDir: o.scratchDir, manifests: o.manifests, hosts: plan.hosts, requireEnforcement: true, ...(o.signal ? { signal: o.signal } : {}), ...(o.timeoutMs !== undefined ? { timeoutMs: o.timeoutMs } : {}) }, async (s) => {
    const fail = (reasons: string[]): NativeFetchResult => ({ tool: plan.tool, status: "FAILED", pinned: plan.pinned, cache_dir: null, tree_sha256: null, provider_revision: null, note: "", reasons });
    rmSync(o.cacheDir, { recursive: true, force: true });
    const r = await s.runTool({ image: cppToolImage(o.recipeHash), outDir: o.cacheDir, script: plan.tool === "conan" ? CONAN_SCRIPT : VCPKG_SCRIPT });
    if (r.code !== 0) {
      const tail = (value: string): string => value.split(/[\r\n]+/).map((line) => line.trim()).filter(Boolean).slice(-6).join(" | ").slice(0, 1200);
      return fail([`${plan.tool} fetch command exited ${r.code ?? "without an exit code"}; stderr tail: ${tail(r.stderr) || "(empty)"}; stdout tail: ${tail(r.stdout) || "(empty)"}`]);
    }
    const marker = join(o.cacheDir, plan.tool === "conan" ? "result" : "assets");
    if (!existsSync(marker)) return fail([`the ${plan.tool} fetch finished but produced no cache`]);
    const d = treeDigest(marker);
    if (!d.ok) return fail([d.reason]);
    const providerRevision = plan.tool === "vcpkg" ? readFileSync(join(o.cacheDir, "vcpkg-revision.txt"), "utf8").trim() : null;
    if (plan.tool === "vcpkg" && !/^[0-9a-f]{40}$/i.test(providerRevision ?? "")) return fail(["vcpkg checkout did not produce a valid registry revision identity"]);
    defaultLogger.event("native_fetch.completed", { tool: plan.tool, provider_revision: providerRevision, asset_tree_sha256: d.sha256, version_constraint: plan.pinned ? "manifest baseline" : "latest supported in fetched provider revision" }, "DEBUG");
    return { tool: plan.tool, status: "FETCHED", pinned: plan.pinned, cache_dir: o.cacheDir, tree_sha256: d.sha256, provider_revision: providerRevision, note: plan.note, reasons: [] };
  });
  if (o.signal?.aborted) {
    throw new Error(result.removal_verified
      ? `The caller cancelled the ${plan.tool} dependency fetch; its Docker fetch containers and network were removed.`
      : `The caller cancelled the ${plan.tool} dependency fetch, but CDAS could not verify removal of its Docker fetch resources.`);
  }
  return result;
}
