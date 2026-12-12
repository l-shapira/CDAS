import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { Readable } from "node:stream";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { sha256Hex } from "@cdas/core";
import {
  BUILD_BACKENDS, BUILD_BACKEND_SET_PATH, DEFAULT_SANDBOX, PYTHON_IMAGES, acquireArtifacts, buildBackendPlan, buildSdists, checkUrl, discoverDocker, probeSandbox, resolveEnvironment, resolvePythonRuntime, runInSandbox,
  treeDigest, type Acquisition, type LockPlan, type LockedPackage, type Transport,
} from "../src/index.js";

const SCRATCH = testTempPath(import.meta.url, "runner-tests\\python-supply");
mkdirSync(SCRATCH, { recursive: true });
const IMG = PYTHON_IMAGES.find((p) => p.minor === "3.12")!;
const files = (m: Record<string, string>) => (p: string) => (p in m ? Buffer.from(m[p]!) : null);

describe("fix 1: choose an available image runtime and report pin differences", () => {
  it("a user-approved image is used when it differs from a repository pin, with the pin difference recorded", () => {
    const img313 = PYTHON_IMAGES.find((p) => p.minor === "3.13")!;
    const r = resolvePythonRuntime(files({ ".python-version": "3.12.4\n" }), { runtime: img313.python });
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(img313.python);
    expect(r.decided_by).toBe("approval");
    expect(r.overrides).toEqual([]);
    expect(r.reasons).toEqual([`NOTE: .python-version declares Python 3.12.4; using the user-approved available image runtime ${img313.python}.`]);
  });

  it("legacy override_pins does not change the selected available image or create a separate override record", () => {
    const img313 = PYTHON_IMAGES.find((p) => p.minor === "3.13")!;
    const r = resolvePythonRuntime(files({ ".python-version": "3.12.4\n" }), { runtime: img313.python, override_pins: ["3.12.4"] });
    expect(r.status).toBe("RESOLVED");
    expect(r.decided_by).toBe("approval");
    expect(r.image).toBe(img313.image);
    expect(r.overrides).toEqual([]);
    expect(r.reasons).toEqual([`NOTE: .python-version declares Python 3.12.4; using the user-approved available image runtime ${img313.python}.`]);
  });

  it("an approval consistent with the pin needs no authorization and records no override", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.12\n" }), { runtime: "3.12.15" });
    expect(r.status).toBe("RESOLVED");
    expect(r.overrides).toEqual([]);
  });

  it("different pins are reported while the user-approved available image remains the selection", () => {
    const read = files({ ".python-version": "3.11\n", "runtime.txt": "python-3.11.2" });
    const one = resolvePythonRuntime(read, { runtime: "3.13.16", override_pins: ["3.11"] });
    expect(one.status).toBe("RESOLVED");
    expect(one.python).toBe("3.13.16");
    expect(one.reasons).toHaveLength(2);
    const both = resolvePythonRuntime(read, { runtime: "3.13.16", override_pins: ["3.11", "python-3.11.2"] });
    expect(both.status).toBe("RESOLVED");
    expect(both.python).toBe("3.13.16");
    expect(both.overrides).toEqual([]);
  });

  it("an unused legacy override_pins value does not affect a matching approved runtime", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.12\n" }), { runtime: "3.12.15", override_pins: ["3.10"] });
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe("3.12.15");
    expect(r.reasons).toEqual([]);
  });

  it("an unusable pin is reported and the closest available runtime is still selected", () => {
    const read = files({ ".python-version": "pypy3.10\n" });
    const automatic = resolvePythonRuntime(read);
    expect(automatic.status).toBe("RESOLVED");
    expect(automatic.decided_by).toBe("default");
    expect(automatic.reasons.join("\n")).toContain("A runtime declaration or constraint could not be resolved exactly");
    const approved = resolvePythonRuntime(read, { runtime: "3.12.15" });
    expect(approved.status).toBe("RESOLVED");
    expect(approved.python).toBe("3.12.15");
  });

  it("with no pin at all the approval decides and nothing is overridden", () => {
    const r = resolvePythonRuntime(files({}), { runtime: "3.14.8" });
    expect(r.status).toBe("RESOLVED");
    expect(r.overrides).toEqual([]);
  });

  it("a pin to an older patch uses the approved patch release with a notice", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.12.4\n" }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(IMG.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual([`Python 3.12.4 was declared; CDAS selected the closest available image runtime, Python ${IMG.python}.`]);
  });

  it("an authorization never lets an approval violate requires-python", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.12.4\n", "pyproject.toml": "[project]\nrequires-python = \">=3.13\"\n" }),
      { runtime: "3.12.15", override_pins: ["3.12.4"] });
    expect(r.status).toBe("NEEDS_SPECIFICATION");
  });
});

describe("Stage 10.4: Python version rules (rules 1 to 9, fixture shape, approval path)", () => {
  const img312 = PYTHON_IMAGES.find((p) => p.minor === "3.12")!;
  const oldest = PYTHON_IMAGES[0]!;
  const newest = PYTHON_IMAGES[PYTHON_IMAGES.length - 1]!;

  it("rule 1: pin names '3.X' (no patch) selects approved minor image with no notice", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.12" }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(img312.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual([]);
  });

  it("rule 2: pin '3.X.Y' equals approved patch selects image with no notice", () => {
    const r = resolvePythonRuntime(files({ ".python-version": img312.python }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(img312.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual([]);
  });

  it("rule 3: pin '3.X.Y' on approved minor with older patch uses approved patch with notice", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.12.4" }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(img312.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual([`Python 3.12.4 was declared; CDAS selected the closest available image runtime, Python ${img312.python}.`]);
  });

  it("rule 4: pin '3.X.Y' on approved minor with newer patch uses approved patch with notice", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.12.99" }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(img312.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual([`Python 3.12.99 was declared; CDAS selected the closest available image runtime, Python ${img312.python}.`]);
  });

  it("rule 5: pin on minor older than 3.11 uses 3.11 image with notice (3.9.18)", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.9.18" }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(oldest.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual([`Python 3.9.18 was declared; CDAS selected the closest available image runtime, Python ${oldest.python}.`]);
  });

  it("rule 5: pin on minor older than 3.11 uses 3.11 image with notice (3.10)", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.10" }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(oldest.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual([`Python 3.10 was declared; CDAS selected the closest available image runtime, Python ${oldest.python}.`]);
  });

  it("rule 6: a pin newer than the latest image selects the closest available runtime (3.15.0)", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.15.0" }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(newest.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual([`Python 3.15.0 was declared; CDAS selected the closest available image runtime, Python ${newest.python}.`]);
  });

  it("rule 7: no pin and no constraint selects latest approved runtime (default)", () => {
    const r = resolvePythonRuntime(files({}));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(newest.python);
    expect(r.decided_by).toBe("default");
    expect(r.reasons).toEqual([`version_not_specified: no exact Python version is pinned (.python-version or runtime.txt); selected latest compatible approved pinned runtime ${newest.python}`]);
  });

  it("rule 7: no pin and requires-python '>=3.10' selects latest compatible approved runtime (constraint)", () => {
    const r = resolvePythonRuntime(files({ "pyproject.toml": '[project]\nrequires-python = ">=3.10"\n' }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(newest.python);
    expect(r.decided_by).toBe("constraint");
    expect(r.reasons).toEqual([`version_not_specified: no exact Python version is pinned (.python-version or runtime.txt); selected latest compatible approved pinned runtime ${newest.python}`]);
  });

  it("rule 7: no pin and requires-python '>=3.20' falls back to newest approved runtime with notice (default)", () => {
    const r = resolvePythonRuntime(files({ "pyproject.toml": '[project]\nrequires-python = ">=3.20"\n' }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(newest.python);
    expect(r.decided_by).toBe("default");
    expect(r.reasons).toEqual([`The project declares requires-python '>=3.20', which the approved version ${newest.python} does not satisfy; results may differ from the intended runtime.`]);
  });

  it("rule 8: pin 3.12.4 with requires-python '>=3.13' keeps mapped version with notice", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.12.4", "pyproject.toml": '[project]\nrequires-python = ">=3.13"\n' }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(img312.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual([
      `Python 3.12.4 was declared; CDAS selected the closest available image runtime, Python ${img312.python}.`,
      `The project declares requires-python '>=3.13', which the approved version ${img312.python} does not satisfy; results may differ from the intended runtime.`,
    ]);
  });

  it("rule 9: conflicting pins are reported and the first pin maps to its closest available image", () => {
    const r = resolvePythonRuntime(files({ ".python-version": "3.12", "runtime.txt": "python-3.13" }));
    expect(r.status).toBe("RESOLVED");
    expect(r.python).toBe(img312.python);
    expect(r.decided_by).toBe("pin");
    expect(r.reasons).toEqual(["Runtime declarations differ; using the closest available image for 3.12 and recording the mismatch."]);
  });

  it("step 5b: python-vuln fixture shape resolves to 3.12 image, python-abi cp312, notice present, runtime component blocks nothing", () => {
    const discoveryResult = {
      schema: "cdas.env_discovery.v1" as const,
      units: [{
        id: "python:pyproject.toml",
        dir: "",
        ecosystem: "python" as const,
        manifest: "pyproject.toml",
        declarations: [{
          kind: "python.manifest",
          path: "pyproject.toml",
          line: null,
          value: "pyproject.toml",
          conditional: false,
          unresolved: null,
          sha256: "0".repeat(64),
        }],
        limitations: [],
      }],
    };
    const repoFiles: Record<string, string> = {
      ".python-version": "3.12.4\n",
      "pyproject.toml": '[project]\nname = "demo"\nrequires-python = ">=3.10"\n',
    };
    const resolved = resolveEnvironment(discoveryResult, (p) => repoFiles[p] ?? null);
    const u = resolved.units[0]!;
    const pyComp = u.components.find((x) => x.name === "python")!;
    const abiComp = u.components.find((x) => x.name === "python-abi")!;
    const implComp = u.components.find((x) => x.name === "python-implementation")!;
    expect(pyComp).toMatchObject({ status: "RESOLVED", version: img312.python, decided_by: "pin" });
    expect(pyComp.reasons).toContain(`Python 3.12.4 was declared; CDAS selected the closest available image runtime, Python ${img312.python}.`);
    expect(abiComp).toMatchObject({ status: "RESOLVED", version: "cp312", decided_by: "pin" });
    expect(implComp).toMatchObject({ status: "RESOLVED", version: "CPython", decided_by: "pin" });
    expect(pyComp.status).toBe("RESOLVED");
    expect(u.status).toBe("RESOLVED");
  });

  it("step 5c: the user-approved available runtime is used when it differs from the closest pin mapping", () => {
    const match = resolvePythonRuntime(files({ ".python-version": "3.12.4" }), { runtime: img312.python });
    expect(match.status).toBe("RESOLVED");
    expect(match.python).toBe(img312.python);
    expect(match.decided_by).toBe("approval");
    expect(match.overrides).toEqual([]);

    const img313 = PYTHON_IMAGES.find((p) => p.minor === "3.13")!;
    const diff = resolvePythonRuntime(files({ ".python-version": "3.12.4" }), { runtime: img313.python });
    expect(diff.status).toBe("RESOLVED");
    expect(diff.python).toBe(img313.python);
    expect(diff.decided_by).toBe("approval");
    expect(diff.overrides).toEqual([]);
    expect(diff.reasons).toEqual([`NOTE: .python-version declares Python 3.12.4; using the user-approved available image runtime ${img313.python}.`]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------------
// fix 2: downloads

type Route = { status: number; location?: string; body?: Buffer };
function fakeNet(routes: Record<string, Route>): { transport: Transport; calls: string[] } {
  const calls: string[] = [];
  const transport: Transport = (url) => {
    calls.push(url.href);
    const r = routes[url.href];
    if (r === undefined) return Promise.resolve({ status: 404, location: null, body: Readable.from([]) });
    return Promise.resolve({ status: r.status, location: r.location ?? null, body: Readable.from(r.body ? [r.body] : []) });
  };
  return { transport, calls };
}
const WHEEL = Buffer.from("not really a zip, but bytes are bytes");
const WHEEL_SHA = sha256Hex(WHEEL);
const WHEEL_NAME = "demo_pkg-1.0.0-py3-none-any.whl";
const FILES = "https://files.pythonhosted.org/packages/aa/bb/";
const plan = (pkgs: LockedPackage[]): LockPlan => ({ format: "pylock", path: "pylock.toml", sha256: "0".repeat(64), groups: [], packages: pkgs, notes: [] });
const locked = (url: string | null, sha = WHEEL_SHA, filename: string | null = WHEEL_NAME): LockedPackage =>
  ({ name: "demo-pkg", version: "1.0.0", files: [{ filename, url, sha256: sha }] });
const cache = () => mkdtempSync(join(SCRATCH, "cache-"));

describe("fix 2: every artifact hash is verified and every redirect is checked against the allowlist", () => {
  it("downloads over an allowlisted URL, verifies the hash, and stores it only in a run-scoped directory", async () => {
    const net = fakeNet({ [FILES + WHEEL_NAME]: { status: 200, body: WHEEL } });
    const c = cache();
    const a = await acquireArtifacts(plan([locked(FILES + WHEEL_NAME)]), IMG, { cacheRoot: c, networkApproved: true, transport: net.transport });
    expect(a.status).toBe("ACQUIRED");
    expect(a.artifacts).toHaveLength(1);
    expect(a.artifacts[0]).toMatchObject({ sha256: WHEEL_SHA, filename: WHEEL_NAME, from_cache: false, url_chain: [FILES + WHEEL_NAME], kind: "wheel" });
    expect(a.artifacts[0]!.path).toContain(join(c, "python-acquisition"));
    const runDir = dirname(dirname(a.artifacts[0]!.path));
    expect(readdirSync(runDir)).toContain(WHEEL_SHA);
  });

  it("a hash mismatch fails the acquisition and discards the bytes", async () => {
    const net = fakeNet({ [FILES + WHEEL_NAME]: { status: 200, body: Buffer.from("tampered") } });
    const c = cache();
    const a = await acquireArtifacts(plan([locked(FILES + WHEEL_NAME)]), IMG, { cacheRoot: c, networkApproved: true, transport: net.transport });
    expect(a.status).toBe("INCONCLUSIVE");
    expect(a.artifacts).toEqual([]);
    expect(a.reasons.join("\n")).toMatch(/^HASH_MISMATCH: demo-pkg 1\.0\.0: .* hashes to [0-9a-f]{64}( after two downloads)?, but pylock\.toml locks/m);
    expect(readdirSync(join(c, "python-acquisition"))).toEqual([]);
  });

  it("never reuses a prior artifact, even when its bytes match the lock", async () => {
    const net = fakeNet({ [FILES + WHEEL_NAME]: { status: 200, body: WHEEL } });
    const c = cache();
    const p = plan([locked(FILES + WHEEL_NAME)]);
    expect((await acquireArtifacts(p, IMG, { cacheRoot: c, networkApproved: true, transport: net.transport })).status).toBe("ACQUIRED");
    const again = await acquireArtifacts(p, IMG, { cacheRoot: c, networkApproved: false, transport: net.transport });
    expect(again.status).toBe("NOT_PERFORMED");
    expect(again.artifacts).toEqual([]);
    expect(again.needs_network.join(" ")).toMatch(/must be downloaded/);
    expect(net.calls).toHaveLength(1);
  });

  it("follows a redirect only to an allowlisted host and records the whole chain", async () => {
    const final = "https://files.pythonhosted.org/packages/cc/" + WHEEL_NAME;
    const net = fakeNet({ [FILES + WHEEL_NAME]: { status: 302, location: "/packages/cc/" + WHEEL_NAME }, [final]: { status: 200, body: WHEEL } });
    const a = await acquireArtifacts(plan([locked(FILES + WHEEL_NAME)]), IMG, { cacheRoot: cache(), networkApproved: true, transport: net.transport });
    expect(a.status).toBe("ACQUIRED");
    expect(a.artifacts[0]!.url_chain).toEqual([FILES + WHEEL_NAME, final]);
  });

  const refusedRedirect = async (location: string): Promise<{ a: Acquisition; calls: string[] }> => {
    const net = fakeNet({ [FILES + WHEEL_NAME]: { status: 301, location }, [location]: { status: 200, body: WHEEL } });
    const a = await acquireArtifacts(plan([locked(FILES + WHEEL_NAME)]), IMG, { cacheRoot: cache(), networkApproved: true, transport: net.transport });
    return { a, calls: net.calls };
  };

  it.each([
    ["an off-allowlist host", "https://evil.example/" + WHEEL_NAME, /host 'evil\.example' is not on the allowlist/],
    ["a lookalike subdomain", "https://files.pythonhosted.org.evil.example/x.whl", /is not on the allowlist/],
    ["plain HTTP on the allowed host", "http://files.pythonhosted.org/x.whl", /is not HTTPS/],
    ["a non-default port", "https://files.pythonhosted.org:8443/x.whl", /non-default port/],
    ["embedded credentials", "https://user:pw@files.pythonhosted.org/x.whl", /carries credentials/],
    ["the index host (artifact requests may only reach artifact hosts)", "https://pypi.org/x.whl", /host 'pypi\.org' is not on the allowlist/],
  ])("refuses a redirect to %s without requesting it", async (_label, location, why) => {
    const { a, calls } = await refusedRedirect(location);
    expect(a.status).toBe("INCONCLUSIVE");
    expect(a.reasons.join("\n")).toMatch(/redirect from https:\/\/files\.pythonhosted\.org\/packages\/aa\/bb\/demo_pkg-1\.0\.0-py3-none-any\.whl refused/);
    expect(a.reasons.join("\n")).toMatch(why);
    expect(calls).toEqual([FILES + WHEEL_NAME]);
  });

  it("refuses redirect loops and chains longer than the hop limit", async () => {
    const loop = fakeNet({ [FILES + "a"]: { status: 302, location: FILES + "b" }, [FILES + "b"]: { status: 302, location: FILES + "a" } });
    const l = await acquireArtifacts(plan([locked(FILES + "a")]), IMG, { cacheRoot: cache(), networkApproved: true, transport: loop.transport });
    expect(l.reasons.join("\n")).toMatch(/redirect loop/);
    const routes: Record<string, Route> = {};
    for (let i = 0; i < 7; i++) routes[`${FILES}h${i}`] = { status: 307, location: `${FILES}h${i + 1}` };
    const long = fakeNet(routes);
    const r = await acquireArtifacts(plan([locked(FILES + "h0")]), IMG, { cacheRoot: cache(), networkApproved: true, transport: long.transport });
    expect(r.reasons.join("\n")).toMatch(/more than 5 redirects/);
    expect(long.calls).toHaveLength(6);
  });

  it("refuses a locked URL on a host that is not allowlisted, before any request", async () => {
    const net = fakeNet({});
    const a = await acquireArtifacts(plan([locked("https://mirror.example/" + WHEEL_NAME)]), IMG, { cacheRoot: cache(), networkApproved: true, transport: net.transport });
    expect(a.status).toBe("INCONCLUSIVE");
    expect(a.reasons.join("\n")).toMatch(/host 'mirror\.example' is not on the allowlist/);
    expect(net.calls).toEqual([]);
  });

  it("without network_acquire approval nothing is requested and each package is named", async () => {
    const net = fakeNet({ [FILES + WHEEL_NAME]: { status: 200, body: WHEEL } });
    const a = await acquireArtifacts(plan([locked(FILES + WHEEL_NAME)]), IMG, { cacheRoot: cache(), networkApproved: false, transport: net.transport });
    expect(a.status).toBe("NOT_PERFORMED");
    expect(net.calls).toEqual([]);
    expect(a.needs_network).toEqual([`demo-pkg 1.0.0: ${WHEEL_NAME} must be downloaded from files.pythonhosted.org`]);
  });

  it("hash-only lockfiles use the index only for names and locations: unlocked index entries are never chosen", async () => {
    const better = "demo_pkg-1.0.0-cp312-cp312-manylinux_2_17_x86_64.whl";
    const index = { urls: [
      { filename: better, url: FILES + better, digests: { sha256: "1".repeat(64) } },
      { filename: WHEEL_NAME, url: FILES + WHEEL_NAME, digests: { sha256: WHEEL_SHA } },
    ] };
    const net = fakeNet({ "https://pypi.org/pypi/demo-pkg/1.0.0/json": { status: 200, body: Buffer.from(JSON.stringify(index)) }, [FILES + WHEEL_NAME]: { status: 200, body: WHEEL } });
    const a = await acquireArtifacts(plan([locked(null, WHEEL_SHA, null)]), IMG, { cacheRoot: cache(), networkApproved: true, transport: net.transport });
    expect(a.status).toBe("ACQUIRED");
    expect(a.artifacts[0]!.filename).toBe(WHEEL_NAME);
    expect(net.calls).toEqual(["https://pypi.org/pypi/demo-pkg/1.0.0/json", FILES + WHEEL_NAME]);
  });

  it("an index response that redirects off the index allowlist is refused", async () => {
    const net = fakeNet({ "https://pypi.org/pypi/demo-pkg/1.0.0/json": { status: 302, location: "https://files.pythonhosted.org/fake.json" } });
    const a = await acquireArtifacts(plan([locked(null, WHEEL_SHA, null)]), IMG, { cacheRoot: cache(), networkApproved: true, transport: net.transport });
    expect(a.status).toBe("INCONCLUSIVE");
    expect(a.reasons.join("\n")).toMatch(/index lookup failed: redirect from https:\/\/pypi\.org\/pypi\/demo-pkg\/1\.0\.0\/json refused: host 'files\.pythonhosted\.org' is not on the allowlist/);
  });

  it("checkUrl normalizes host case but nothing else", () => {
    expect(checkUrl("https://FILES.PythonHosted.org/x", undefined, ["files.pythonhosted.org"]).ok).toBe(true);
    expect(checkUrl("https://files.pythonhosted.org:443/x", undefined, ["files.pythonhosted.org"]).ok).toBe(true);
    expect(checkUrl("ftp://files.pythonhosted.org/x", undefined, ["files.pythonhosted.org"]).ok).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------------------
// fix 3: offline, isolated sdist builds (real Docker, explicitly skipped when the builder image is unavailable)

/** Minimal ustar writer: an sdist is a gzipped tar. */
function tarGz(entries: Record<string, string>): Buffer {
  const blocks: Buffer[] = [];
  for (const [name, content] of Object.entries(entries)) {
    const body = Buffer.from(content);
    const h = Buffer.alloc(512);
    h.write(name, 0, 100);
    h.write("0000644\0", 100); h.write("0000000\0", 108); h.write("0000000\0", 116);
    h.write(body.length.toString(8).padStart(11, "0") + "\0", 124);
    h.write("00000000000\0", 136);
    h.write("        ", 148);
    h.write("0", 156);
    h.write("ustar\0", 257); h.write("00", 263);
    let sum = 0; for (const b of h) sum += b;
    h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
    blocks.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

/** In-tree PEP 517 backend: needs no build requirements, and FAILS the build if it can reach the network or write its inputs. */
const BACKEND = `import base64, hashlib, os, socket, zipfile
def _probe():
    try:
        socket.create_connection(('1.1.1.1', 53), timeout=2).close()
        raise RuntimeError('NETWORK REACHABLE DURING BUILD')
    except OSError:
        pass
    try:
        open('/opt/cdas-build/planted', 'w').close()
        raise RuntimeError('BUILD INPUTS ARE WRITABLE')
    except OSError:
        pass
def get_requires_for_build_wheel(config_settings=None):
    return []
def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    _probe()
    name = 'demo_pkg-1.0.0-py3-none-any.whl'
    files = {'demo_pkg/__init__.py': b'VALUE = 42\\n',
             'demo_pkg-1.0.0.dist-info/METADATA': b'Metadata-Version: 2.1\\nName: demo-pkg\\nVersion: 1.0.0\\n',
             'demo_pkg-1.0.0.dist-info/WHEEL': b'Wheel-Version: 1.0\\nGenerator: cdas-test\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n'}
    rec = ''.join('%s,sha256=%s,%d\\n' % (p, base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b'=').decode(), len(b)) for p, b in files.items())
    rec += 'demo_pkg-1.0.0.dist-info/RECORD,,\\n'
    with zipfile.ZipFile(os.path.join(wheel_directory, name), 'w') as z:
        for p, b in files.items():
            z.writestr(zipfile.ZipInfo(p, (1980, 1, 1, 0, 0, 0)), b)
        z.writestr(zipfile.ZipInfo('demo_pkg-1.0.0.dist-info/RECORD', (1980, 1, 1, 0, 0, 0)), rec)
    return name
`;
const PYPROJECT = (requires: string) => `[build-system]\nrequires = [${requires}]\nbuild-backend = "backend"\nbackend-path = ["_build"]\n\n[project]\nname = "demo-pkg"\nversion = "1.0.0"\n`;

function sdistAcq(c: string, requires: string): Acquisition {
  const bytes = tarGz({ "demo_pkg-1.0.0/pyproject.toml": PYPROJECT(requires), "demo_pkg-1.0.0/_build/backend.py": BACKEND,
    "demo_pkg-1.0.0/PKG-INFO": "Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.0.0\n" });
  const sha = sha256Hex(bytes);
  const dir = join(c, "python-artifacts", sha);
  mkdirSync(dir, { recursive: true });
  const filename = "demo_pkg-1.0.0.tar.gz";
  writeFileSync(join(dir, filename), bytes);
  return {
    schema: "cdas.python_acquisition.v1", status: "ACQUIRED", lockfile: { path: "pylock.toml", sha256: "0".repeat(64), format: "pylock" }, python: IMG.python,
    artifacts: [{ name: "demo-pkg", version: "1.0.0", kind: "sdist", tag: null, filename, sha256: sha, path: join(dir, filename), size: bytes.length, from_cache: false, url_chain: [] }],
    needs_network: [], allowlist: { artifact_hosts: [], index_hosts: [] }, reasons: [],
  };
}

/** An acquired CDAS build-backend set with no wheels: the demo sdist builds with its in-tree backend, so nothing else is offered. */
const NO_BACKENDS: Acquisition = {
  schema: "cdas.python_acquisition.v1", status: "ACQUIRED", lockfile: { path: BUILD_BACKEND_SET_PATH, sha256: "1".repeat(64), format: "pylock" }, python: IMG.python,
  artifacts: [], needs_network: [], allowlist: { artifact_hosts: [], index_hosts: [] }, reasons: [],
};

describe("fix 3: the CDAS build-backend set is required for sdist builds and never overrides the lockfile", () => {
  const plan = (names: string[]): LockPlan => ({ format: "pylock", path: "pylock.toml", sha256: "0".repeat(64), groups: [],
    packages: names.map((n): LockedPackage => ({ name: n, version: "1.0.0", files: [] })), notes: [] });

  it("buildBackendPlan offers every pinned backend, each with exactly one hash-pinned PyPI wheel", () => {
    const p = buildBackendPlan(plan([]));
    expect(p.path).toBe(BUILD_BACKEND_SET_PATH);
    expect(p.packages.map((x) => x.name)).toEqual(BUILD_BACKENDS.map((x) => x.name));
    for (const pkg of p.packages) {
      expect(pkg.files).toHaveLength(1);
      expect(pkg.files[0]!.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(pkg.files[0]!.url).toMatch(/^https:\/\/files\.pythonhosted\.org\/packages\/.+-py3-none-any\.whl$/);
    }
    expect(p.notes).toEqual([]);
    expect(p.sha256).toBe(buildBackendPlan(plan(["requests"])).sha256);
  });

  it("buildBackendPlan drops every backend the repository lockfile locks (by normalized name) and says so", () => {
    const p = buildBackendPlan(plan(["setuptools", "flit-core", "requests"]));
    const names = p.packages.map((x) => x.name);
    expect(names).not.toContain("setuptools");
    expect(names).not.toContain("flit-core");
    expect(names).toContain("hatchling");
    expect(p.notes).toEqual([
      "setuptools: the version locked by pylock.toml is used for builds instead of the CDAS-pinned one",
      "flit-core: the version locked by pylock.toml is used for builds instead of the CDAS-pinned one",
    ]);
  });

  it("an sdist is never built without the acquired CDAS build-backend set", async () => {
    const c = cache();
    const acq = sdistAcq(c, "");
    const none = await buildSdists(acq, IMG, { cacheRoot: c });
    expect(none.status).toBe("INCONCLUSIVE");
    expect(none.reasons).toEqual(["1 sdist(s) need building but the CDAS build-backend set was not acquired"]);
    const wrong = await buildSdists(acq, IMG, { cacheRoot: c }, { ...NO_BACKENDS, lockfile: { ...NO_BACKENDS.lockfile, path: "pylock.toml" } });
    expect(wrong.status).toBe("INCONCLUSIVE");
    const partial = await buildSdists(acq, IMG, { cacheRoot: c }, { ...NO_BACKENDS, status: "NOT_PERFORMED", needs_network: ["setuptools: not cached"] });
    expect(partial.status).toBe("INCONCLUSIVE");
    expect(partial.reasons).toEqual(["the CDAS build-backend set is NOT_PERFORMED: setuptools: not cached"]);
    expect([none, wrong, partial].every((b) => b.builds.length === 0 && b.wheels.length === 0)).toBe(true);
  });
});

const cli = discoverDocker();
const builderProbe = await probeSandbox({ ...DEFAULT_SANDBOX, memory_mb: 2048, cpus: 2, pids: 512, tmpfs_mb: 256, image: IMG.builder }, cli);
const runtimeProbe = await probeSandbox({ ...DEFAULT_SANDBOX, image: IMG.image }, cli);
const builderIt = it.skipIf(!builderProbe.available);
const runtimeIt = it.skipIf(!runtimeProbe.available);
if (!builderProbe.available) console.warn(`PYTHON BUILDER TESTS SKIPPED: ${builderProbe.reasons.join("; ")}`);
if (!runtimeProbe.available) console.warn(`PYTHON RUNTIME SANDBOX TESTS SKIPPED: ${runtimeProbe.reasons.join("; ")}`);

describe("fix 3: sdist builds are offline, isolated and fully recorded", () => {
  builderIt("builds a locked sdist in the builder image with no network and read-only inputs, recording source, builder and output hashes", async () => {
    const c = cache();
    const acq = sdistAcq(c, "");
    const b = await buildSdists(acq, IMG, { cacheRoot: c, cli }, NO_BACKENDS);
    expect(b.reasons).toEqual([]);
    expect(b.status).toBe("BUILT");
    const rec = b.builds[0]!;
    expect(rec.outcome).toBe("BUILT");
    expect(rec.source).toEqual({ filename: "demo_pkg-1.0.0.tar.gz", sha256: acq.artifacts[0]!.sha256 });
    expect(rec.builder.image).toBe(IMG.builder);
    expect(rec.builder.python).toBe(IMG.python);
    expect(rec.builder.pip).toMatch(/^\d+\.\d+/);
    expect(rec.builder.compiler).toMatch(/gcc/i);
    expect(rec.network).toBe("none");
    expect(rec.argv).toContain("--no-index");
    expect(rec.inputs.files).toEqual([{ filename: "demo_pkg-1.0.0.tar.gz", sha256: acq.artifacts[0]!.sha256, origin: "sdist" }]);
    expect(rec.inputs.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(rec.output).toMatchObject({ filename: "demo_pkg-1.0.0-py3-none-any.whl", tag: "py3-none-any" });
    expect(rec.output!.sha256).toMatch(/^[0-9a-f]{64}$/);
    const built = b.wheels.find((w) => w.filename === rec.output!.filename)!;
    expect(built.sha256).toBe(rec.output!.sha256);
    const stored = treeDigest(join(c, "python-built", rec.output!.sha256));
    expect(stored.ok && stored.files[0]!.sha256).toBe(rec.output!.sha256);
  }, 300_000);

  builderIt("a build requirement that is not a verified input fails the build offline instead of being fetched", async () => {
    const c = cache();
    const b = await buildSdists(sdistAcq(c, "\"setuptools>=61\""), IMG, { cacheRoot: c, cli }, NO_BACKENDS);
    expect(b.status).toBe("INCONCLUSIVE");
    expect(b.wheels).toEqual([]);
    expect(b.builds[0]!.outcome).toBe("FAILED");
    expect(b.builds[0]!.output).toBeNull();
    expect(b.reasons.join("\n")).toMatch(/setuptools/);
  }, 300_000);

  runtimeIt("writable mounts are refused for anything but a builder image (reviewed code never gets one)", async () => {
    const d = mkdtempSync(join(SCRATCH, "w-"));
    for (const x of ["work", "out", "scratch"]) mkdirSync(join(d, x));
    const r = await runInSandbox({ config: { ...DEFAULT_SANDBOX, image: IMG.image }, workspaceDir: join(d, "work"), workspaceManifestSha256: "x", argv: ["python3", "-c", "pass"],
      env: {}, timeoutMs: 30_000, maxOutputBytes: 1024, writable: { out: join(d, "out"), scratch: join(d, "scratch") } }, cli);
    expect(r.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(r.reasons.join("\n")).toMatch(/writable mounts are allowed only for a Python builder image/);
  }, 120_000);

  builderIt("a non-empty output directory is refused before the container is created", async () => {
    const d = mkdtempSync(join(SCRATCH, "w-"));
    for (const x of ["work", "out", "scratch"]) mkdirSync(join(d, x));
    writeFileSync(join(d, "out", "planted.whl"), "x");
    const r = await runInSandbox({ config: { ...DEFAULT_SANDBOX, memory_mb: 2048, cpus: 2, pids: 512, tmpfs_mb: 256, image: IMG.builder }, workspaceDir: join(d, "work"),
      workspaceManifestSha256: "x", argv: ["python3", "-c", "pass"], env: {}, timeoutMs: 30_000, maxOutputBytes: 1024, writable: { out: join(d, "out"), scratch: join(d, "scratch") } }, cli);
    expect(r.outcome).toBe("SANDBOX_UNAVAILABLE");
    expect(r.reasons.join("\n")).toMatch(/is not empty/);
  }, 120_000);
});
