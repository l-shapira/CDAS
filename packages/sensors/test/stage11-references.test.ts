import { describe, expect, it } from "vitest";
import {
  collectReferenceEvidence, localTarget, redactUrlCredentials, REFERENCE_GAP_CODES,
  type ReferenceAnalysisInput, type ReferenceEvidenceOptions, type ReferenceRecord,
} from "../src/stage11-references.js";

// Reference evidence, Phase 1 (user decisions 2026-10-22): a pure reading of bound files, not wired into the review, receipt or gates.

/** In-memory bound tree: path -> text (null = changed after binding). */
function refs(tree: Record<string, string | null>, opts?: ReferenceEvidenceOptions, order?: string[]) {
  const read = (p: string) => (tree[p] === null ? { problem: `${p}: changed after it was bound (digest mismatch)` } : tree[p] === undefined ? { problem: `${p}: not bound` } : { text: tree[p]! });
  return collectReferenceEvidence(order ?? Object.keys(tree), read, opts);
}
const one = (rs: ReferenceRecord[], target: string): ReferenceRecord => {
  const hit = rs.filter((r) => r.target === target);
  expect(hit, `exactly one reference with target ${target}`).toHaveLength(1);
  return hit[0]!;
};
const codes = (r: ReferenceRecord): string[] => r.gaps.map((g) => g.code);
const levelA = (id: string, units: string[], extra: Partial<ReferenceAnalysisInput["scope"]> = {}): ReferenceAnalysisInput =>
  ({ analysis_id: id, source_level: "A", completed: true, scope: { examined: units.length, examined_units: units, truncated: false, ...extra } });
const SHA = "0123456789abcdef0123456789abcdef01234567";

describe("reference evidence: the four facts stay separate", () => {
  it("a local path target inside the snapshot is resolved, bound, included and analysed only by what actually examined it", () => {
    const tree = { "app/package.json": JSON.stringify({ dependencies: { lib: "file:../lib", gone: "file:../missing" } }), "lib/index.js": "x", "lib/README.md": "r" };
    const { references } = refs(tree, { analyses: [levelA("dataflow", ["lib/index.js", "app/main.js"])], dependencyEvidence: [{ manifest: "lib/package.json", status: "MISSING" }] });
    expect(one(references, "file:../lib")).toEqual({
      kind: "PATH_DEPENDENCY", discovery: { mechanism: "npm file:", file: "app/package.json", field: "dependencies" }, name: "lib", target: "file:../lib",
      remote: null, local_path: "lib",
      revision: { declared: null, form: "PATH", note: "a path names whatever is at that location" },
      resolution: { status: "RESOLVED_PATH", reason: "resolves to lib in the snapshot" },
      verification: { status: "BOUND_IN_SNAPSHOT", reason: "the target's files are bound to the source snapshot; that content is the target's identity" },
      snapshot: { status: "INCLUDED", files: 2, reason: "2 bound file(s) at the target" },
      analysis: { status: "ANALYZED", level_a: ["dataflow"], supporting: [], reason: "1 of 2 target file(s) examined by a completed Level A analysis" },
      own_dependencies: { status: "RECORDED", manifests: [{ manifest: "lib/package.json", status: "MISSING" }], reason: "the target's dependency-declaring manifests, with their lock coverage" },
      gaps: [], credentials_redacted: false,
    });
  });

  it("test 3: a missing target is never represented as reviewed (REF_TARGET_ABSENT, NO_TARGET, NOT_PERFORMED)", () => {
    const tree = { "app/package.json": JSON.stringify({ dependencies: { gone: "file:../missing" } }), "app/main.js": "x" };
    // Even an analysis that (wrongly) lists a path under the target cannot make it reviewed: the target has no bound file.
    const r = one(refs(tree, { analyses: [levelA("dataflow", ["app/main.js", "missing/index.js"])] }).references, "file:../missing");
    expect(r).toMatchObject({
      local_path: "missing", snapshot: { status: "ABSENT", files: 0 }, verification: { status: "NO_TARGET" },
      analysis: { status: "NOT_PERFORMED", level_a: [], reason: "the target is not in the snapshot; its implementation was not reviewed" },
      own_dependencies: { status: "UNKNOWN" },
    });
    expect(codes(r)).toEqual(["REF_TARGET_ABSENT"]);
  });

  it("a declared but absent submodule records the absent target; its pinned commit is unknown (no git is read)", () => {
    const gm = '[submodule "vendor/core"]\n\tpath = vendor/core\n\turl = https://example.test/core.git\n\tbranch = main\n[submodule "ui"]\n\tpath = ui\n\turl = ../ui.git\n';
    const { references } = refs({ ".gitmodules": gm, "src/a.c": "x", "ui/view.c": "v" }, { analyses: [levelA("native", ["src/a.c", "ui/view.c"])] });
    const absent = one(references, "vendor/core <- https://example.test/core.git");
    expect(absent).toMatchObject({
      kind: "GIT_SUBMODULE", name: "vendor/core", local_path: "vendor/core", remote: null,
      discovery: { mechanism: ".gitmodules", file: ".gitmodules", field: 'line 1: submodule "vendor/core"' },
      revision: { declared: null, form: "PINNED_UNREAD" }, resolution: { status: "UNRESOLVED" },
      snapshot: { status: "ABSENT" }, verification: { status: "NOT_VERIFIED" }, analysis: { status: "NOT_PERFORMED" },
    });
    expect(absent.revision.note).toContain("branch = main applies only to `git submodule update --remote`");
    expect(codes(absent)).toEqual(["REF_TARGET_ABSENT", "REF_UNVERIFIED"]);
    // A checked-out submodule: present and examined, still not verified against the pin it is supposed to be.
    const present = one(references, "ui <- ../ui.git");
    expect(present).toMatchObject({ snapshot: { status: "INCLUDED", files: 1 }, verification: { status: "NOT_VERIFIED" }, analysis: { status: "ANALYZED", level_a: ["native"] } });
    expect(codes(present)).toEqual(["REF_UNVERIFIED"]);
  });
});

describe("reference evidence: identity and mutability", () => {
  it("test 4: a branch, tag, named ref or missing revision is REF_MUTABLE; a full commit or content hash is not, yet stays unverified", () => {
    const pkg = { dependencies: {
      a: `git+https://example.test/a.git#${SHA}`, b: "git+https://example.test/b.git#main", c: "github:o/c", d: "o/d#semver:^1.0.0", e: "https://example.test/e.tgz",
    } };
    const cargo = '[dependencies]\nf = { git = "https://example.test/f", branch = "dev" }\ng = { git = "https://example.test/g", tag = "v1" }\nh = { git = "https://example.test/h", rev = "abc1234" }\n';
    const { references } = refs({ "package.json": JSON.stringify(pkg), "Cargo.toml": cargo });
    const form = (t: string): [string, string, string[]] => { const r = one(references, t); return [r.revision.form, r.resolution.status, codes(r)]; };
    const MUT = ["REF_OUT_OF_SCOPE", "REF_MUTABLE", "REF_UNVERIFIED"];
    expect(form(`git+https://example.test/a.git#${SHA}`)).toEqual(["COMMIT", "DECLARED_IMMUTABLE", ["REF_OUT_OF_SCOPE", "REF_UNVERIFIED"]]);
    expect(form("git+https://example.test/b.git#main")).toEqual(["NAMED_REF", "UNRESOLVED", MUT]);
    expect(form("github:o/c")).toEqual(["NONE", "UNRESOLVED", MUT]);
    expect(form("o/d#semver:^1.0.0")).toEqual(["RANGE", "UNRESOLVED", MUT]);
    expect(form("https://example.test/e.tgz")).toEqual(["NONE", "UNRESOLVED", MUT]);
    expect(form("git=https://example.test/f branch=dev")).toEqual(["BRANCH", "UNRESOLVED", MUT]);
    expect(form("git=https://example.test/g tag=v1")).toEqual(["TAG", "UNRESOLVED", MUT]);
    // An abbreviated id does not establish one commit.
    expect(form("git=https://example.test/h rev=abc1234")).toEqual(["NAMED_REF", "UNRESOLVED", MUT]);
    expect(one(references, "https://example.test/e.tgz").kind).toBe("URL_DEPENDENCY");
  });

  it("test 2: an inaccessible remote target limits conclusions about it only; it is OUT_OF_SCOPE, never also ABSENT, and nothing claims private or paywalled", () => {
    const tree = { "requirements.txt": `private-sdk @ git+https://vendor.example/sdk.git@${SHA}\nlocalpkg @ ./pkgs/local\n`, "pkgs/local/mod.py": "x", "app.py": "y" };
    const ev = refs(tree, { analyses: [levelA("python", ["app.py", "pkgs/local/mod.py"])] });
    const remote = one(ev.references, `git+https://vendor.example/sdk.git@${SHA}`);
    expect(remote).toMatchObject({ kind: "GIT_DEPENDENCY", name: "private-sdk", remote: "git+https://vendor.example/sdk.git", snapshot: { status: "OUTSIDE" },
      verification: { status: "NOT_VERIFIED" }, analysis: { status: "NOT_PERFORMED", level_a: [] }, own_dependencies: { status: "UNKNOWN" } });
    expect(codes(remote)).toEqual(["REF_OUT_OF_SCOPE", "REF_UNVERIFIED"]);
    // Accessible code beside it keeps its own facts.
    expect(one(ev.references, "./pkgs/local")).toMatchObject({ snapshot: { status: "INCLUDED" }, analysis: { status: "ANALYZED", level_a: ["python"] }, gaps: [] });
    expect(JSON.stringify(ev)).not.toMatch(/paywall|PRIVATE|inaccessible/);
  });

  it("a local project reference outside the snapshot is OUT_OF_SCOPE; an unresolved one is UNKNOWN, never ABSENT", () => {
    const csproj = '<Project><ItemGroup><ProjectReference Include="..\\..\\..\\shared\\Shared.csproj" /><ProjectReference Include="$(Root)\\X.csproj" />'
      + '<ProjectReference Include="..\\Core\\Core.csproj" /><ProjectReference Include="..\\Gone\\Gone.csproj" /></ItemGroup></Project>';
    const props = '<Project><ItemGroup><ProjectReference Include="..\\Common\\Common.csproj" /></ItemGroup></Project>';
    const { references } = refs({ "src/App/App.csproj": csproj, "src/Core/Core.csproj": "<Project/>", "src/Core/Svc.cs": "class S{}", "Directory.Build.props": props },
      { analyses: [levelA("csharp", ["src/Core/Svc.cs"])] });
    const outside = one(references, "..\\..\\..\\shared\\Shared.csproj");
    expect(outside).toMatchObject({ kind: "PROJECT_REFERENCE", local_path: null, resolution: { status: "RESOLVED_PATH" }, snapshot: { status: "OUTSIDE" }, analysis: { status: "NOT_PERFORMED" } });
    expect(codes(outside)).toEqual(["REF_OUT_OF_SCOPE", "REF_MUTABLE", "REF_UNVERIFIED"]);
    for (const t of ["$(Root)\\X.csproj", "..\\Common\\Common.csproj"]) {
      const r = one(references, t);
      expect(r).toMatchObject({ resolution: { status: "UNRESOLVED" }, snapshot: { status: "UNKNOWN" } });
      expect(codes(r)).toEqual(["REF_MUTABLE", "REF_UNVERIFIED"]);
    }
    // The referenced project's implementation is its directory, not just the project file.
    expect(one(references, "..\\Core\\Core.csproj")).toMatchObject({ local_path: "src/Core/Core.csproj", snapshot: { status: "INCLUDED", files: 1 },
      analysis: { status: "ANALYZED", level_a: ["csharp"], reason: "1 of 2 target file(s) examined by a completed Level A analysis" } });
    expect(codes(one(references, "..\\Gone\\Gone.csproj"))).toEqual(["REF_TARGET_ABSENT"]);
  });
});

describe("reference evidence: build-time downloads", () => {
  it("CMake FetchContent, ExternalProject and file(DOWNLOAD): revision or content hash, local archives, variables, and comments", () => {
    const cm = [
      "# FetchContent_Declare(commented GIT_REPOSITORY https://example.test/no.git)",
      `FetchContent_Declare(fmt GIT_REPOSITORY https://example.test/fmt.git GIT_TAG ${SHA})`,
      "FetchContent_Declare(json URL https://example.test/json.tar.xz URL_HASH SHA256=aa11)",
      "fetchcontent_declare(gtest GIT_REPOSITORY https://example.test/gtest.git GIT_TAG v1.14.0)",
      "ExternalProject_Add(zlib URL ${CMAKE_CURRENT_SOURCE_DIR}/third_party/zlib.tar.gz)",
      "ExternalProject_Add(vsn URL https://example.test/${VER}.zip URL_HASH SHA256=${HASH})",
      'file(DOWNLOAD "https://example.test/model.bin" ${CMAKE_BINARY_DIR}/model.bin)',
      "file(DOWNLOAD https://example.test/data.csv data.csv EXPECTED_MD5 0f0f)",
      "ExternalProject_Add(custom DOWNLOAD_COMMAND ./fetch.sh)",
      "file(READ x y)",
    ].join("\n");
    const ev = refs({ "CMakeLists.txt": cm, "third_party/zlib.tar.gz": "z" });
    expect(ev.references.map((r) => [r.discovery.field, r.revision.form, codes(r)])).toEqual([
      ["line 2: FetchContent_Declare(fmt)", "COMMIT", ["REF_OUT_OF_SCOPE", "REF_UNVERIFIED"]],
      ["line 3: FetchContent_Declare(json)", "CONTENT_HASH", ["REF_OUT_OF_SCOPE", "REF_UNVERIFIED"]],
      ["line 4: FetchContent_Declare(gtest)", "NAMED_REF", ["REF_OUT_OF_SCOPE", "REF_MUTABLE", "REF_UNVERIFIED"]],
      ["line 5: ExternalProject_Add(zlib)", "NONE", []],
      ["line 6: ExternalProject_Add(vsn)", "VARIABLE", ["REF_OUT_OF_SCOPE", "REF_MUTABLE", "REF_UNVERIFIED"]],
      ["line 7: file(DOWNLOAD)", "NONE", ["REF_OUT_OF_SCOPE", "REF_MUTABLE", "REF_UNVERIFIED"]],
      ["line 8: file(DOWNLOAD)", "CONTENT_HASH", ["REF_OUT_OF_SCOPE", "REF_UNVERIFIED"]],
    ]);
    expect(ev.references.every((r) => r.kind === "BUILD_DOWNLOAD")).toBe(true);
    expect(one(ev.references, "${CMAKE_CURRENT_SOURCE_DIR}/third_party/zlib.tar.gz")).toMatchObject({ local_path: "third_party/zlib.tar.gz", snapshot: { status: "INCLUDED" } });
    expect(one(ev.references, "https://example.test/data.csv").revision.declared).toBe("MD5=0f0f");
    expect(ev.notes).toEqual([{ file: "CMakeLists.txt", reason: "line 9: ExternalProject_Add(custom): a custom DOWNLOAD_COMMAND; CDAS does not establish what it retrieves" }]);
  });

  it("${CMAKE_CURRENT_SOURCE_DIR} is the file's directory only in a CMakeLists.txt; elsewhere it stays unresolved", () => {
    const line = "ExternalProject_Add(z URL ${CMAKE_CURRENT_SOURCE_DIR}/z.tgz)\nExternalProject_Add(y URL ${CMAKE_CURRENT_LIST_DIR}/y.tgz)";
    const { references } = refs({ "cmake/deps.cmake": line, "cmake/y.tgz": "y" });
    expect(one(references, "${CMAKE_CURRENT_SOURCE_DIR}/z.tgz")).toMatchObject({ snapshot: { status: "UNKNOWN" }, resolution: { status: "UNRESOLVED" } });
    expect(one(references, "${CMAKE_CURRENT_LIST_DIR}/y.tgz")).toMatchObject({ local_path: "cmake/y.tgz", snapshot: { status: "INCLUDED" } });
  });
});

describe("reference evidence: declaration formats", () => {
  it("Python: requirements lines, PEP 508 direct references, Poetry / uv / Pipfile tables", () => {
    const tree = {
      "requirements.txt": [`-e git+https://example.test/r.git@v2#egg=r`, "-e .[dev]", "https://example.test/w.whl#sha256=ab12", "./vendored", "-r other.txt", "requests==2.0"].join("\n"),
      "pyproject.toml": '[project]\nname = "me"\ndependencies = ["a @ https://example.test/a.zip", "b>=1"]\n[tool.poetry.dependencies]\nc = { git = "https://example.test/c.git", tag = "1.0" }\n'
        + '[tool.uv.sources]\nd = { path = "libs/d" }\nws = { workspace = true }\n',
      "Pipfile": '[packages]\ne = { git = "https://example.test/e.git", ref = "' + SHA + '" }\nf = { file = "https://example.test/f.tgz" }\n',
      "vendored/x.py": "x", "libs/d/d.py": "d",
    };
    const ev = refs(tree);
    expect(ev.references.map((r) => [r.discovery.file, r.discovery.field, r.kind, r.name, r.revision.form, r.snapshot.status])).toEqual([
      ["Pipfile", "packages", "GIT_DEPENDENCY", "e", "COMMIT", "OUTSIDE"],
      ["Pipfile", "packages", "URL_DEPENDENCY", "f", "NONE", "OUTSIDE"],
      ["pyproject.toml", "project.dependencies", "URL_DEPENDENCY", "a", "NONE", "OUTSIDE"],
      ["pyproject.toml", "tool.poetry.dependencies", "GIT_DEPENDENCY", "c", "TAG", "OUTSIDE"],
      ["pyproject.toml", "tool.uv.sources", "PATH_DEPENDENCY", "d", "PATH", "INCLUDED"],
      ["requirements.txt", "line 1", "GIT_DEPENDENCY", "r", "NAMED_REF", "OUTSIDE"],
      ["requirements.txt", "line 2", "PATH_DEPENDENCY", null, "PATH", "INCLUDED"],
      ["requirements.txt", "line 3", "URL_DEPENDENCY", null, "CONTENT_HASH", "OUTSIDE"],
      ["requirements.txt", "line 4", "PATH_DEPENDENCY", null, "PATH", "INCLUDED"],
    ]);
    expect(one(ev.references, ".[dev]")).toMatchObject({ local_path: "" });
    expect(ev.notes).toEqual([{ file: "pyproject.toml", reason: "tool.uv.sources.ws: a uv workspace member, resolved by name; not read in Phase 1" }]);
  });

  it("Gemfile options and blocks, go.mod local replace, Cargo path and workspace tables", () => {
    const gem = "gem 'a', git: 'https://example.test/a.git', ref: '" + SHA + "'\ngem 'b', github: 'o/b', branch: 'main'\ngem 'c', path: 'engines/c'\ngem 'd', '~> 1.0'\ngit 'https://example.test/x.git' do\n  gem 'x'\nend\n";
    const gomod = "module m\n\ngo 1.22\n\nrequire example.test/y v1.0.0\n\nreplace example.test/y => ../y\nreplace example.test/z v1.0.0 => example.test/z2 v1.1.0\n";
    const cargo = '[workspace.dependencies]\nw = { path = "crates/w" }\n[target.\'cfg(unix)\'.dependencies]\nu = { git = "https://example.test/u" }\n';
    const ev = refs({ Gemfile: gem, "svc/go.mod": gomod, "Cargo.toml": cargo, "engines/c/c.rb": "c", "crates/w/lib.rs": "w" });
    expect(ev.references.map((r) => [r.discovery.file, r.discovery.mechanism, r.name, r.revision.form, codes(r)])).toEqual([
      ["Cargo.toml", "Cargo git", "u", "NONE", ["REF_OUT_OF_SCOPE", "REF_MUTABLE", "REF_UNVERIFIED"]],
      ["Cargo.toml", "Cargo path", "w", "PATH", []],
      ["Gemfile", "Gemfile git:", "a", "COMMIT", ["REF_OUT_OF_SCOPE", "REF_UNVERIFIED"]],
      ["Gemfile", "Gemfile github:", "b", "BRANCH", ["REF_OUT_OF_SCOPE", "REF_MUTABLE", "REF_UNVERIFIED"]],
      ["Gemfile", "Gemfile path:", "c", "PATH", []],
      ["svc/go.mod", "go.mod replace", "example.test/y", "PATH", ["REF_TARGET_ABSENT"]],
    ]);
    expect(one(ev.references, "github: 'o/b', branch: 'main'")).toMatchObject({ remote: "github: o/b" });
    expect(ev.notes).toEqual([{ file: "Gemfile", reason: "line 5: a `git` block (https://example.test/x.git) applies to the gems inside it; CDAS does not read block forms" }]);
  });
});

describe("reference evidence: limitations, binding, invalid input, determinism, secrets", () => {
  it("test 5: an in-snapshot target no completed Level A analysis examined is NOT_PERFORMED; capped listings make it INCONCLUSIVE", () => {
    const tree = { "package.json": JSON.stringify({ dependencies: { k: "file:kotlin-lib" } }), "kotlin-lib/Main.kt": "fun main(){}" };
    const lint: ReferenceAnalysisInput = { analysis_id: "lint", source_level: "B", completed: true, scope: { examined: 1, examined_units: ["kotlin-lib/Main.kt"], truncated: false } };
    const failed = { ...levelA("dataflow", ["kotlin-lib/Main.kt"]), completed: false };
    expect(one(refs(tree, { analyses: [lint, failed] }).references, "file:kotlin-lib").analysis)
      .toEqual({ status: "NOT_PERFORMED", level_a: [], supporting: ["lint"], reason: "no completed Level A analysis examined the target's files" });
    expect(one(refs(tree, { analyses: [levelA("dataflow", ["a.js"], { examined: 500, truncated: true })] }).references, "file:kotlin-lib").analysis)
      .toEqual({ status: "INCONCLUSIVE", level_a: [], supporting: [], reason: "examined-unit lists are capped for dataflow" });
    expect(one(refs(tree).references, "file:kotlin-lib").analysis).toMatchObject({ status: "INCONCLUSIVE", reason: "no analysis inventory was supplied" });
    expect(one(refs(tree, { analyses: [] }).references, "file:kotlin-lib").own_dependencies).toEqual({ status: "UNKNOWN", manifests: [], reason: "no dependency evidence was supplied" });
  });

  it("test 6: evidence comes only from the bound tree: inclusion counts bound paths, a changed file is not read, an unbound file is ignored", () => {
    const tree: Record<string, string | null> = { "package.json": JSON.stringify({ dependencies: { a: "file:a" } }), "a/x.js": "x", "b/package.json": null };
    // `c/package.json` exists in the reader's backing store but is not a bound path: it is never read.
    const read = (p: string) => (p === "c/package.json" ? { text: JSON.stringify({ dependencies: { z: "file:zzz" } }) } : tree[p] === null ? { problem: `${p}: changed after it was bound (digest mismatch)` } : { text: tree[p]! });
    const ev = collectReferenceEvidence(Object.keys(tree), read);
    expect(ev.references.map((r) => r.target)).toEqual(["file:a"]);
    expect(ev.notes).toEqual([{ file: "b/package.json", reason: "b/package.json: changed after it was bound (digest mismatch); references not read" }]);
    // node_modules holds installed packages, not declarations of the reviewed source.
    expect(refs({ "node_modules/q/package.json": JSON.stringify({ dependencies: { r: "file:../r" } }) }).references).toEqual([]);
  });

  it("test 7: invalid declaration files are reported without discarding the other files' references", () => {
    const ev = refs({ "pyproject.toml": "[project\n", "Cargo.toml": "= x", "go.mod": "module\nrequire (\n", "package.json": "[1]", "Gemfile": "gem 'g', path: 'g'\n", "g/g.rb": "g" });
    expect(ev.notes.map((n) => n.file)).toEqual(["Cargo.toml", "go.mod", "package.json", "pyproject.toml"]);
    expect(ev.notes.every((n) => n.reason.endsWith("references not read"))).toBe(true);
    expect(ev.references.map((r) => [r.target, r.snapshot.status])).toEqual([["g", "INCLUDED"]]);
  });

  it("output is deterministic: independent of file order, and every gap code is one of the four", () => {
    const tree = {
      ".gitmodules": '[submodule "s"]\npath = s\nurl = https://example.test/s.git\n',
      "package.json": JSON.stringify({ dependencies: { b: "github:o/b", a: "file:missing" } }),
      "CMakeLists.txt": "FetchContent_Declare(f URL https://example.test/f.zip)",
    };
    const a = refs(tree);
    const b = refs(tree, undefined, Object.keys(tree).reverse());
    expect(JSON.stringify(b)).toBe(JSON.stringify(a));
    expect(a.references.flatMap(codes).every((c) => (REFERENCE_GAP_CODES as readonly string[]).includes(c))).toBe(true);
  });

  it("test 10: credentials written into URLs never reach the records or notes", () => {
    const tok = "ghp_" + "Z".repeat(36);
    const pkg = { dependencies: { a: `git+https://${tok}@example.test/a.git#main`, b: "git+ssh://git@example.test/b.git", c: "https://u:hunter2@example.test/c.tgz" } };
    const req = `d @ https://example.test/d.whl?X-Amz-Signature=deadbeef&v=1\n`;
    const gem = `git 'https://bot:${tok}@example.test/x.git' do\nend\n`;
    const ev = refs({ "package.json": JSON.stringify(pkg), "requirements.txt": req, Gemfile: gem });
    const out = JSON.stringify(ev);
    for (const secret of [tok, "hunter2", "deadbeef"]) expect(out).not.toContain(secret);
    expect(one(ev.references, "git+ssh://git@example.test/b.git")).toMatchObject({ credentials_redacted: false });
    const a = ev.references.find((r) => r.name === "a")!;
    expect(a).toMatchObject({ credentials_redacted: true });
    expect(a.remote).toMatch(/^git\+https:\/\/\[REDACTED:[0-9a-f]{8}\]@example\.test\/a\.git$/);
    expect(ev.references.find((r) => r.name === "c")!.target).toMatch(/^https:\/\/u:\[REDACTED:[0-9a-f]{8}\]@example\.test\/c\.tgz$/);
    expect(ev.references.find((r) => r.name === "d")!.target).toMatch(/X-Amz-Signature=\[REDACTED:[0-9a-f]{8}\]&v=1$/);
    expect(redactUrlCredentials("no url here")).toBe("no url here");
    // Idempotent: redacted evidence re-checked with the same function is unchanged (the receipt consistency check relies on it).
    for (const u of ["https://u:pw@h/r.git", "https://tok@h/r.git", "https://h/f.zip?token=abc&x=1", "https://u:@h/r.git"]) {
      const once = redactUrlCredentials(u);
      expect(redactUrlCredentials(once)).toBe(once);
    }
  });

  it("localTarget normalises against the declaring directory and never consults the file system", () => {
    expect(localTarget("a/b", "../c/./d/")).toEqual({ path: "a/c/d" });
    expect(localTarget("a", "..")).toEqual({ path: "" });
    expect(localTarget("a", "../..")).toEqual({ outside: "../.." });
    expect(localTarget("", "C:\\x")).toEqual({ absolute: "C:\\x" });
    expect(localTarget("", "/opt/x")).toEqual({ absolute: "/opt/x" });
  });
});
