import { describe, expect, it } from "vitest";
import { assessDependencyEvidence, assessLockCoverage, npmWorkspaceMatch, withParseEvidence, type LockCoverage, type NoDeclarationRecord } from "../src/lock-coverage.js";
import { readHashedRequirements } from "../src/lock-graph.js";
import { DEPENDENCY_GAP_KINDS, evaluateGateA, normalizePolicyConfig } from "../src/stage11-gates.js";

/** In-memory bound tree: path -> text (null = changed after binding). */
function assess(tree: Record<string, string | null>, order?: string[]): LockCoverage[] {
  const read = (p: string) => (tree[p] === null ? { problem: `${p}: changed after it was bound (digest mismatch)` } : { text: tree[p]! });
  return assessLockCoverage(order ?? Object.keys(tree), read);
}
/** The manifests recorded as declaring no dependencies requiring resolution. */
function none(tree: Record<string, string | null>): NoDeclarationRecord[] {
  return assessDependencyEvidence(Object.keys(tree), (p) => (tree[p] === null ? { problem: `${p}: changed` } : { text: tree[p]! })).noDeclarations;
}
const of = (r: LockCoverage[], m: string): LockCoverage => {
  const c = r.find((x) => x.manifest === m);
  if (c === undefined) throw new Error(`no evidence for ${m}: ${r.map((x) => x.manifest).join(", ")}`);
  return c;
};
const json = (o: unknown) => JSON.stringify(o);
const gateA = (cov: LockCoverage[]) => evaluateGateA({ declaredManifests: [], inventoriedManifests: [], lockCoverage: cov,
  missingLockfiles: cov.filter((c) => c.status !== "COVERED").map((c) => c.manifest) });

// ---- npm fixtures --------------------------------------------------------------------------------------------------------------
const WEB = json({ name: "web", dependencies: { react: "18.0.0" }, devDependencies: { vitest: "1.0.0" } });
const webEntry = { name: "web", dependencies: { react: "18.0.0" }, devDependencies: { vitest: "1.0.0" } };
const NM = { "node_modules/react": { version: "18.0.0", dependencies: { "loose-envify": "^1.1.0" } }, "node_modules/loose-envify": { version: "1.4.0" }, "node_modules/vitest": { version: "1.0.0" } };
const rootPkg = (workspaces?: unknown) => json({ name: "mono", private: true, ...(workspaces !== undefined ? { workspaces } : {}) });
const rootLock = (packages: Record<string, unknown>, lockfileVersion = 3) => json({ name: "mono", lockfileVersion, packages: { "": { name: "mono" }, ...NM, ...packages } });
const soloLock = (entry: Record<string, unknown>, extra: Record<string, unknown> = NM) => json({ lockfileVersion: 3, packages: { "": entry, ...extra } });

// ---- Go fixtures ---------------------------------------------------------------------------------------------------------------
const goMod = (module: string, go = "1.21", req = "\tgolang.org/x/text v0.14.0\n\tgithub.com/pkg/errors v0.9.1 // indirect\n") => `module ${module}\n\ngo ${go}\n\nrequire (\n${req})\n`;
const GO_SUM = "golang.org/x/text v0.14.0 h1:ScX5w1eTa3QqT8oi6+ziP7dTV1S2+ALU0bI+0zXKWiQ=\ngolang.org/x/text v0.14.0/go.mod h1:18ZOQIKpY8NJVqYksKHtTdi31H5itFRjB5/qKTNYzSU=\ngithub.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n";

// ---- Gradle fixtures -----------------------------------------------------------------------------------------------------------
const BUILD = "plugins { id 'java' }\ndependencies {\n  implementation 'com.google.guava:guava:32.0.0-jre'\n}\n";
const GRADLE_LOCK = "# Gradle lockfile\ncom.google.guava:guava:32.0.0-jre=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n";

// ---- .NET fixtures -------------------------------------------------------------------------------------------------------------
const csproj = (refs: string, props = "") => `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>${props}</PropertyGroup><ItemGroup>${refs}</ItemGroup></Project>`;
const NEWTON = '<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />';
const nugetLock = (sec: Record<string, unknown>, version = 1) => json({ version, dependencies: { "net8.0": sec } });
const NEWTON_LOCK = nugetLock({ "Newtonsoft.Json": { type: "Direct", requested: "[13.0.3, )", resolved: "13.0.3", contentHash: "x" } });
const CPM_PROPS = '<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>';

// ---- Python fixtures -----------------------------------------------------------------------------------------------------------
const PYPROJECT = '[project]\nname = "app"\ndependencies = ["requests>=2"]\n';
const UV_LOCK = 'version = 1\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\ndependencies = [{ name = "requests" }]\n\n'
  + '[[package]]\nname = "requests"\nversion = "2.31.0"\nsource = { registry = "https://pypi.org/simple" }\ndependencies = [{ name = "idna" }]\n\n'
  + '[[package]]\nname = "idna"\nversion = "3.6"\nsource = { registry = "https://pypi.org/simple" }\n';
const HASHED = "requests==2.31.0 \\\n    --hash=sha256:58cd2187c01e70e6e26505bca751777aa9f2ee0b7f4300988b709f44e013003f\nidna==3.6 --hash=sha256:9ecdbbd083b06798ae1e86adcbfe8ab1479cf864e4ee30fe4e46a003d12491ca\n";

// ---- Cargo / Composer / Gem fixtures -------------------------------------------------------------------------------------------
const CARGO_TOML = '[package]\nname = "r"\nversion = "0.1.0"\n[dependencies]\nserde = "1"\n';
const REG = 'source = "registry+https://github.com/rust-lang/crates.io-index"';
const CARGO_LOCK = `version = 3\n[[package]]\nname = "r"\nversion = "0.1.0"\ndependencies = ["serde"]\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n${REG}\n`;
const COMPOSER = json({ require: { php: ">=8.1", "ext-json": "*", "monolog/monolog": "^3" } });
const COMPOSER_LOCK = json({ packages: [{ name: "monolog/monolog", version: "3.5.0", require: { php: ">=8.1", "psr/log": "^3" } }, { name: "psr/log", version: "3.0.0" }], "packages-dev": [] });
const GEMFILE = 'source "https://rubygems.org"\ngem "rails"\n';
const GEM_LOCK = "GEM\n  remote: https://rubygems.org/\n  specs:\n    actionpack (7.1.0)\n    rails (7.1.0)\n      actionpack (= 7.1.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails\n\nBUNDLED WITH\n   2.5.0\n";

describe("dependency evidence keeps declaration, lock link, parse and graph apart", () => {
  it("every record carries the five facts; parse evidence is PENDING until scans attach it", () => {
    const c = of(assess({ "package.json": WEB, "package-lock.json": soloLock(webEntry) }), "package.json");
    expect(c).toEqual({
      manifest: "package.json", ecosystem: "npm",
      declaration: { status: "BOUND", files: ["package.json"], dependencies: ["react", "vitest"], reason: "declarations bound to the source snapshot",
        constraints: [
          { name: "react", constraint: "18.0.0", class: "EXACT", note: "one semver version", source: { file: "package.json", field: "dependencies" } },
          { name: "vitest", constraint: "1.0.0", class: "EXACT", note: "one semver version", source: { file: "package.json", field: "devDependencies" } },
        ] },
      lockfile: "package-lock.json", status: "COVERED", reason: "lockfile beside the manifest", paths: ["package-lock.json", "package.json"],
      lockParsed: { status: "PENDING", file: null, by: [], reason: "scanner parse evidence is attached after the scans" },
      graph: { status: "RESOLVED", reason: 'every dependency edge in package-lock.json reachable from the root project points to a locked package (4 package(s))' },
    });
  });
});

describe("1. nested projects and multiple project roots in each ecosystem", () => {
  it("npm: two independent workspace roots, each covering its own members; a nested standalone project with its own lock", () => {
    const r = assess({
      "apps/package.json": rootPkg(["*"]), "apps/package-lock.json": rootLock({ web: webEntry }), "apps/web/package.json": WEB,
      "libs/package.json": rootPkg(["ui"]), "libs/package-lock.json": rootLock({ ui: webEntry }), "libs/ui/package.json": WEB,
      "tools/x/package.json": WEB, "tools/x/package-lock.json": soloLock(webEntry),
    });
    expect(of(r, "apps/web/package.json")).toMatchObject({ status: "COVERED", lockfile: "apps/package-lock.json", graph: { status: "RESOLVED" },
      reason: "workspace member of apps/package.json; apps/package-lock.json entry records every declared dependency" });
    expect(of(r, "libs/ui/package.json")).toMatchObject({ status: "COVERED", lockfile: "libs/package-lock.json", graph: { status: "RESOLVED" } });
    expect(of(r, "tools/x/package.json")).toMatchObject({ status: "COVERED", lockfile: "tools/x/package-lock.json", graph: { status: "RESOLVED" } });
  });

  it("Go: a root module and a nested module each COVERED by their own go.sum", () => {
    const r = assess({ "go.mod": goMod("example.com/root"), "go.sum": GO_SUM, "tools/go.mod": goMod("example.com/root/tools"), "tools/go.sum": GO_SUM });
    expect(of(r, "go.mod")).toMatchObject({ status: "COVERED", lockfile: "go.sum", graph: { status: "RESOLVED" } });
    expect(of(r, "tools/go.mod")).toMatchObject({ status: "COVERED", lockfile: "tools/go.sum", graph: { status: "RESOLVED", reason: expect.stringMatching(/go 1\.21: tools\/go\.sum has a checksum for every one of 2/) } });
  });

  it("Gradle: settings roots and subprojects, each with its own gradle.lockfile; two separate builds", () => {
    const r = assess({
      "settings.gradle": "rootProject.name = 'shop'\ninclude 'app', ':libs:core'\n", "build.gradle": BUILD, "gradle.lockfile": GRADLE_LOCK,
      "app/build.gradle": BUILD, "app/gradle.lockfile": GRADLE_LOCK, "libs/core/build.gradle.kts": BUILD, "libs/core/gradle.lockfile": GRADLE_LOCK,
      "other/settings.gradle.kts": 'include("svc")\n', "other/svc/build.gradle.kts": BUILD, "other/svc/gradle.lockfile": GRADLE_LOCK,
    });
    expect(of(r, "build.gradle")).toMatchObject({ status: "COVERED", reason: "gradle.lockfile of the root project in the build defined by settings.gradle" });
    expect(of(r, "app/build.gradle")).toMatchObject({ status: "COVERED", reason: "app/gradle.lockfile of project ':app' in the build defined by settings.gradle",
      declaration: { files: ["app/build.gradle", "settings.gradle"], dependencies: null } });
    expect(of(r, "libs/core/build.gradle.kts")).toMatchObject({ status: "COVERED", reason: expect.stringMatching(/project ':libs:core'/) });
    expect(of(r, "other/svc/build.gradle.kts")).toMatchObject({ status: "COVERED", reason: expect.stringMatching(/in the build defined by other\/settings\.gradle\.kts/) });
    // gradle.lockfile records no edges: always unproven
    expect(of(r, "app/build.gradle").graph).toEqual({ status: "INCONCLUSIVE", reason: "app/gradle.lockfile records 1 resolved package(s) but no dependency edges; transitive completeness cannot be established" });
  });

  it(".NET: projects in separate directories, each with its own packages.lock.json, sharing Directory.Build.props", () => {
    const r = assess({ "Directory.Build.props": "<Project><PropertyGroup><Nullable>enable</Nullable></PropertyGroup></Project>",
      "src/Api/Api.csproj": csproj(NEWTON), "src/Api/packages.lock.json": NEWTON_LOCK, "src/Web/Web.fsproj": csproj(NEWTON), "src/Web/packages.lock.json": NEWTON_LOCK });
    for (const m of ["src/Api/Api.csproj", "src/Web/Web.fsproj"]) {
      expect(of(r, m)).toMatchObject({ status: "COVERED", graph: { status: "RESOLVED" } });
      expect(of(r, m).declaration.files).toEqual(["Directory.Build.props", m]);
    }
  });

  it("Python: two pyproject projects with their own uv.lock; a hashed requirements file standing alone is its own lock", () => {
    const r = assess({ "a/pyproject.toml": PYPROJECT, "a/uv.lock": UV_LOCK, "b/pyproject.toml": PYPROJECT, "b/uv.lock": UV_LOCK, "c/requirements.txt": HASHED });
    expect(of(r, "a/pyproject.toml")).toMatchObject({ status: "COVERED", lockfile: "a/uv.lock", graph: { status: "RESOLVED", reason: expect.stringMatching(/\(3 package\(s\)\)/) } });
    expect(of(r, "b/pyproject.toml")).toMatchObject({ status: "COVERED", lockfile: "b/uv.lock" });
    expect(of(r, "c/requirements.txt")).toMatchObject({ status: "COVERED", lockfile: "c/requirements.txt", graph: { status: "INCONCLUSIVE" },
      reason: "c/requirements.txt pins every requirement exactly with hashes (it is its own lock)" });
  });

  it("Cargo, Composer and RubyGems: nested projects with their own locks", () => {
    const r = assess({ "Cargo.toml": CARGO_TOML, "Cargo.lock": CARGO_LOCK, "x/Cargo.toml": CARGO_TOML, "x/Cargo.lock": CARGO_LOCK,
      "php/composer.json": COMPOSER, "php/composer.lock": COMPOSER_LOCK, "rb/Gemfile": GEMFILE, "rb/Gemfile.lock": GEM_LOCK });
    expect(of(r, "Cargo.toml")).toMatchObject({ status: "COVERED", graph: { status: "RESOLVED" } });
    expect(of(r, "x/Cargo.toml")).toMatchObject({ status: "COVERED", lockfile: "x/Cargo.lock" });
    expect(of(r, "php/composer.json")).toMatchObject({ status: "COVERED", declaration: { dependencies: ["monolog/monolog"] }, graph: { status: "RESOLVED" } });
    expect(of(r, "rb/Gemfile")).toMatchObject({ status: "COVERED", graph: { status: "RESOLVED" } });
  });
});

describe("2. a lock in a parent directory never covers a child project by existing", () => {
  it("npm: the root declares no workspaces, or excludes the child", () => {
    let r = assess({ "package.json": rootPkg(), "package-lock.json": rootLock({}), "packages/web/package.json": WEB });
    expect(of(r, "packages/web/package.json")).toMatchObject({ status: "MISSING", lockfile: "package-lock.json", reason: "packages/web is not a workspace of package.json", graph: { status: "MISSING" } });
    r = assess({ "package.json": rootPkg(["packages/*", "!packages/web"]), "package-lock.json": rootLock({}), "packages/web/package.json": WEB });
    expect(of(r, "packages/web/package.json")).toMatchObject({ status: "MISSING" });
  });

  it("Go: a parent go.sum belongs to the parent module", () => {
    const r = assess({ "go.mod": goMod("example.com/root"), "go.sum": GO_SUM, "tools/go.mod": goMod("example.com/tools") });
    expect(of(r, "tools/go.mod")).toMatchObject({ status: "MISSING", lockfile: null,
      reason: "no go.sum beside tools/go.mod; go.sum belongs to the module in . (a nested module has its own go.sum)" });
  });

  it("Gradle: the root project's lockfile does not cover a subproject", () => {
    const r = assess({ "settings.gradle": "include 'app'\n", "build.gradle": BUILD, "gradle.lockfile": GRADLE_LOCK, "app/build.gradle": BUILD });
    expect(of(r, "app/build.gradle")).toMatchObject({ status: "MISSING", lockfile: "gradle.lockfile",
      reason: "Gradle writes one lockfile per project; gradle.lockfile covers only the project in ." });
  });

  it(".NET: a packages.lock.json in a parent directory is not the project's lock", () => {
    const r = assess({ "packages.lock.json": NEWTON_LOCK, "src/Api/Api.csproj": csproj(NEWTON) });
    expect(of(r, "src/Api/Api.csproj")).toMatchObject({ status: "MISSING", lockfile: null, reason: "no packages.lock.json beside src/Api/Api.csproj" });
  });

  it("Python: an ancestor lock is UNSUPPORTED (membership unverified); a parent's hashed requirements file does not cover a child", () => {
    const r = assess({ "uv.lock": UV_LOCK, "svc/pyproject.toml": PYPROJECT, "requirements.txt": HASHED, "lib/pyproject.toml": PYPROJECT });
    expect(of(r, "svc/pyproject.toml")).toMatchObject({ status: "UNSUPPORTED", lockfile: "uv.lock", reason: expect.stringMatching(/does not verify pypi workspace membership/), graph: { status: "UNSUPPORTED" } });
    expect(of(r, "lib/pyproject.toml")).toMatchObject({ status: "UNSUPPORTED", lockfile: "uv.lock" });
    expect(of(r, "requirements.txt")).toMatchObject({ status: "COVERED", lockfile: "requirements.txt" });
  });

  it("Cargo: only an ancestor Cargo.lock is UNSUPPORTED; Composer and RubyGems look beside the manifest only", () => {
    const r = assess({ "Cargo.lock": CARGO_LOCK, "crates/r/Cargo.toml": CARGO_TOML, "composer.lock": COMPOSER_LOCK, "php/composer.json": COMPOSER, "Gemfile.lock": GEM_LOCK, "rb/Gemfile": GEMFILE });
    expect(of(r, "crates/r/Cargo.toml")).toMatchObject({ status: "UNSUPPORTED", lockfile: "Cargo.lock", reason: expect.stringMatching(/does not verify cargo workspace membership/) });
    expect(of(r, "php/composer.json")).toMatchObject({ status: "MISSING", lockfile: null });
    expect(of(r, "rb/Gemfile")).toMatchObject({ status: "MISSING", lockfile: null });
  });
});

describe("3. central versions and catalogs are declarations, not locks", () => {
  it(".NET: Directory.Packages.props alone is MISSING; it is bound as a declaration", () => {
    const r = assess({ "Directory.Packages.props": CPM_PROPS, "src/Api/Api.csproj": csproj('<PackageReference Include="Newtonsoft.Json" />') });
    const c = of(r, "src/Api/Api.csproj");
    expect(c).toMatchObject({ status: "MISSING", lockfile: null,
      reason: "central package versions in Directory.Packages.props are declarations; no packages.lock.json records the resolved graph" });
    expect(c.declaration).toMatchObject({ status: "BOUND", files: ["Directory.Packages.props", "src/Api/Api.csproj"], dependencies: ["Newtonsoft.Json"] });
  });

  it(".NET: with a lock, the central version must match the lock's requested range; GlobalPackageReference counts as a declaration", () => {
    const props = CPM_PROPS.replace("</ItemGroup>", '<GlobalPackageReference Include="Nerdbank.GitVersioning" Version="3.6.133" /></ItemGroup>');
    const lock = nugetLock({ "Newtonsoft.Json": { type: "Direct", requested: "[13.0.3, )", resolved: "13.0.3" },
      "Nerdbank.GitVersioning": { type: "Direct", requested: "[3.6.133, )", resolved: "3.6.133" } });
    let r = assess({ "Directory.Packages.props": props, "Api.csproj": csproj('<PackageReference Include="Newtonsoft.Json" />'), "packages.lock.json": lock });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "COVERED", reason: "packages.lock.json beside Api.csproj (central package management)", graph: { status: "RESOLVED" },
      declaration: { dependencies: ["Nerdbank.GitVersioning", "Newtonsoft.Json"] } });
    r = assess({ "Directory.Packages.props": props.replace('Version="13.0.3"', 'Version="13.0.4"'), "Api.csproj": csproj('<PackageReference Include="Newtonsoft.Json" />'), "packages.lock.json": lock });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "MISSING", reason: "Newtonsoft.Json is requested as [13.0.3, ) in packages.lock.json but declared as [13.0.4, ) (lockfile out of date)" });
  });

  it("Gradle: gradle/libs.versions.toml is bound as a declaration and never satisfies the lock", () => {
    const r = assess({ "settings.gradle": "include 'app'\n", "gradle/libs.versions.toml": '[versions]\nguava = "32.0.0-jre"\n', "app/build.gradle": BUILD });
    const c = of(r, "app/build.gradle");
    expect(c).toMatchObject({ status: "MISSING", lockfile: null,
      reason: "no gradle.lockfile beside app/build.gradle (dependency locking not enabled); gradle/libs.versions.toml declares versions, and a version catalog is not a lockfile" });
    expect(c.declaration.files).toEqual(["app/build.gradle", "gradle/libs.versions.toml", "settings.gradle"]);
  });

  it("Python and Go: unhashed requirements and go.mod are declarations; a .in file needs its compiled lock", () => {
    const r = assess({ "a/requirements.txt": "requests>=2\n", "b/requirements.in": "requests\n", "b/requirements.txt": "requests==2.31.0\n", "c/go.mod": goMod("example.com/c") });
    expect(of(r, "a/requirements.txt")).toMatchObject({ status: "MISSING", reason: expect.stringMatching(/is a declaration, not a lock/) });
    expect(of(r, "b/requirements.in")).toMatchObject({ status: "MISSING", lockfile: "b/requirements.txt", reason: "b/requirements.txt is not a lock: requests==2.31.0 carries no --hash" });
    expect(of(r, "b/requirements.txt")).toMatchObject({ status: "MISSING" }); // an unhashed pin list is itself a declaration
    expect(of(r, "c/go.mod")).toMatchObject({ status: "MISSING", reason: "no go.sum beside c/go.mod; go.sum records the checksums of the required module versions" });
  });
});

describe("4. malformed, stale, contradictory or unsupported metadata", () => {
  it("npm: stale specs, entries the manifest no longer declares, malformed lock or manifest, v1 and yarn/pnpm locks", () => {
    let r = assess({ "package.json": WEB, "package-lock.json": soloLock({ ...webEntry, dependencies: { react: "17.0.0" } }) });
    expect(of(r, "package.json")).toMatchObject({ status: "MISSING", reason: 'dependencies react is "18.0.0" in package.json but "17.0.0" in package-lock.json (lockfile out of date)' });
    r = assess({ "package.json": WEB, "package-lock.json": soloLock({ ...webEntry, optionalDependencies: { fsevents: "2" } }) });
    expect(of(r, "package.json")).toMatchObject({ status: "MISSING", reason: "package-lock.json still records optionalDependencies fsevents, which package.json no longer declares (lockfile out of date)" });
    r = assess({ "package.json": WEB, "package-lock.json": soloLock({ name: "web", dependencies: { react: "18.0.0" } }) });
    expect(of(r, "package.json")).toMatchObject({ status: "MISSING", reason: "package-lock.json entry for . lacks declared dependencies vitest (lockfile out of date)" });
    r = assess({ "package.json": WEB, "package-lock.json": "{not json" });
    expect(of(r, "package.json")).toMatchObject({ status: "MALFORMED", reason: "package-lock.json is not a JSON object", graph: { status: "MALFORMED" } });
    r = assess({ "package.json": "{oops" });
    expect(of(r, "package.json")).toMatchObject({ status: "MALFORMED", declaration: { status: "MALFORMED", dependencies: null } });
    r = assess({ "package.json": WEB, "package-lock.json": json({ lockfileVersion: 1, dependencies: {} }) });
    expect(of(r, "package.json")).toMatchObject({ status: "COVERED", graph: { status: "UNSUPPORTED", reason: expect.stringMatching(/lockfileVersion 1 has no "packages" map/) } });
    r = assess({ "package.json": WEB, "yarn.lock": "# yarn\n" });
    expect(of(r, "package.json")).toMatchObject({ status: "COVERED", graph: { status: "UNSUPPORTED", reason: "CDAS does not read dependency edges from yarn.lock" } });
  });

  it("npm graph: an edge to an unlocked package is MISSING, an unversioned install MALFORMED; links and optional peers are followed / skipped", () => {
    const gap = { ...NM, "node_modules/react": { version: "18.0.0", dependencies: { scheduler: "^0.23" } } };
    let r = assess({ "package.json": WEB, "package-lock.json": soloLock(webEntry, gap) });
    expect(of(r, "package.json")).toMatchObject({ status: "COVERED", graph: { status: "MISSING", reason: expect.stringMatching(/references dependencies it does not lock: scheduler \(needed by node_modules\/react\)/) } });
    r = assess({ "package.json": WEB, "package-lock.json": soloLock(webEntry, { ...NM, "node_modules/vitest": {} }) });
    expect(of(r, "package.json").graph).toMatchObject({ status: "MALFORMED", reason: expect.stringMatching(/"node_modules\/vitest" has no resolved version/) });
    const peers = { ...NM, "node_modules/vitest": { version: "1.0.0", peerDependencies: { jsdom: "*" }, peerDependenciesMeta: { jsdom: { optional: true } }, devDependencies: { never: "1" } } };
    r = assess({ "package.json": WEB, "package-lock.json": soloLock(webEntry, peers) });
    expect(of(r, "package.json").graph.status).toBe("RESOLVED");
    // workspace link: root depends on the member, which is reached through its link entry
    const root = json({ name: "mono", workspaces: ["web"], dependencies: { web: "*" } });
    const lock = json({ lockfileVersion: 3, packages: { "": { name: "mono", workspaces: ["web"], dependencies: { web: "*" } }, "node_modules/web": { link: true, resolved: "web" }, web: webEntry, ...NM } });
    r = assess({ "package.json": root, "package-lock.json": lock, "web/package.json": WEB });
    expect(of(r, "package.json")).toMatchObject({ status: "COVERED", graph: { status: "RESOLVED" } });
    expect(of(r, "web/package.json")).toMatchObject({ status: "COVERED", graph: { status: "RESOLVED" } });
  });

  it("npm workspaces: nested patterns, exclusions, dot-directories, unsupported globs", () => {
    expect(npmWorkspaceMatch(["apps/**"], "apps/a/b")).toEqual({ ok: true, member: true });
    expect(npmWorkspaceMatch(["apps/**"], "apps/.cache/b")).toEqual({ ok: true, member: false });
    expect(npmWorkspaceMatch({ packages: ["./libs/*/"] }, "libs/x")).toEqual({ ok: true, member: true });
    expect(npmWorkspaceMatch(["packages/*", "!packages/web"], "packages/web")).toEqual({ ok: true, member: false });
    expect(npmWorkspaceMatch(["packages/*", "!packages/web", "packages/web"], "packages/web")).toEqual({ ok: true, member: true });
    expect(npmWorkspaceMatch(["packages/*"], "packages/.hidden")).toEqual({ ok: true, member: false });
    expect(npmWorkspaceMatch(["Packages/*"], "packages/web")).toEqual({ ok: true, member: false });
    expect(npmWorkspaceMatch(["packages/*"], "packages/web/nested")).toEqual({ ok: true, member: false });
    expect(npmWorkspaceMatch(["pkg-*"], "pkg-a")).toEqual({ ok: true, member: true });
    expect(npmWorkspaceMatch(["packages/{a,b}"], "packages/a")).toMatchObject({ ok: false, reason: expect.stringMatching(/glob syntax CDAS does not evaluate/) });
    expect(npmWorkspaceMatch("packages/*", "packages/a")).toMatchObject({ ok: false });
    const r = assess({ "package.json": rootPkg(["packages/{web,api}"]), "package-lock.json": rootLock({ "packages/web": webEntry }), "packages/web/package.json": WEB });
    expect(of(r, "packages/web/package.json")).toMatchObject({ status: "UNSUPPORTED" });
  });

  it("npm: an excluded directory the lock still records is AMBIGUOUS; a member with no entry is MISSING (out of date)", () => {
    let r = assess({ "package.json": rootPkg(["packages/*", "!packages/web"]), "package-lock.json": rootLock({ "packages/web": webEntry }), "packages/web/package.json": WEB });
    expect(of(r, "packages/web/package.json")).toMatchObject({ status: "AMBIGUOUS", reason: expect.stringMatching(/workspaces do not include it/) });
    r = assess({ "package.json": rootPkg(["packages/*"]), "package-lock.json": rootLock({}), "packages/web/package.json": WEB });
    expect(of(r, "packages/web/package.json")).toMatchObject({ status: "MISSING", reason: expect.stringMatching(/has no "packages" entry for it \(lockfile out of date\)/) });
  });

  it("Go: malformed go.mod / go.sum, go < 1.17, missing checksums, local replacements, go.work modules", () => {
    let r = assess({ "go.mod": "module x\ngo 1.21\nrequire golang.org/x/text\n", "go.sum": GO_SUM });
    expect(of(r, "go.mod")).toMatchObject({ status: "MALFORMED", declaration: { status: "MALFORMED" } });
    r = assess({ "go.mod": goMod("x"), "go.sum": "garbage\n" });
    expect(of(r, "go.mod")).toMatchObject({ status: "COVERED", graph: { status: "MALFORMED" } });
    r = assess({ "go.mod": goMod("x", "1.16"), "go.sum": GO_SUM });
    expect(of(r, "go.mod").graph).toMatchObject({ status: "INCONCLUSIVE", reason: expect.stringMatching(/declares go 1\.16; below go 1\.17/) });
    r = assess({ "go.mod": goMod("x"), "go.sum": GO_SUM.split("\n").slice(0, 2).join("\n") });
    expect(of(r, "go.mod").graph).toMatchObject({ status: "MISSING", reason: "go.sum has no checksum for github.com/pkg/errors v0.9.1; the module graph is not shown resolved" });
    r = assess({ "go.mod": goMod("x", "1.21", "\tgolang.org/x/text v0.14.0\n\texample.com/local v0.0.0\n") + "replace example.com/local => ./local\n", "go.sum": GO_SUM });
    expect(of(r, "go.mod").graph).toMatchObject({ status: "RESOLVED", reason: expect.stringMatching(/1 local replacement\(s\) are in-tree \(example\.com\/local => \.\/local\)/) });
    r = assess({ "go.work": "go 1.21\n\nuse (\n\t./svc\n)\n", "svc/go.mod": goMod("example.com/svc") });
    expect(of(r, "svc/go.mod")).toMatchObject({ status: "UNSUPPORTED", lockfile: "go.work", reason: expect.stringMatching(/go\.work\.sum, which CDAS does not evaluate/) });
    r = assess({ "go.mod": "module x\n\ngo 1.21\n" });
    expect(r).toEqual([]); // no requirements: no lock needed, recorded instead
    expect(none({ "go.mod": "module x\n\ngo 1.21\n" })).toEqual([{ manifest: "go.mod", ecosystem: "go", files: ["go.mod"], reason: "go.mod has no require directive" }]);
  });

  it("Gradle: computed project sets, non-literal includes, malformed settings / catalog / lockfile, pre-6.8 locks, unincluded projects", () => {
    let r = assess({ "settings.gradle": "file('.').eachDir { include it.name }\n", "app/build.gradle": BUILD });
    expect(of(r, "app/build.gradle")).toMatchObject({ status: "UNSUPPORTED", reason: expect.stringMatching(/uses `eachDir`, which computes the project set/) });
    r = assess({ "settings.gradle": "include project_name\n", "app/build.gradle": BUILD });
    expect(of(r, "app/build.gradle")).toMatchObject({ status: "UNSUPPORTED", reason: expect.stringMatching(/is not a string literal/) });
    r = assess({ "settings.gradle": "include 'a',\n  'app'\n", "app/build.gradle": BUILD });
    expect(of(r, "app/build.gradle")).toMatchObject({ status: "UNSUPPORTED", reason: expect.stringMatching(/continues onto the next line/) });
    r = assess({ "settings.gradle": null, "app/build.gradle": BUILD });
    expect(of(r, "app/build.gradle")).toMatchObject({ status: "MALFORMED", reason: expect.stringMatching(/changed after it was bound/) });
    r = assess({ "build.gradle": BUILD, "gradle/libs.versions.toml": "[versions\n" });
    expect(of(r, "build.gradle")).toMatchObject({ status: "MALFORMED", declaration: { status: "MALFORMED", files: ["build.gradle", "gradle/libs.versions.toml"] } });
    r = assess({ "build.gradle": BUILD, "gradle.lockfile": "not a lock line\n" });
    expect(of(r, "build.gradle")).toMatchObject({ status: "COVERED", reason: "gradle.lockfile of the root project (standalone build)", graph: { status: "MALFORMED" } });
    r = assess({ "build.gradle": BUILD, "gradle/dependency-locks/compileClasspath.lockfile": "x" });
    expect(of(r, "build.gradle")).toMatchObject({ status: "UNSUPPORTED", reason: expect.stringMatching(/pre-Gradle-6\.8/) });
    r = assess({ "settings.gradle": "include 'app'\n", "tools/build.gradle": BUILD, "tools/gradle.lockfile": GRADLE_LOCK });
    expect(of(r, "tools/build.gradle")).toMatchObject({ status: "UNSUPPORTED", reason: "tools/build.gradle is not a project of settings.gradle (not included); CDAS cannot tell which build resolves it" });
    r = assess({ "build.gradle": "plugins { id 'java' }\n// dependencies { }\n" });
    expect(r).toEqual([]); // a core plugin resolves nothing
    expect(none({ "build.gradle": "plugins { id 'java' }\n" })).toMatchObject([{ manifest: "build.gradle", reason: expect.stringMatching(/no dependencies \{ \} block, buildscript classpath or versioned plugin/) }]);
    r = assess({ "build.gradle": "plugins { id 'org.springframework.boot' version '3.2.0' }\n" });
    expect(of(r, "build.gradle")).toMatchObject({ status: "UNSUPPORTED", reason: expect.stringMatching(/plugins \{ \} block with versioned or catalog plugins/) });
    r = assess({ "build.gradle": "buildscript { repositories { mavenCentral() } }\n" });
    expect(of(r, "build.gradle")).toMatchObject({ status: "UNSUPPORTED", reason: expect.stringMatching(/a buildscript \{ \} classpath/) });
  });

  it(".NET: NU1008 is AMBIGUOUS, NU1010 MALFORMED, stale requested ranges, unknown lock versions, NuGetLockFilePath, graph defects", () => {
    let r = assess({ "Directory.Packages.props": CPM_PROPS, "Api.csproj": csproj(NEWTON) });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "AMBIGUOUS", reason: expect.stringMatching(/sets Version while central package management is on \(NU1008\)/) });
    r = assess({ "Directory.Packages.props": CPM_PROPS, "Api.csproj": csproj('<PackageReference Include="Serilog" />') });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "MALFORMED", reason: expect.stringMatching(/Serilog has no PackageVersion in Directory\.Packages\.props \(NU1010\)/) });
    r = assess({ "Directory.Packages.props": CPM_PROPS, "Api.csproj": csproj('<PackageReference Include="Newtonsoft.Json" VersionOverride="13.0.1" />'), "packages.lock.json": NEWTON_LOCK });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "MISSING", reason: expect.stringMatching(/declared as \[13\.0\.1, \) \(lockfile out of date\)/) });
    r = assess({ "Api.csproj": csproj(NEWTON), "packages.lock.json": nugetLock({}, 3) });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "MALFORMED", reason: "packages.lock.json: version 3 is not a NuGet lock version CDAS reads (1 or 2)" });
    r = assess({ "Api.csproj": csproj(NEWTON), "packages.lock.json": nugetLock({}) });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "MISSING", reason: "packages.lock.json lacks declared dependencies Newtonsoft.Json (lockfile out of date)" });
    r = assess({ "Api.csproj": csproj(NEWTON, "<NuGetLockFilePath>locks/x.json</NuGetLockFilePath>"), "packages.lock.json": NEWTON_LOCK });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "UNSUPPORTED" });
    r = assess({ "Api.csproj": csproj(NEWTON), "packages.lock.json": nugetLock({ "Newtonsoft.Json": { type: "Direct", requested: "[13.0.3, )", resolved: "13.0.3", dependencies: { "System.Memory": "4.5.5" } } }) });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "COVERED", graph: { status: "MISSING", reason: expect.stringMatching(/System\.Memory \(needed by Newtonsoft\.Json, net8\.0\)/) } });
    r = assess({ "Api.csproj": csproj(NEWTON), "packages.lock.json": nugetLock({ "Newtonsoft.Json": { type: "Weird", requested: "[13.0.3, )", resolved: "13.0.3" } }) });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "MISSING" }); // not a Direct entry: the declaration is not locked
    r = assess({ "Api.csproj": csproj(NEWTON + '<PackageReference Update="Newtonsoft.Json" Version="9" />') + "<!-- <PackageReference Include=\"Ghost\" /> -->", "packages.lock.json": NEWTON_LOCK });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "COVERED", declaration: { dependencies: ["Newtonsoft.Json"] } });
  });

  it("Python: stale and malformed locks, include lines, Pipfile, poetry graph gaps", () => {
    let r = assess({ "pyproject.toml": '[project]\nname = "app"\ndependencies = ["requests", "flask"]\n', "uv.lock": UV_LOCK });
    expect(of(r, "pyproject.toml")).toMatchObject({ status: "MISSING", reason: "uv.lock lacks declared dependencies flask (lockfile out of date)" });
    r = assess({ "pyproject.toml": "[project\n" });
    expect(of(r, "pyproject.toml")).toMatchObject({ status: "MALFORMED", declaration: { status: "MALFORMED" } });
    r = assess({ "pyproject.toml": PYPROJECT, "uv.lock": "[[package]\n" });
    expect(of(r, "pyproject.toml")).toMatchObject({ status: "MALFORMED", lockfile: "uv.lock" });
    expect(readHashedRequirements("-r base.txt\nrequests==1 --hash=sha256:ab\n")).toMatchObject({ ok: false, reason: expect.stringMatching(/"-r" makes it depend on other input/) });
    expect(readHashedRequirements("requests>=1 --hash=sha256:ab\n")).toMatchObject({ ok: false, reason: expect.stringMatching(/is not an exact == pin/) });
    expect(readHashedRequirements("requests==2.* --hash=sha256:ab\n")).toMatchObject({ ok: false });
    expect(readHashedRequirements("--index-url https://x\nRequests[socks]==2.31.0 ; python_version>'3' --hash=sha512:ab\n")).toEqual({ ok: true, value: ["requests"] });
    r = assess({ "Pipfile": '[packages]\nrequests = "*"\n', "Pipfile.lock": json({ default: { requests: { version: "==2.31.0" } }, develop: {} }) });
    expect(of(r, "Pipfile")).toMatchObject({ status: "COVERED", graph: { status: "INCONCLUSIVE" } });
    r = assess({ "Pipfile": '[packages]\nrequests = "*"\n' });
    expect(of(r, "Pipfile")).toMatchObject({ status: "MISSING" });
    const poetry = '[[package]]\nname = "requests"\nversion = "2.31.0"\n[package.dependencies]\nidna = ">=2"\nsocks = { version = "*", optional = true }\n';
    r = assess({ "pyproject.toml": '[tool.poetry]\nname = "app"\n[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "^2"\n', "poetry.lock": poetry });
    expect(of(r, "pyproject.toml")).toMatchObject({ status: "COVERED", graph: { status: "MISSING", reason: expect.stringMatching(/idna \(needed by requests\)/) } });
  });

  it("Python: a pyproject with a hashed requirements lock beside it owns that lock; the requirements file is not assessed twice", () => {
    const r = assess({ "pyproject.toml": PYPROJECT, "requirements.txt": HASHED });
    expect(r.map((c) => c.manifest)).toEqual(["pyproject.toml"]);
    expect(of(r, "pyproject.toml")).toMatchObject({ status: "COVERED", lockfile: "requirements.txt", graph: { status: "INCONCLUSIVE" } });
    const inOut = assess({ "requirements.in": "requests\nidna\n", "requirements.txt": HASHED });
    expect(inOut.map((c) => c.manifest)).toEqual(["requirements.in"]);
    expect(of(inOut, "requirements.in")).toMatchObject({ status: "COVERED", lockfile: "requirements.txt" });
  });

  it("Cargo / Composer / RubyGems: graph gaps, ambiguous references, virtual roots, platform requirements, gemspec", () => {
    let r = assess({ "Cargo.toml": CARGO_TOML, "Cargo.lock": CARGO_LOCK.replace('dependencies = ["serde"]', 'dependencies = ["serde", "libc"]') });
    expect(of(r, "Cargo.toml").graph).toMatchObject({ status: "MISSING", reason: expect.stringMatching(/libc \(needed by r 0\.1\.0\)/) });
    const two = `${CARGO_LOCK}\n[[package]]\nname = "serde"\nversion = "2.0.0"\n${REG}\n`;
    r = assess({ "Cargo.toml": CARGO_TOML, "Cargo.lock": two });
    expect(of(r, "Cargo.toml").graph.status).toBe("MALFORMED");
    r = assess({ "Cargo.toml": '[workspace]\nmembers = ["a"]\n[workspace.dependencies]\nserde = "1"\n', "Cargo.lock": CARGO_LOCK });
    expect(of(r, "Cargo.toml")).toMatchObject({ status: "COVERED", reason: expect.stringMatching(/virtual workspace root/) });
    r = assess({ "Cargo.toml": CARGO_TOML.replace("serde", "tokio"), "Cargo.lock": CARGO_LOCK });
    expect(of(r, "Cargo.toml")).toMatchObject({ status: "MISSING", reason: "Cargo.lock lacks declared dependencies tokio (lockfile out of date)" });
    r = assess({ "composer.json": COMPOSER, "composer.lock": json({ packages: [{ name: "monolog/monolog", version: "3.5.0", require: { "psr/log": "^3" } }] }) });
    expect(of(r, "composer.json")).toMatchObject({ status: "COVERED", graph: { status: "MISSING", reason: expect.stringMatching(/psr\/log \(needed by monolog\/monolog\)/) } });
    r = assess({ "composer.json": json({ require: { php: ">=8", "ext-mbstring": "*" } }) });
    expect(r).toEqual([]); // platform requirements only
    expect(none({ "composer.json": json({ require: { php: ">=8" } }) })).toMatchObject([{ manifest: "composer.json", ecosystem: "composer" }]);
    r = assess({ "Gemfile": 'source "x"\ngemspec\n', "Gemfile.lock": GEM_LOCK });
    expect(of(r, "Gemfile")).toMatchObject({ status: "COVERED", declaration: { dependencies: [], reason: expect.stringMatching(/`gemspec` takes further dependencies/) } });
    r = assess({ "Gemfile": GEMFILE, "Gemfile.lock": "GEM\n  specs:\n    rails 7\n" });
    expect(of(r, "Gemfile")).toMatchObject({ status: "MALFORMED", reason: expect.stringMatching(/unrecognised specs line/) });
  });
});

describe("5. several lockfiles and conflicting roots are AMBIGUOUS, never silently resolved", () => {
  it("npm: several locks in one directory, a member's own lock beside the root's claim, two roots claiming one member", () => {
    let r = assess({ "package.json": rootPkg(["packages/*"]), "package-lock.json": rootLock({ "packages/web": webEntry }), "yarn.lock": "# yarn\n", "packages/web/package.json": WEB });
    expect(of(r, "packages/web/package.json")).toMatchObject({ status: "AMBIGUOUS", reason: expect.stringMatching(/holds several lockfiles \(package-lock\.json, yarn\.lock\)/) });
    r = assess({ "package.json": rootPkg(["packages/*"]), "package-lock.json": rootLock({ "packages/web": webEntry }), "packages/web/package.json": WEB, "packages/web/package-lock.json": soloLock(webEntry) });
    expect(of(r, "packages/web/package.json")).toMatchObject({ status: "AMBIGUOUS", reason: expect.stringMatching(/npm uses the workspace root's lock/) });
    r = assess({ "package.json": rootPkg(["apps/**"]), "package-lock.json": rootLock({ "apps/web": webEntry }),
      "apps/package.json": rootPkg(["web"]), "apps/package-lock.json": rootLock({ web: webEntry }), "apps/web/package.json": WEB });
    expect(of(r, "apps/web/package.json")).toMatchObject({ status: "AMBIGUOUS", reason: expect.stringMatching(/claimed as a workspace by several roots/) });
    r = assess({ "package.json": WEB, "package-lock.json": soloLock(webEntry), "npm-shrinkwrap.json": soloLock(webEntry) });
    expect(of(r, "package.json")).toMatchObject({ status: "AMBIGUOUS", lockfile: null, reason: "several lockfiles beside the manifest: npm-shrinkwrap.json, package-lock.json" });
  });

  it("Gradle: two builds including one project, or two settings files in one directory", () => {
    let r = assess({ "settings.gradle": "include 'sub:app'\n", "sub/settings.gradle": "include 'app'\n", "sub/app/build.gradle": BUILD, "sub/app/gradle.lockfile": GRADLE_LOCK });
    expect(of(r, "sub/app/build.gradle")).toMatchObject({ status: "AMBIGUOUS", reason: "sub/app/build.gradle is claimed by several builds: sub/settings.gradle, settings.gradle" });
    r = assess({ "settings.gradle": "include 'app'\n", "settings.gradle.kts": 'include("app")\n', "app/build.gradle": BUILD, "app/gradle.lockfile": GRADLE_LOCK });
    expect(of(r, "app/build.gradle")).toMatchObject({ status: "UNSUPPORTED", reason: ". holds both settings.gradle and settings.gradle.kts" });
  });

  it(".NET: generic and project-named locks together, or one generic lock shared by sibling projects", () => {
    let r = assess({ "Api.csproj": csproj(NEWTON), "packages.lock.json": NEWTON_LOCK, "packages.Api.lock.json": NEWTON_LOCK });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "AMBIGUOUS", reason: "both packages.lock.json and packages.Api.lock.json exist" });
    r = assess({ "Api.csproj": csproj(NEWTON), "Tests.csproj": csproj(NEWTON), "packages.lock.json": NEWTON_LOCK });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "AMBIGUOUS", reason: expect.stringMatching(/is shared by Api\.csproj, Tests\.csproj/) });
    r = assess({ "Api.csproj": csproj(NEWTON), "Tests.csproj": csproj(NEWTON), "packages.Api.lock.json": NEWTON_LOCK, "packages.Tests.lock.json": NEWTON_LOCK });
    expect(of(r, "Api.csproj")).toMatchObject({ status: "COVERED", lockfile: "packages.Api.lock.json" });
    expect(of(r, "Tests.csproj")).toMatchObject({ status: "COVERED", lockfile: "packages.Tests.lock.json" });
  });

  it("Python: several lock formats or several pylock files beside one pyproject", () => {
    let r = assess({ "pyproject.toml": PYPROJECT, "uv.lock": UV_LOCK, "poetry.lock": '[[package]]\nname = "requests"\nversion = "2"\n' });
    expect(of(r, "pyproject.toml")).toMatchObject({ status: "AMBIGUOUS", reason: "several Python lock formats beside pyproject.toml: poetry.lock, uv.lock" });
    r = assess({ "pyproject.toml": PYPROJECT, "pylock.toml": '[[packages]]\nname = "requests"\n', "pylock.dev.toml": '[[packages]]\nname = "requests"\n' });
    expect(of(r, "pyproject.toml")).toMatchObject({ status: "AMBIGUOUS", reason: expect.stringMatching(/several pylock files/) });
    r = assess({ "pyproject.toml": PYPROJECT, "uv.lock": UV_LOCK, "requirements.txt": HASHED });
    expect(of(r, "pyproject.toml")).toMatchObject({ status: "AMBIGUOUS" });
  });
});

describe("6. files changed after binding, and file-order independence", () => {
  it("a manifest or lock that changed after binding is MALFORMED in every ecosystem", () => {
    const cases: [Record<string, string | null>, string][] = [
      [{ "package.json": WEB, "package-lock.json": null }, "package.json"],
      [{ "go.mod": goMod("x"), "go.sum": null }, "go.mod"],
      [{ "build.gradle": BUILD, "gradle.lockfile": null }, "build.gradle"],
      [{ "Api.csproj": csproj(NEWTON), "packages.lock.json": null }, "Api.csproj"],
      [{ "Api.csproj": csproj(NEWTON), "Directory.Packages.props": null }, "Api.csproj"],
      [{ "pyproject.toml": PYPROJECT, "uv.lock": null }, "pyproject.toml"],
      [{ "Cargo.toml": CARGO_TOML, "Cargo.lock": null }, "Cargo.toml"],
      [{ "composer.json": COMPOSER, "composer.lock": null }, "composer.json"],
      [{ "Gemfile": GEMFILE, "Gemfile.lock": null }, "Gemfile"],
      [{ "package.json": null }, "package.json"],
      [{ "go.mod": null }, "go.mod"],
    ];
    for (const [tree, m] of cases) {
      const c = of(assess(tree), m);
      expect(c.status, m).toBe("MALFORMED");
      expect(c.reason, m).toMatch(/changed after it was bound/);
      expect(c.graph.status, m).toBe("MALFORMED");
    }
  });

  it("the same tree in any file order gives identical evidence, across all ecosystems", () => {
    const t: Record<string, string> = {
      "package.json": rootPkg(["packages/*"]), "package-lock.json": rootLock({ "packages/web": webEntry }), "packages/web/package.json": WEB, "packages/api/package.json": WEB,
      "go.mod": goMod("x"), "go.sum": GO_SUM, "tools/go.mod": goMod("x/tools"),
      "settings.gradle": "include 'app', 'lib'\n", "app/build.gradle": BUILD, "app/gradle.lockfile": GRADLE_LOCK, "lib/build.gradle": BUILD,
      "Directory.Packages.props": CPM_PROPS, "dotnet/Api.csproj": csproj('<PackageReference Include="Newtonsoft.Json" />'), "dotnet/packages.lock.json": NEWTON_LOCK,
      "py/pyproject.toml": PYPROJECT, "py/uv.lock": UV_LOCK, "py/sub/pyproject.toml": PYPROJECT,
      "Cargo.toml": CARGO_TOML, "Cargo.lock": CARGO_LOCK, "Gemfile": GEMFILE, "Gemfile.lock": GEM_LOCK,
    };
    const keys = Object.keys(t);
    const a = assess(t);
    for (const order of [keys.slice().reverse(), [...keys.slice(7), ...keys.slice(0, 7)], keys.slice().sort((x, y) => x.length - y.length || (x < y ? 1 : -1))])
      expect(assess(t, order)).toEqual(a);
    expect(a.map((c) => `${c.manifest}:${c.status}:${c.graph.status}`)).toEqual([
      "Cargo.toml:COVERED:RESOLVED", "Gemfile:COVERED:RESOLVED", "app/build.gradle:COVERED:INCONCLUSIVE", "dotnet/Api.csproj:COVERED:RESOLVED",
      "go.mod:COVERED:RESOLVED", "lib/build.gradle:MISSING:MISSING", "packages/api/package.json:MISSING:MISSING", "packages/web/package.json:COVERED:RESOLVED",
      "py/pyproject.toml:COVERED:RESOLVED", "py/sub/pyproject.toml:UNSUPPORTED:UNSUPPORTED", "tools/go.mod:MISSING:MISSING",
    ]);
  });

  it("settings are read per assessment: a later tree never sees an earlier tree's Gradle settings", () => {
    expect(of(assess({ "settings.gradle": "include 'app'\n", "app/build.gradle": BUILD, "app/gradle.lockfile": GRADLE_LOCK }), "app/build.gradle").status).toBe("COVERED");
    expect(of(assess({ "settings.gradle": "include 'other'\n", "app/build.gradle": BUILD, "app/gradle.lockfile": GRADLE_LOCK }), "app/build.gradle").status).toBe("UNSUPPORTED");
  });
});

describe("7. scanner success does not establish coverage", () => {
  const tree = { "package.json": WEB, "package-lock.json": soloLock(webEntry), "go.mod": goMod("x"), "go.sum": GO_SUM,
    "settings.gradle": "include 'app'\n", "build.gradle": BUILD, "gradle.lockfile": GRADLE_LOCK, "app/build.gradle": BUILD, "solo/package.json": WEB };

  it("parse evidence names the exact file: the lock (go.mod for Go); a scanner parsing a different file does not count", () => {
    const cov = withParseEvidence(assess(tree), new Map([["osv-scanner", ["package-lock.json", "go.sum"]], ["trivy", ["package-lock.json"]]]));
    expect(of(cov, "package.json").lockParsed).toEqual({ status: "PARSED", file: "package-lock.json", by: ["osv-scanner", "trivy"], reason: "parsed by osv-scanner, trivy" });
    expect(of(cov, "go.mod").lockParsed).toEqual({ status: "NOT_PARSED", file: "go.mod", by: [], reason: "go.mod was not reported parsed by any completed scanner" });
    // solo/ sits under a root lock that does not claim it: the root lock being parsed is not evidence for solo/
    expect(of(cov, "solo/package.json")).toMatchObject({ status: "MISSING", lockfile: "package-lock.json" });
    expect(of(cov, "solo/package.json").lockParsed).toEqual({ status: "NOT_APPLICABLE", file: null, by: [],
      reason: "no lockfile is proven to belong to this project (MISSING); a scanner parsing another file is not evidence for it" });
  });

  it("Gate A: a parsed root lock leaves an uncovered subproject a gap; COVERED needs PARSED and RESOLVED; each fact is its own gap", () => {
    const cov = withParseEvidence(assess(tree), new Map([["trivy", ["package-lock.json", "gradle.lockfile"]]]));
    expect(of(cov, "app/build.gradle")).toMatchObject({ status: "MISSING", lockfile: "gradle.lockfile", lockParsed: { status: "NOT_APPLICABLE" } });
    const g = gateA(cov);
    expect(g.status).toBe("INCONCLUSIVE");
    expect(g.gaps).toEqual([
      "[scanner coverage] go.mod: lock parse evidence NOT_PARSED (go.mod): go.mod was not reported parsed by any completed scanner; its resolved dependencies were not checked",
      "[repository evidence] app/build.gradle: lockfile coverage MISSING (gradle.lockfile): Gradle writes one lockfile per project; gradle.lockfile covers only the project in .; its resolved dependencies cannot be checked",
      "[repository evidence] solo/package.json: lockfile coverage MISSING (package-lock.json): solo is not a workspace of package.json; its resolved dependencies cannot be checked",
      "[repository evidence] build.gradle: dependency graph INCONCLUSIVE (gradle.lockfile): gradle.lockfile records 1 resolved package(s) but no dependency edges; transitive completeness cannot be established; the review cannot account for every transitive dependency",
    ]);
    expect(g).toMatchObject({ isReady: true, blockers: [], summary: "Dependency evidence incomplete: 1 scanner-coverage gap(s) and 3 repository evidence gap(s); dependency conclusions for go.mod, app/build.gradle, solo/package.json, build.gradle are INCONCLUSIVE; the source review is not blocked" });
  });

  it("Gate A passes only when every project is COVERED, PARSED and RESOLVED; PENDING parse evidence is a gap", () => {
    const cov = assess({ "package.json": WEB, "package-lock.json": soloLock(webEntry) });
    expect(gateA(cov).gaps).toEqual(["[scanner coverage] package.json: lock parse evidence PENDING: scanner parse evidence is attached after the scans; its resolved dependencies were not checked"]);
    expect(gateA(withParseEvidence(cov, new Map([["osv-scanner", ["package-lock.json"]]])))).toMatchObject({ status: "PASS", isReady: true,
      summary: "Inventory complete: all 0 manifests reconciled; 1 project(s) COVERED, parsed and RESOLVED" });
    // a manifest reported missing a lockfile but absent from the evidence is still a gap
    const g = evaluateGateA({ declaredManifests: ["a/package.json"], inventoriedManifests: [], lockCoverage: [], missingLockfiles: ["b/go.mod"] });
    expect(g.gaps).toEqual([
      "[scanner coverage] a/package.json: declared dependency file was not parsed by any completed scanner; its dependencies were not checked",
      "[repository evidence] b/go.mod: dependency manifest has no lockfile, so its resolved dependencies cannot be checked",
    ]);
  });
});

describe("8. declared constraints are recorded as written and classified per format; a pin is never a lock", () => {
  const cls = (tree: Record<string, string>, manifest: string) =>
    Object.fromEntries((of(assess(tree), manifest).declaration.constraints ?? []).map((c) => [`${c.name}@${c.source.field}`, [c.constraint, c.class]]));

  it("npm: exact versions, ranges, dist-tags, git / workspace / file sources", () => {
    expect(cls({ "package.json": json({ dependencies: { a: "1.2.3", b: "=1.2.3", c: "^1.2.3", d: "1.2", e: "latest", f: "git+https://x/y.git#abc", g: "workspace:*", h: "file:../h", i: "user/repo", j: "npm:k@2.0.0", l: "*" } }) }, "package.json")).toEqual({
      "a@dependencies": ["1.2.3", "EXACT"], "b@dependencies": ["=1.2.3", "EXACT"], "c@dependencies": ["^1.2.3", "RANGE_OR_MINIMUM"], "d@dependencies": ["1.2", "RANGE_OR_MINIMUM"],
      "e@dependencies": ["latest", "UNSPECIFIED_OR_DYNAMIC"], "f@dependencies": ["git+https://x/y.git#abc", "UNSPECIFIED_OR_DYNAMIC"], "g@dependencies": ["workspace:*", "UNSPECIFIED_OR_DYNAMIC"],
      "h@dependencies": ["file:../h", "UNSPECIFIED_OR_DYNAMIC"], "i@dependencies": ["user/repo", "UNSPECIFIED_OR_DYNAMIC"], "j@dependencies": ["npm:k@2.0.0", "EXACT"], "l@dependencies": ["*", "UNSPECIFIED_OR_DYNAMIC"],
    });
  });

  it("Python: == and === are exact, ==x.* and ~= are ranges, a URL is dynamic; a bare Poetry version is exact", () => {
    expect(cls({ "requirements.in": "a==1.0\nb===1.0\nc==1.*\nd~=1.0\ne\nf @ https://x/f.whl\ng>=1,==1.5 ; python_version>'3'\n" }, "requirements.in")).toEqual({
      "a@requirement": ["==1.0", "EXACT"], "b@requirement": ["===1.0", "EXACT"], "c@requirement": ["==1.*", "RANGE_OR_MINIMUM"], "d@requirement": ["~=1.0", "RANGE_OR_MINIMUM"],
      "e@requirement": [null, "UNSPECIFIED_OR_DYNAMIC"], "f@requirement": ["@ https://x/f.whl", "UNSPECIFIED_OR_DYNAMIC"], "g@requirement": [">=1,==1.5 ; python_version>'3'", "EXACT"],
    });
    expect(cls({ "pyproject.toml": '[tool.poetry]\nname = "app"\n[tool.poetry.dependencies]\npython = "^3.11"\na = "1.2.3"\nb = "^1.2"\nc = { git = "https://x/c.git" }\n[tool.poetry.group.dev.dependencies]\nd = "*"\n' }, "pyproject.toml")).toEqual({
      "a@tool.poetry.dependencies": ["1.2.3", "EXACT"], "b@tool.poetry.dependencies": ["^1.2", "RANGE_OR_MINIMUM"], "c@tool.poetry.dependencies": ["git=https://x/c.git", "UNSPECIFIED_OR_DYNAMIC"],
      "d@tool.poetry.group.dev.dependencies": ["*", "UNSPECIFIED_OR_DYNAMIC"],
    });
    expect(cls({ "Pipfile": '[packages]\na = "==1.0"\nb = "*"\nc = { version = ">=2" }\n' }, "Pipfile")).toEqual({
      "a@packages": ["==1.0", "EXACT"], "b@packages": ["*", "UNSPECIFIED_OR_DYNAMIC"], "c@packages": [">=2", "RANGE_OR_MINIMUM"],
    });
  });

  it(".NET: [x] is exact, a bare version is a minimum, floating and property versions are dynamic; central versions name their source file", () => {
    const refs = '<PackageReference Include="A" Version="[1.0.0]" /><PackageReference Include="B" Version="1.0.0" /><PackageReference Include="C" Version="1.*" /><PackageReference Include="D" Version="$(DVer)" /><PackageReference Include="E" Version="[1.0,2.0)" />';
    expect(cls({ "Api.csproj": csproj(refs) }, "Api.csproj")).toEqual({
      "A@PackageReference Version": ["[1.0.0]", "EXACT"], "B@PackageReference Version": ["1.0.0", "RANGE_OR_MINIMUM"], "C@PackageReference Version": ["1.*", "UNSPECIFIED_OR_DYNAMIC"],
      "D@PackageReference Version": ["$(DVer)", "UNSPECIFIED_OR_DYNAMIC"], "E@PackageReference Version": ["[1.0,2.0)", "RANGE_OR_MINIMUM"],
    });
    const c = of(assess({ "Directory.Packages.props": CPM_PROPS, "src/Api.csproj": csproj('<PackageReference Include="Newtonsoft.Json" />') }), "src/Api.csproj");
    expect(c.declaration.constraints).toEqual([{ name: "Newtonsoft.Json", constraint: "13.0.3", class: "RANGE_OR_MINIMUM", note: "a bare version is a minimum (>= x)", source: { file: "Directory.Packages.props", field: "PackageVersion" } }]);
    expect(c).toMatchObject({ status: "MISSING", reason: expect.stringMatching(/central package versions in Directory\.Packages\.props are declarations/) });
  });

  it("Go: every require is a minimum under Minimal Version Selection; a replacement is named", () => {
    const c = of(assess({ "go.mod": goMod("x", "1.21", "\tgolang.org/x/text v0.14.0\n") + "replace golang.org/x/text => golang.org/x/text v0.15.0\n", "go.sum": GO_SUM }), "go.mod");
    expect(c.declaration.constraints).toEqual([{ name: "golang.org/x/text", constraint: "v0.14.0", class: "RANGE_OR_MINIMUM", source: { file: "go.mod", field: "require" },
      note: "minimum version: Minimal Version Selection takes the highest version any requirement names; replaced by golang.org/x/text v0.15.0 (v0.14.0)" }]);
  });

  it("Cargo, Composer and RubyGems follow their own meaning of a bare version", () => {
    expect(cls({ "Cargo.toml": '[package]\nname = "r"\n[dependencies]\na = "1.2.3"\nb = "=1.2.3"\nc = { git = "https://x/c" }\nd = { workspace = true }\n[target.\'cfg(unix)\'.dependencies]\ne = { version = "=0.1.0" }\n' }, "Cargo.toml")).toEqual({
      "a@dependencies": ["1.2.3", "RANGE_OR_MINIMUM"], "b@dependencies": ["=1.2.3", "EXACT"], "c@dependencies": ["git=https://x/c", "UNSPECIFIED_OR_DYNAMIC"],
      "d@dependencies": ["workspace = true", "UNSPECIFIED_OR_DYNAMIC"], "e@target.cfg(unix).dependencies": ["=0.1.0", "EXACT"],
    });
    expect(cls({ "composer.json": json({ require: { php: ">=8", "a/a": "1.2.3", "b/b": "^1.2", "c/c": "dev-main" } }) }, "composer.json")).toEqual({
      "a/a@require": ["1.2.3", "EXACT"], "b/b@require": ["^1.2", "RANGE_OR_MINIMUM"], "c/c@require": ["dev-main", "UNSPECIFIED_OR_DYNAMIC"],
    });
    expect(cls({ "Gemfile": "gem 'a', '1.2.3'\ngem 'b', '~> 1.2'\ngem 'c', git: 'https://x/c'\ngem 'd'\ngem 'e', '>= 1', '< 2'\n" }, "Gemfile")).toEqual({
      "a@gem": ["1.2.3", "EXACT"], "b@gem": ["~> 1.2", "RANGE_OR_MINIMUM"], "c@gem": ["git: 'https://x/c'", "UNSPECIFIED_OR_DYNAMIC"], "d@gem": [null, "UNSPECIFIED_OR_DYNAMIC"], "e@gem": [">= 1, < 2", "RANGE_OR_MINIMUM"],
    });
  });

  it("exact pins without a qualifying lock stay MISSING: the pins are recorded, the lock link and graph are not inferred from them", () => {
    let r = assess({ "requirements.txt": "requests==2.31.0\nidna==3.6\n" });
    expect(of(r, "requirements.txt")).toMatchObject({ status: "MISSING", lockfile: null, graph: { status: "MISSING" },
      reason: expect.stringMatching(/is a declaration, not a lock \(requests==2\.31\.0 carries no --hash\)/) });
    expect(of(r, "requirements.txt").declaration.constraints!.every((c) => c.class === "EXACT")).toBe(true);
    r = assess({ "package.json": WEB });
    expect(of(r, "package.json")).toMatchObject({ status: "MISSING", graph: { status: "MISSING" } });
    expect(of(r, "package.json").declaration.constraints!.map((c) => c.class)).toEqual(["EXACT", "EXACT"]);
  });

  it("evidence CDAS cannot read is UNSUPPORTED, never 'no dependencies'", () => {
    expect(of(assess({ "pyproject.toml": '[project]\nname = "a"\ndynamic = ["dependencies"]\n' }), "pyproject.toml")).toMatchObject({ status: "UNSUPPORTED", reason: expect.stringMatching(/dynamic \(computed by the build backend\)/) });
    expect(of(assess({ "requirements.txt": "-r base.txt\n" }), "requirements.txt")).toMatchObject({ status: "UNSUPPORTED", reason: expect.stringMatching(/only through includes \(base\.txt\)/) });
    expect(of(assess({ "Api.csproj": '<Project><Import Project="deps.props" /></Project>' }), "Api.csproj")).toMatchObject({ status: "UNSUPPORTED", reason: expect.stringMatching(/import further MSBuild files/) });
    const r = assess({ "requirements.txt": "git+https://x/y.git#egg=y\n-e ./local\n" });
    expect(of(r, "requirements.txt").declaration.constraints).toMatchObject([{ name: "./local", class: "UNSPECIFIED_OR_DYNAMIC" }, { name: "y", class: "UNSPECIFIED_OR_DYNAMIC" }]);
  });

  it("manifests with no declarations are recorded with the limits of the reading; they need no lockfile and are not gaps", () => {
    const tree = { "package.json": json({ name: "x", scripts: {} }), "Api.csproj": csproj(""), "pyproject.toml": '[project]\nname = "a"\n', "Gemfile": 'source "x"\n' };
    const nd = none(tree);
    expect(nd.map((n) => n.manifest)).toEqual(["Api.csproj", "Gemfile", "package.json", "pyproject.toml"]);
    expect(nd.find((n) => n.manifest === "pyproject.toml")!.reason).toMatch(/setup\.py and setup\.cfg are not assessed/);
    expect(nd.find((n) => n.manifest === "Api.csproj")!.reason).toMatch(/packages\.config is not assessed/);
    const g = evaluateGateA({ declaredManifests: [], inventoriedManifests: [], lockCoverage: [], noDependencyDeclarations: nd });
    expect(g).toMatchObject({ status: "NOT_APPLICABLE", isReady: true, gaps: [],
      summary: "Inventory check not applicable: no dependency declarations requiring resolution were found in 4 manifest(s), within the limits of CDAS's discovery for each format" });
    expect(g.limitations).toHaveLength(4);
    expect(g.limitations[0]).toMatch(/^Api\.csproj: no dependency declarations requiring resolution were found \(/);
  });
});

describe("9. Gate A: dependency evidence gaps never stop the source review; they limit dependency conclusions and stay visible", () => {
  const base = normalizePolicyConfig().config!;
  const strict = normalizePolicyConfig({ requireCompleteDependencyEvidence: true }).config!;
  const parsed = (cov: LockCoverage[]) => withParseEvidence(cov, new Map([["osv-scanner", cov.flatMap((c) => (c.lockfile !== null ? [c.lockfile, c.manifest] : [c.manifest]))]]));
  const ctx = (cov: LockCoverage[], declared: string[] = []) => ({ declaredManifests: declared, inventoriedManifests: [], lockCoverage: cov });

  it("by default every gap kind is non-blocking: Gate A is INCONCLUSIVE for dependency conclusions, isReady, no blockers", () => {
    expect(base.requireCompleteDependencyEvidence).toBe(false);
    const cov = parsed(assess({ "package.json": WEB, "build.gradle": BUILD, "gradle.lockfile": GRADLE_LOCK, "go.mod": goMod("x"), "go.sum": GO_SUM }));
    const g = evaluateGateA(ctx(cov, ["go.mod", "web/package.json"]), base);
    expect(g).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [],
      summary: "Dependency evidence incomplete: 2 scanner-coverage gap(s) and 2 repository evidence gap(s); dependency conclusions for go.mod, web/package.json, package.json, build.gradle are INCONCLUSIVE; the source review is not blocked" });
    expect(g.reasonCode).toBeUndefined();
    expect(g.gaps).toEqual([
      "[scanner coverage] go.mod: declared dependency file was not parsed by any completed scanner; its dependencies were not checked",
      "[scanner coverage] web/package.json: declared dependency file was not parsed by any completed scanner; its dependencies were not checked",
      "[repository evidence] package.json: lockfile coverage MISSING: no lockfile; its resolved dependencies cannot be checked",
      expect.stringMatching(/^\[repository evidence\] build\.gradle: dependency graph INCONCLUSIVE \(gradle\.lockfile\)/),
    ]);
    expect(g.dependencyCoverage).toEqual({ complete: false, requireComplete: false, gaps: [
      { manifest: "go.mod", kind: "SCANNER_NOT_INVENTORIED" }, { manifest: "web/package.json", kind: "SCANNER_NOT_INVENTORIED" },
      { manifest: "package.json", kind: "LOCK_MISSING" }, { manifest: "build.gradle", kind: "GRAPH_INCONCLUSIVE" },
    ] });
  });

  it("an unparsed COVERED lock is a scanner-coverage gap, also non-blocking; it is never reported as parsed", () => {
    const cov = withParseEvidence(assess({ "go.mod": goMod("x"), "go.sum": GO_SUM }), new Map());
    const g = evaluateGateA(ctx(cov), base);
    expect(g).toMatchObject({ status: "INCONCLUSIVE", isReady: true, dependencyCoverage: { complete: false, gaps: [{ manifest: "go.mod", kind: "SCANNER_LOCK_NOT_PARSED" }] } });
    expect(g.gaps).toEqual([expect.stringMatching(/^\[scanner coverage\] go\.mod: lock parse evidence NOT_PARSED/)]);
  });

  it("requireCompleteDependencyEvidence (stricter only) makes the same gaps block, as a policy decision", () => {
    const cov = parsed(assess({ "package.json": WEB }));
    const g = evaluateGateA(ctx(cov), strict);
    expect(g).toMatchObject({ status: "INCONCLUSIVE", isReady: false, reasonCode: "POLICY_BLOCKER_ENFORCED", dependencyCoverage: { complete: false, requireComplete: true },
      summary: "Dependency evidence incomplete: 0 scanner-coverage gap(s) and 1 repository evidence gap(s) block readiness because requireCompleteDependencyEvidence is set (package.json)" });
    expect(g.blockers).toEqual(g.gaps);
    expect(normalizePolicyConfig({ requireCompleteDependencyEvidence: "yes" } as never).error).toBe("requireCompleteDependencyEvidence must be a boolean");
    expect(strict.policyHash).not.toBe(base.policyHash);
  });

  it("the lockfile-parsed state (SCANNER_*) is Gate A dependency evidence: requireCompleteDependencyEvidence blocks on it, the vulnerability coverage option does not", () => {
    // User decisions 2026-10-22: "Lockfile parsed: Did the appropriate scanner or parser successfully process it?" is a Gate A state.
    const unparsedLock = withParseEvidence(assess({ "go.mod": goMod("x"), "go.sum": GO_SUM }), new Map());
    const vulnOnly = normalizePolicyConfig({ requireCompleteVulnerabilityCoverage: true }).config!;
    for (const [c, declared, kind] of [[unparsedLock, [], "SCANNER_LOCK_NOT_PARSED"], [parsed(assess({ "go.mod": goMod("x"), "go.sum": GO_SUM })), ["web/package.json"], "SCANNER_NOT_INVENTORIED"]] as const) {
      const blocked = evaluateGateA(ctx([...c], [...declared]), strict);
      expect(blocked).toMatchObject({ status: "INCONCLUSIVE", isReady: false, reasonCode: "POLICY_BLOCKER_ENFORCED", dependencyCoverage: { complete: false, requireComplete: true } });
      expect(blocked.dependencyCoverage!.gaps.map((g) => g.kind)).toEqual([kind]);
      expect(blocked.blockers).toEqual(blocked.gaps);
      const open = evaluateGateA(ctx([...c], [...declared]), vulnOnly);
      // Same evidence, no Gate A block: the vulnerability-coverage option is Gate C's.
      expect(open).toMatchObject({ status: "INCONCLUSIVE", isReady: true, blockers: [], gaps: blocked.gaps, dependencyCoverage: { complete: false, requireComplete: false } });
      expect(open.reasonCode).toBeUndefined();
    }
  });

  it("complete evidence is PASS with complete coverage; a missing graph is never reported resolved", () => {
    const cov = parsed(assess({ "package.json": WEB, "package-lock.json": soloLock(webEntry) }));
    expect(evaluateGateA(ctx(cov), base)).toMatchObject({ status: "PASS", isReady: true, dependencyCoverage: { complete: true, gaps: [] } });
    expect(of(parsed(assess({ "package.json": WEB })), "package.json").graph.status).toBe("MISSING");
    // Scanner ecosystem coverage is not a dependency evidence gap (Gate C records it: VULNERABILITY_COVERAGE_GAP_KINDS).
    expect(DEPENDENCY_GAP_KINDS).toEqual(["SCANNER_NOT_INVENTORIED", "SCANNER_LOCK_NOT_PARSED", "LOCK_MISSING", "LOCK_UNSUPPORTED", "LOCK_AMBIGUOUS", "LOCK_MALFORMED",
      "GRAPH_INCONCLUSIVE", "GRAPH_UNSUPPORTED", "GRAPH_MISSING", "GRAPH_MALFORMED"]);
  });
});
