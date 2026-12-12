/**
 * Deterministic classification for files already admitted by the shared codebase file-type allowlist
 * (doc §39 Phase A, §0A.3). Path-based only; content checks (OpenAPI detection) happen in metadata.ts.
 * Accepted formats without a dedicated language classifier remain visible as unclassified inventory entries.
 */

export type Language =
  | "typescript" | "javascript" | "python" | "csharp" | "csharp-razor" | "cpp" | "c" | "c-or-cpp-header" | "graphql" | "protobuf";

export const FILE_CLASSIFIER_VERSION = 3;

const EXT: Record<string, Language> = {
  ts: "typescript", mts: "typescript", cts: "typescript", tsx: "typescript",
  js: "javascript", mjs: "javascript", cjs: "javascript", jsx: "javascript",
  py: "python", pyi: "python", pyw: "python", ipynb: "python",
  cs: "csharp", cshtml: "csharp-razor", razor: "csharp-razor",
  cpp: "cpp", cc: "cpp", cxx: "cpp", "c++": "cpp", cp: "cpp", ixx: "cpp", cppm: "cpp",
  hpp: "cpp", hh: "cpp", hxx: "cpp", "h++": "cpp", ipp: "cpp", tpp: "cpp", inl: "cpp",
  c: "c", h: "c-or-cpp-header",
  graphql: "graphql", gql: "graphql", proto: "protobuf",
};

export type FileRole =
  | "manifest" | "lockfile" | "dockerfile" | "ci" | "config" | "test" | "cdas-declaration" | "build-metadata" | "openapi-candidate";

export interface ClassifiedFile {
  path: string; language: Language | null; roles: FileRole[]; format: string | null;
  /** Why the path is classified as test code (rule + matched path part); null when it is not. */
  test_evidence: string | null;
}

const base = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
const ext = (p: string): string => { const b = base(p); const i = b.lastIndexOf("."); return i > 0 ? b.slice(i + 1).toLowerCase() : ""; };

/** Build/project metadata formats; `parsed` says whether Stage 4a reads the format as data. */
export const BUILD_FORMATS: { format: string; test: (b: string, p: string) => boolean; parsed: boolean; language: "node" | "csharp" | "cpp" | "python" }[] = [
  { format: "package.json", test: (b) => b === "package.json", parsed: true, language: "node" },
  { format: "pyproject-toml", test: (b) => b === "pyproject.toml", parsed: false, language: "python" },
  { format: "requirements-txt", test: (b) => /^(requirements|constraints)([-_.][^/]*)?\.txt$/i.test(b), parsed: true, language: "python" },
  { format: "pipfile", test: (b) => b === "Pipfile", parsed: false, language: "python" },
  { format: "pipfile-lock", test: (b) => b === "Pipfile.lock", parsed: false, language: "python" },
  { format: "poetry-lock", test: (b) => b === "poetry.lock", parsed: false, language: "python" },
  { format: "uv-lock", test: (b) => b === "uv.lock", parsed: false, language: "python" },
  { format: "pdm-lock", test: (b) => b === "pdm.lock", parsed: false, language: "python" },
  { format: "pylock-toml", test: (b) => b === "pylock.toml", parsed: false, language: "python" },
  { format: "setup-py", test: (b) => b === "setup.py", parsed: false, language: "python" },
  { format: "setup-cfg", test: (b) => b === "setup.cfg", parsed: false, language: "python" },
  { format: "conda-environment", test: (b) => /^(environment|conda-environment)\.ya?ml$/i.test(b), parsed: false, language: "python" },
  { format: "msbuild-csproj", test: (b) => /\.(csproj|fsproj|vbproj)$/i.test(b), parsed: true, language: "csharp" },
  { format: "sln", test: (b) => /\.(sln|slnx)$/i.test(b), parsed: true, language: "csharp" },
  { format: "msbuild-props", test: (b) => /^Directory\.(Build|Packages)\.(props|targets)$/i.test(b), parsed: false, language: "csharp" },
  { format: "nuget-config", test: (b) => /^(nuget\.config|packages\.config|global\.json)$/i.test(b), parsed: false, language: "csharp" },
  { format: "cmake", test: (b) => b === "CMakeLists.txt" || /\.cmake$/i.test(b), parsed: true, language: "cpp" },
  { format: "cmake-presets", test: (b) => b === "CMakePresets.json" || b === "CMakeUserPresets.json", parsed: true, language: "cpp" },
  { format: "compile-commands", test: (b) => b === "compile_commands.json", parsed: true, language: "cpp" },
  { format: "msbuild-vcxproj", test: (b) => /\.vcxproj$/i.test(b), parsed: true, language: "cpp" },
  { format: "msbuild-vcxproj-filters", test: (b) => /\.vcxproj\.filters$/i.test(b), parsed: false, language: "cpp" },
  { format: "vcpkg", test: (b) => b === "vcpkg.json", parsed: true, language: "cpp" },
  { format: "conan-txt", test: (b) => b === "conanfile.txt", parsed: true, language: "cpp" },
  { format: "conan-py", test: (b) => b === "conanfile.py", parsed: false, language: "cpp" },
  { format: "makefile", test: (b) => /^(GNUmakefile|makefile|Makefile)$/.test(b) || /\.mk$/i.test(b), parsed: false, language: "cpp" },
  { format: "meson", test: (b) => b === "meson.build" || b === "meson_options.txt" || b === "meson.options", parsed: false, language: "cpp" },
  { format: "bazel", test: (b) => /^(BUILD|BUILD\.bazel|WORKSPACE|WORKSPACE\.bazel|MODULE\.bazel)$/.test(b), parsed: false, language: "cpp" },
  { format: "scons", test: (b) => b === "SConstruct" || b === "SConscript", parsed: false, language: "cpp" },
  { format: "premake", test: (b) => /^premake\d*\.lua$/.test(b), parsed: false, language: "cpp" },
  { format: "xmake", test: (b) => b === "xmake.lua", parsed: false, language: "cpp" },
  { format: "node-gyp", test: (b) => b === "binding.gyp", parsed: true, language: "cpp" },
];

const LOCKFILES = new Set(["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "packages.lock.json", "conan.lock", "MODULE.bazel.lock", "vcpkg-lock.json", "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "conda-lock.yml", "conda-lock.yaml"]);

/**
 * test-path-rules-v1: deterministic, path-only. Returns the evidence (rule + matched path part) or null.
 * The classification only labels files; nothing is excluded from any inventory or analysis because of it.
 */
export function testEvidence(p: string): string | null {
  const b = base(p);
  const dir = p.split("/").slice(0, -1).find((s) => /^(test|tests|__tests__|spec|specs|e2e|testing)$/i.test(s));
  if (dir !== undefined) return `test-path-rules-v1: directory segment '${dir}/' in '${p}'`;
  const rules: [RegExp, string][] = [
    [/\.(test|spec|e2e)\.[cm]?[jt]sx?$/i, "file name '*.test|spec|e2e.<js/ts ext>'"],
    [/(Tests?|Spec)\.cs$/, "file name '*Test|Tests|Spec.cs'"],
    [/^(test_.*|.*_test|.*_tests|.*_spec)\.pyi?$/i, "Python test module naming convention"],
    [/\.Tests?\.(csproj)$/i, "file name '*.Test|Tests.csproj'"],
    [/(^test_.*|_test|_tests|_unittest)\.(cpp|cc|cxx|c)$/i, "file name 'test_*|*_test|*_tests|*_unittest.<c/c++ ext>'"],
  ];
  const r = rules.find(([re]) => re.test(b));
  return r ? `test-path-rules-v1: ${r[1]} matches '${b}'` : null;
}

function isCi(p: string): boolean {
  return /^\.github\/workflows\/[^/]+\.ya?ml$/.test(p) || /^\.buildkite\//.test(p) || /^\.circleci\/config\.ya?ml$/.test(p)
    || ROOT_CI.has(p);
}
const ROOT_CI = new Set([".gitlab-ci.yml", "azure-pipelines.yml", "Jenkinsfile", ".travis.yml", "bitbucket-pipelines.yml", "appveyor.yml"]);

function isConfig(p: string): boolean {
  const b = base(p);
  return /^appsettings(\.[^.]+)?\.json$/i.test(b) || /^(web|app)\.config$/i.test(b) || /^\.env(\..+)?$/.test(b)
    || /^tsconfig(\..+)?\.json$/.test(b) || /^(\.eslintrc(\..+)?|eslint\.config\.[cm]?[jt]s)$/.test(b) || b === "launchSettings.json"
    || /^(pyproject\.toml|tox\.ini|pytest\.ini|mypy\.ini|\.flake8|\.python-version|\.pypirc)$/i.test(b)
    || b === ".npmrc" || b === ".nvmrc" || b === ".editorconfig" || b === ".clang-tidy" || b === ".clang-format";
}

/** `#!/usr/bin/python3`, `#!/usr/bin/env python`, `#!/usr/bin/env -S python3.13 -u`; matched on the first line only. */
export const PYTHON_SHEBANG = /^#![^\r\n]*?[/\s]python(?:\d+(?:\.\d+)*)?(?:\s|$)/;

/**
 * Content refinement for extension-less files the path rules leave unclassified: a Python shebang makes the
 * file Python source so it cannot fall outside Python coverage. Files with an extension are never re-labelled.
 */
export function refineByContent(f: ClassifiedFile, text: string | null): ClassifiedFile {
  if (f.language !== null || ext(f.path) !== "" || text === null) return f;
  const firstLine = text.slice(0, 256).split(/\r?\n/, 1)[0] ?? "";
  return PYTHON_SHEBANG.test(firstLine) ? { ...f, language: "python" } : f;
}

export function classifyFile(p: string): ClassifiedFile {
  const b = base(p);
  const roles: FileRole[] = [];
  let format: string | null = null;
  const build = BUILD_FORMATS.find((f) => f.test(b, p));
  if (build) { format = build.format; roles.push(build.format === "package.json" || build.format.startsWith("msbuild-csproj") || build.format === "vcpkg" || build.format.startsWith("conan") || build.language === "python" ? "manifest" : "build-metadata"); }
  if (LOCKFILES.has(b)) { roles.push("lockfile"); format ??= b; }
  if (/^Dockerfile(\..+)?$/.test(b) || /\.dockerfile$/i.test(b) || /^(docker-)?compose(\..+)?\.ya?ml$/.test(b)) roles.push("dockerfile");
  if (isCi(p)) roles.push("ci");
  if (isConfig(p)) roles.push("config");
  const test_evidence = testEvidence(p);
  if (test_evidence) roles.push("test");
  if (p === ".cdas/envelopes.json" || p === ".cdas/lexicon.json") roles.push("cdas-declaration");
  const e = ext(p);
  if ((e === "json" || e === "yaml" || e === "yml") && !roles.includes("lockfile") && !roles.includes("cdas-declaration")) roles.push("openapi-candidate");
  return { path: p, language: EXT[e] ?? null, roles: [...new Set(roles)].sort(), format, test_evidence };
}
