import { posix } from "node:path";
import { sha256Hex, logSwallowed } from "@cdas/core";
import { windowsSignalIn } from "./windows-signals.js";

/**
 * Stage 15a Discover (docs/handoff/stage-15-plan.md): reads the reviewed repository's build manifests, toolchain files, CI
 * workflows and Dockerfiles AS DATA and records every environment declaration with its exact location. Nothing is evaluated
 * or executed: CMake is tokenized (never run), MSBuild XML is matched line by line (properties are never expanded), CI
 * expressions `${{ }}` and Dockerfile ARG substitutions are recorded UNRESOLVED. A declaration inside a condition (CMake
 * if()/function()/macro(), an MSBuild Condition, a CMake preset among several) is marked `conditional`: it is evidence, never
 * a decisive pin. Resolution (precedence, defaults, conflicts) is env-resolve.ts.
 */

export const ENV_DISCOVERY_SCHEMA = "cdas.env_discovery.v1";
/** A manifest larger than this is not read; the problem is reported (never silently skipped). */
export const MAX_ENV_MANIFEST_BYTES = 1024 * 1024;

/** The bound repository view: in-scope paths (root-relative, `/`-separated) and a binding-verified text reader. */
export interface EnvSource { paths: readonly string[]; read: (path: string) => string | null }

export type EnvEcosystem = "cmake" | "make" | "dotnet" | "node" | "python";

export type DeclKind =
  | "cmake.minimum_required" | "cmake.cxx_standard" | "cmake.cxx_standard_min" | "cmake.cxx_compiler" | "cmake.toolchain_file"
  | "cmake.system_name" | "cmake.language" | "cmake.win32_executable" | "cmake.test" | "cmake.find_package" | "cmake.required_package" | "cmake.route_constraint" | "cmake.required_tool" | "cmake.fetch_content"
  | "cmake.package_manager" | "cpp.windows_include"
  | "make.cxx_standard" | "make.cxx_compiler" | "make.c_compiler" | "make.language" | "make.target_os" | "make.host_os" | "make.test" | "make.pkg_config" | "make.reconstruction_source" | "make.dynamic_evaluation" | "make.recursive_delete"
  | "dotnet.project_sdk" | "dotnet.global_json_sdk" | "dotnet.target_framework" | "dotnet.windows_ui" | "dotnet.windows_source" | "dotnet.package_reference"
  | "dotnet.lockfile" | "dotnet.test_project" | "dotnet.central_packages"
  | "node.engines" | "node.version_file" | "node.volta" | "node.package_manager" | "node.lockfile" | "node.dependencies" | "node.script" | "node.workspaces"
  | "python.manifest" | "python.lockfile" | "python.dependencies" | "python.test_config" | "python.runtime_pin" | "python.runtime_constraint"
  | "ci.setup" | "ci.runs_on" | "docker.from";

export interface EnvDeclaration {
  kind: DeclKind;
  path: string;
  /** 1-based line, or null when the format has no reliable line (a whole-file fact). */
  line: number | null;
  value: string;
  /** Declared under a condition (or one alternative among several): evidence only, never decisive. */
  conditional: boolean;
  /** Why the value cannot be evaluated as written (expression, property reference, executable manifest), or null. */
  unresolved: string | null;
  /** SHA-256 of the bound text the declaration was read from. */
  sha256: string;
}

export interface EnvUnit {
  /** `<ecosystem>:<manifest path>`. */
  id: string;
  ecosystem: EnvEcosystem;
  /** Root-relative directory ("" = repository root). */
  dir: string;
  manifest: string;
  declarations: EnvDeclaration[];
}

export interface EnvProblem { path: string; message: string }

export interface EnvDiscovery {
  schema: typeof ENV_DISCOVERY_SCHEMA;
  units: EnvUnit[];
  /** CI and Dockerfile declarations (repository-level; resolution decides which units they constrain). */
  repo_declarations: EnvDeclaration[];
  /** Build definitions CDAS has no environment generator for (explicit limitation, never ignored). */
  unsupported_build_files: string[];
  /** Source files of a language that no discovered unit covers. */
  uncovered_sources: { language: "cpp" | "csharp" | "python" | "node"; count: number; sample: string[] }[];
  problems: EnvProblem[];
}

const cmpStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const base = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
const dirOf = (p: string): string => { const d = posix.dirname(p); return d === "." ? "" : d; };
const within = (dir: string, p: string): boolean => dir === "" || p === dir || p.startsWith(`${dir}/`);
const ancestors = (dir: string): string[] => { const out = [dir]; let d = dir; while (d !== "") { d = dirOf(d); out.push(d); } return out; };
const lineAt = (text: string, index: number): number => { let n = 1; for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++; return n; };
/** Line of the first match of `re` in `text` (JSON/TOML facts are located by text search; null if not found). */
const lineOf = (text: string, re: RegExp): number | null => { const m = re.exec(text); return m === null ? null : lineAt(text, m.index); };
const EXPR = /\$\{\{|\$\(|\$\{|\$[A-Za-z_]/;

class Reader {
  readonly problems: EnvProblem[] = [];
  private cache = new Map<string, { text: string; sha256: string } | null>();
  constructor(private readonly src: EnvSource) {}
  get(path: string): { text: string; sha256: string } | null {
    if (this.cache.has(path)) return this.cache.get(path)!;
    let v: { text: string; sha256: string } | null = null;
    const t = this.src.read(path);
    if (t === null) this.problems.push({ path, message: "unreadable or a symlink; not followed, so its declarations are unknown" });
    else if (Buffer.byteLength(t, "utf8") > MAX_ENV_MANIFEST_BYTES) this.problems.push({ path, message: `larger than ${MAX_ENV_MANIFEST_BYTES} bytes; not read, so its declarations are unknown` });
    else v = { text: t.replace(/^﻿/, ""), sha256: sha256Hex(t) };
    this.cache.set(path, v);
    return v;
  }
}

function decl(kind: DeclKind, path: string, line: number | null, value: string, sha256: string, conditional = false, unresolved: string | null = null): EnvDeclaration {
  return { kind, path, line, value, conditional, unresolved, sha256 };
}

// ---------------------------------------------------------------------------------------------------------------- CMake

interface CmakeCommand { name: string; args: string[]; line: number; conditional: boolean }

/** Tokenizes CMake commands (comments, quoted and bracket arguments). Tracks if()/function()/macro() nesting. */
export function cmakeCommands(text: string, strict = false): CmakeCommand[] {
  const out: CmakeCommand[] = [];
  const n = text.length;
  let i = 0;
  let depth = 0;
  const bracketClose = (at: number): { end: number } | null => {
    // at points to '['; returns index after the matching close, or null when it is not a bracket opener.
    const m = /^\[(=*)\[/.exec(text.slice(at, at + 64));
    if (m === null) return null;
    const close = `]${m[1]}]`;
    const e = text.indexOf(close, at + m[0].length);
    if (strict && e < 0) throw new Error("Unterminated CMake bracket argument or comment");
    return { end: e < 0 ? n : e + close.length };
  };
  const skipComment = (): void => {
    const b = text[i + 1] === "[" ? bracketClose(i + 1) : null;
    if (b !== null) { i = b.end; return; }
    while (i < n && text[i] !== "\n") i++;
  };
  while (i < n) {
    const c = text[i]!;
    if (c === "#") { skipComment(); continue; }
    if (/[A-Za-z_]/.test(c)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_]/.test(text[i]!)) i++;
      const name = text.slice(start, i).toLowerCase();
      let j = i;
      while (j < n && (text[j] === " " || text[j] === "\t")) j++;
      if (text[j] !== "(") {
        if (strict) throw new Error("Expected a literal CMake command");
        continue;
      }
      i = j + 1;
      let closed = false;
      const args: string[] = [];
      let nest = 0;
      let cur = "";
      const flush = (): void => { if (cur !== "") { args.push(cur); cur = ""; } };
      while (i < n) {
        const d = text[i]!;
        if (d === "#") { flush(); skipComment(); continue; }
        if (d === '"') {
          flush(); i++;
          let s = "";
          while (i < n && text[i] !== '"') { if (text[i] === "\\" && i + 1 < n) { s += text[i + 1]; i += 2; continue; } s += text[i]; i++; }
          if (strict && i >= n) throw new Error("Unterminated CMake quoted argument");
          i++; args.push(s); continue;
        }
        if (d === "[") { const b = bracketClose(i); if (b !== null) { flush(); const m = /^\[(=*)\[/.exec(text.slice(i))!; args.push(text.slice(i + m[0].length, b.end - m[1]!.length - 2)); i = b.end; continue; } }
        if (d === "(") { nest++; cur += d; i++; continue; }
        if (d === ")") { if (nest === 0) { flush(); i++; closed = true; break; } nest--; cur += d; i++; continue; }
        if (/\s/.test(d)) { flush(); i++; continue; }
        cur += d; i++;
      }
      if (strict && !closed) throw new Error("Unterminated CMake command");
      if (name === "endif" || name === "endfunction" || name === "endmacro") depth = Math.max(0, depth - 1);
      out.push({ name, args, line: lineAt(text, start), conditional: depth > 0 });
      if (name === "if" || name === "function" || name === "macro") depth++;
      continue;
    }
    if (strict && !/\s/.test(c)) throw new Error("Unexpected text outside a CMake command");
    i++;
  }
  return out;
}

const PROJECT_KEYWORDS = new Set(["VERSION", "DESCRIPTION", "HOMEPAGE_URL", "LANGUAGES"]);

function cmakeDeclarations(path: string, text: string, sha: string, moduleFile: boolean): EnvDeclaration[] {
  const out: EnvDeclaration[] = [];
  let tested = false;
  for (const c of cmakeCommands(text)) {
    const cond = c.conditional || moduleFile;
    const d = (kind: DeclKind, value: string): void => { out.push(decl(kind, path, c.line, value, sha, cond, EXPR.test(value) ? "contains a CMake variable reference; not expanded" : null)); };
    const a = c.args;
    switch (c.name) {
      case "cmake_minimum_required": { const k = a.indexOf("VERSION"); if (k >= 0 && a[k + 1] !== undefined) d("cmake.minimum_required", a[k + 1]!); break; }
      case "set":
        if (a[0] === "CMAKE_CXX_STANDARD" && a[1] !== undefined) d("cmake.cxx_standard", a[1]);
        else if (a[0] === "CMAKE_CXX_COMPILER" && a[1] !== undefined) d("cmake.cxx_compiler", a[1]);
        else if (a[0] === "CMAKE_TOOLCHAIN_FILE" && a[1] !== undefined) d("cmake.toolchain_file", a[1]);
        else if (a[0] === "CMAKE_SYSTEM_NAME" && a[1] !== undefined) d("cmake.system_name", a[1]);
        break;
      case "set_target_properties": case "set_property": {
        const k = a.indexOf("CXX_STANDARD");
        if (k >= 0 && a[k + 1] !== undefined) d("cmake.cxx_standard", a[k + 1]!);
        break;
      }
      case "target_compile_features":
        for (const x of a) { const m = /^cxx_std_(\d+)$/.exec(x); if (m) d("cmake.cxx_standard_min", m[1]!); }
        break;
      case "project": {
        // project(<name> LANGUAGES a b ...) or the short form project(<name> a b ...); a list ends at the next keyword.
        const k = a.indexOf("LANGUAGES");
        const from = k >= 0 ? k + 1 : 1;
        const end = a.findIndex((x, i) => i >= from && PROJECT_KEYWORDS.has(x));
        const list = a.slice(from, end < 0 ? a.length : end);
        for (const l of list.length ? list : ["C", "CXX"]) d("cmake.language", l.toUpperCase());
        break;
      }
      case "enable_language": for (const l of a.filter((x) => x !== "OPTIONAL")) d("cmake.language", l.toUpperCase()); break;
      case "add_executable": if (a.includes("WIN32")) d("cmake.win32_executable", a[0] ?? "?"); break;
      case "enable_testing": case "add_test": if (!tested) { d("cmake.test", c.name); tested = true; } break;
      case "find_package":
        if (a[0] !== undefined) {
          d("cmake.find_package", a[0]);
          if (a.some(argument => argument === "REQUIRED")) d("cmake.required_package", a[0]);
        }
        break;
      case "list":
        if (["PREPEND", "APPEND"].includes(a[0] ?? "") && a[1] === "CMAKE_PREFIX_PATH") {
          for (const prefix of a.slice(2).filter(value => /^[A-Za-z]:[\\/]/.test(value))) d("cmake.route_constraint", prefix);
        }
        break;
      case "get_target_property":
        if (a[1] === "protobuf::protoc") d("cmake.required_tool", "protoc");
        break;
      case "fetchcontent_declare": case "externalproject_add": {
        const hash = a.indexOf("URL_HASH") >= 0;
        const k = a.indexOf("GIT_TAG");
        const pinned = hash || (k >= 0 && /^[0-9a-f]{40}$/i.test(a[k + 1] ?? ""));
        out.push(decl("cmake.fetch_content", path, c.line, a[0] ?? "?", sha, cond, pinned ? null : "downloads at configure time without URL_HASH or a full commit GIT_TAG; its content is not pinned"));
        break;
      }
    }
  }
  return out;
}

function presetDeclarations(path: string, text: string, sha: string, problems: EnvProblem[]): EnvDeclaration[] {
  let doc: unknown;
  try { doc = JSON.parse(text); } catch (e) { logSwallowed("env_discover.preset_declarations_failed", e, {}, "INFO");  problems.push({ path, message: `not valid JSON (${(e as Error).message}); its presets are unknown` }); return []; }
  const presets = ((doc as { configurePresets?: unknown }).configurePresets ?? []) as Array<Record<string, unknown>>;
  if (!Array.isArray(presets)) return [];
  const visible = presets.filter((p) => p && p.hidden !== true);
  const out: EnvDeclaration[] = [];
  for (const p of presets) {
    if (!p || typeof p !== "object") continue;
    const conditional = !(visible.length === 1 && visible[0] === p);
    const cv = (p.cacheVariables ?? {}) as Record<string, unknown>;
    const val = (v: unknown): string | null => typeof v === "string" ? v : (v && typeof v === "object" && typeof (v as { value?: unknown }).value === "string") ? (v as { value: string }).value : null;
    const at = lineOf(text, new RegExp(`"name"\\s*:\\s*"${String(p.name ?? "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`));
    const add = (kind: DeclKind, v: string | null): void => { if (v !== null) out.push(decl(kind, path, at, v, sha, conditional, EXPR.test(v) ? "contains a preset macro; not expanded" : null)); };
    add("cmake.cxx_standard", val(cv.CMAKE_CXX_STANDARD));
    add("cmake.cxx_compiler", val(cv.CMAKE_CXX_COMPILER));
    add("cmake.toolchain_file", typeof p.toolchainFile === "string" ? p.toolchainFile : val(cv.CMAKE_TOOLCHAIN_FILE));
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------- .NET

function msbuildDeclarations(path: string, text: string, sha: string): EnvDeclaration[] {
  const out: EnvDeclaration[] = [];
  const stack: boolean[] = [];
  const lines = text.split(/\r?\n/);
  const condNow = (): boolean => stack.some(Boolean);
  lines.forEach((l, idx) => {
    const line = idx + 1;
    const sdk = /<Project\s[^>]*\bSdk\s*=\s*"([^"]+)"/.exec(l);
    if (sdk) out.push(decl("dotnet.project_sdk", path, line, sdk[1]!, sha));
    for (const m of l.matchAll(/<(PropertyGroup|ItemGroup|Choose|When|Otherwise|Target)\b([^>]*?)(\/?)>/g))
      if (m[3] !== "/") stack.push(/\bCondition\s*=/.test(m[2]!) || m[1] === "When" || m[1] === "Otherwise" || m[1] === "Target");
    const own = /\bCondition\s*=/.test(l);
    const cond = condNow() || own;
    const el = (name: string): string | null => { const m = new RegExp(`<${name}(\\s[^>]*)?>([^<]*)</${name}>`).exec(l); return m ? m[2]!.trim() : null; };
    const add = (kind: DeclKind, value: string): void => { out.push(decl(kind, path, line, value, sha, cond, EXPR.test(value) ? "contains an MSBuild property reference; not expanded" : null)); };
    const tf = el("TargetFramework") ?? el("TargetFrameworks");
    if (tf !== null) for (const t of tf.split(";").map((s) => s.trim()).filter(Boolean)) add("dotnet.target_framework", t);
    const tfv = el("TargetFrameworkVersion");
    if (tfv !== null) add("dotnet.target_framework", `net${tfv.replace(/^v/i, "").replace(/\./g, "")}`);
    for (const ui of ["UseWPF", "UseWindowsForms"]) if ((el(ui) ?? "").toLowerCase() === "true") add("dotnet.windows_ui", ui);
    if ((el("IsTestProject") ?? "").toLowerCase() === "true") add("dotnet.test_project", "IsTestProject");
    const pr = /<PackageReference\s([^>]*)>?/.exec(l);
    const inc = pr ? /\bInclude\s*=\s*"([^"]+)"/.exec(pr[1]!) : null;
    if (pr && inc) {
      const ver = /\bVersion\s*=\s*"([^"]*)"/.exec(pr[1]!);
      add("dotnet.package_reference", `${inc[1]}${ver ? `@${ver[1]}` : ""}`);
      if (inc[1]!.toLowerCase() === "microsoft.net.test.sdk") add("dotnet.test_project", "Microsoft.NET.Test.Sdk");
    }
    for (const m of l.matchAll(/<\/(PropertyGroup|ItemGroup|Choose|When|Otherwise|Target)>/g)) { void m; stack.pop(); }
  });
  return out;
}

/** JSON with // and /* comments (global.json allows them); comments inside strings are kept. */
export function stripJsonComments(text: string): string {
  let out = "";
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (inStr) { out += c; if (c === "\\") { out += text[i + 1] ?? ""; i++; } else if (c === '"') inStr = false; continue; }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === "/" && text[i + 1] === "/") { while (i < text.length && text[i] !== "\n") i++; out += "\n"; continue; }
    if (c === "/" && text[i + 1] === "*") { const e = text.indexOf("*/", i + 2); const chunk = text.slice(i, e < 0 ? text.length : e + 2); out += chunk.replace(/[^\n]/g, " "); i = (e < 0 ? text.length : e + 2) - 1; continue; }
    out += c;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------- CI / Docker

function workflowDeclarations(path: string, text: string, sha: string): EnvDeclaration[] {
  const out: EnvDeclaration[] = [];
  const lines = text.split(/\r?\n/);
  const indent = (s: string): number => s.length - s.trimStart().length;
  const clean = (v: string): string => v.replace(/\s+#.*$/, "").trim().replace(/^["']|["']$/g, "");
  lines.forEach((l, idx) => {
    const ro = /^\s*runs-on:\s*(.+)$/.exec(l);
    if (ro) { const v = clean(ro[1]!); out.push(decl("ci.runs_on", path, idx + 1, v, sha, false, v.includes("${{") ? "GitHub Actions expression; not evaluated" : null)); }
    const u = /^(\s*)(-\s+)?uses:\s*["']?actions\/setup-(node|dotnet|python)@([^\s"'#]+)/.exec(l);
    if (!u) return;
    const stepIndent = u[2] ? indent(l) : indent(l) - 2;
    let found = false;
    for (let j = idx + 1; j < lines.length; j++) {
      const t = lines[j]!;
      if (t.trim() === "" || t.trim().startsWith("#")) continue;
      if (indent(t) <= stepIndent) break;
      const v = new RegExp(`^\\s*(${u[3]}-version(?:-file)?):\\s*(.*)$`).exec(t);
      if (!v) continue;
      const val = clean(v[2]!);
      if (val === "|" || val === ">" || val === "") {
        out.push(decl("ci.setup", path, j + 1, `${u[3]}=`, sha, false, "multi-line version list; not interpreted")); found = true; continue;
      }
      const file = v[1]!.endsWith("-file");
      out.push(decl("ci.setup", path, j + 1, `${u[3]}${file ? "-file" : ""}=${val}`, sha, false, val.includes("${{") ? "GitHub Actions expression (e.g. a matrix); not evaluated" : null));
      found = true;
    }
    if (!found) out.push(decl("ci.setup", path, idx + 1, `${u[3]}=`, sha, false, `actions/setup-${u[3]} without a version input; the runner's preinstalled version is not a declaration`));
  });
  return out;
}

function dockerDeclarations(path: string, text: string, sha: string): EnvDeclaration[] {
  const out: EnvDeclaration[] = [];
  text.split(/\r?\n/).forEach((l, idx) => {
    const m = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i.exec(l);
    if (m) out.push(decl("docker.from", path, idx + 1, m[1]!, sha, false, EXPR.test(m[1]!) ? "build ARG substitution; not evaluated" : null));
  });
  return out;
}

// ---------------------------------------------------------------------------------------------------------------- discovery

function makeDeclarations(path: string, text: string, sha: string): EnvDeclaration[] {
  const out: EnvDeclaration[] = [];
  const lines = text.split(/\r?\n/);
  const seenTargets = new Set<string>();
  let conditionalDepth = 0;
  lines.forEach((raw, idx) => {
    const line = idx + 1;
    const stripped = raw.replace(/#.*$/, "");
    const startsCondition = /^\s*(?:ifeq|ifneq|ifdef|ifndef)\b/i.test(stripped);
    const endsCondition = /^\s*endif\b/i.test(stripped);
    const conditional = conditionalDepth > 0 || startsCondition || endsCondition;
    if (!stripped.trim()) { if (endsCondition) conditionalDepth = Math.max(0, conditionalDepth - 1); return; }
    if (startsCondition) {
      const hostCondition = /\bOS\b[\s,)]+(?:Windows_NT|windows|win32|Linux|Darwin)\b|\b(?:Windows_NT|windows|win32|Linux|Darwin)\b[\s,(]+\bOS\b/i.exec(stripped);
      if (hostCondition) {
        const value = /Windows_NT|windows|win32/i.test(hostCondition[0]) ? "windows" : /darwin/i.test(hostCondition[0]) ? "darwin" : "linux";
        out.push(decl("make.host_os", path, line, value, sha, true, "Make conditional selects a host-OS branch; this does not establish the target OS"));
      }
    }
    if (/\$\((?:shell|file|eval)\b|\$\{(?:shell|file|eval)\b|^[^#]*!=/.test(raw)) out.push(decl("make.dynamic_evaluation", path, line, "parse-time dynamic or side-effect-capable Make evaluation", sha, false, "Static evidence only; GNU Make evaluation is audited in the isolated worker"));
    if (/\brm\s+.*-[a-z]*r[a-z]*f/i.test(stripped) || /\brm\s+.*-[a-z]*f[a-z]*r/i.test(stripped) || /\brmdir\s+\/s/i.test(stripped)) out.push(decl("make.recursive_delete", path, line, stripped.trim(), sha, false, "Cleanup scope is verified against disposable audit workspaces"));
    for (const m of stripped.matchAll(/-std=(?:c|gnu)\+\+(98|11|14|17|20|23)\b/g)) {
      out.push(decl("make.cxx_standard", path, line, m[1]!, sha, conditional));
    }
    const compiler = /^\s*(CXX|CC)\s*[:+?]?=\s*([^\s#]+)/i.exec(stripped);
    if (compiler) {
      const variable = compiler[1]!.toUpperCase();
      const value = compiler[2]!;
      out.push(decl(variable === "CXX" ? "make.cxx_compiler" : "make.c_compiler", path, line, value, sha, conditional, EXPR.test(value) ? "contains a Make variable reference; not expanded" : null));
      if (variable === "CXX" && !EXPR.test(value)) out.push(decl("make.language", path, line, "C++", sha, conditional));
      const compilerTarget = !EXPR.test(value) ? makeTargetOs(value) : null;
      if (compilerTarget) out.push(decl("make.target_os", path, line, compilerTarget, sha, conditional));
    }
    const targetOsAssignment = /^\s*(?:TARGET_OS|TARGET_PLATFORM|TARGET_TRIPLE|CROSS_COMPILE)\s*[:+?]?=\s*([^\s#]+)/i.exec(stripped);
    if (targetOsAssignment) {
      const value = targetOsAssignment[1]!;
      const os = makeTargetOs(value);
      if (os) out.push(decl("make.target_os", path, line, os, sha, conditional, EXPR.test(value) ? "contains a Make variable reference; not expanded" : null));
    }
    const platformFlags = /^\s*(?:CFLAGS|CXXFLAGS|CPPFLAGS|LDFLAGS)\s*[:+?]?=\s*(.*)$/i.exec(stripped)?.[1] ?? "";
    if (/^\s*CXXFLAGS\s*[:+?]?=/i.test(stripped) || /-std=(?:c|gnu)\+\+\d+\b/i.test(stripped)) {
      out.push(decl("make.language", path, line, "C++", sha, conditional));
    }
    for (const [pattern, os] of [[/(?:mingw|windows|win32|w64)/i, "windows"], [/(?:linux|gnu-linux)/i, "linux"], [/(?:darwin|apple-darwin)/i, "darwin"]] as const) {
      if (pattern.test(platformFlags) && /(?:--target=|\b(?:TARGET_TRIPLE|CROSS_COMPILE)\s*=)/i.test(platformFlags)) out.push(decl("make.target_os", path, line, os, sha, conditional));
    }
    if (/(?:-D\s*_?WIN(?:32|64)\b|-mwindows\b)/i.test(platformFlags)) out.push(decl("make.target_os", path, line, "windows", sha, conditional));
    else if (/-D\s*__linux__\b/i.test(platformFlags)) out.push(decl("make.target_os", path, line, "linux", sha, conditional));
    else if (/-D\s*__APPLE__\b/i.test(platformFlags)) out.push(decl("make.target_os", path, line, "darwin", sha, conditional));
    const hostOs = /^\s*OS\s*[:+?]?=\s*(Windows_NT|Linux|Darwin)\s*$/i.exec(stripped);
    if (hostOs) out.push(decl("make.host_os", path, line, hostOs[1]!.toLowerCase() === "windows_nt" ? "windows" : hostOs[1]!.toLowerCase(), sha, conditional));
    const testTarget = /^\s*(test|check)\s*:(?!=)/.exec(stripped);
    if (testTarget && !seenTargets.has(testTarget[1]!)) {
      seenTargets.add(testTarget[1]!);
      out.push(decl("make.test", path, line, testTarget[1]!, sha, conditional));
    }
    if (/\bpkg-config\b/.test(stripped)) {
      out.push(decl("make.pkg_config", path, line, "pkg-config", sha, false, "pkg-config native dependency discovery is not provisioned in the offline container"));
    }
    if (endsCondition) conditionalDepth = Math.max(0, conditionalDepth - 1);
    else if (startsCondition) conditionalDepth++;
  });
  return out;
}

function makeTargetOs(value: string): "windows" | "linux" | "darwin" | null {
  if (/^(?:windows|win32|win64|mingw|(?:[^-]+-)*w64(?:-[^-]+)*)$/i.test(value) || /(?:mingw|windows|win32|w64)/i.test(value)) return "windows";
  if (/linux|gnu-linux/i.test(value)) return "linux";
  if (/darwin|apple/i.test(value)) return "darwin";
  return null;
}

const UNSUPPORTED_BUILD = /^(meson\.build|configure\.ac|cargo\.toml|go\.mod|pom\.xml|build\.gradle(\.kts)?|workspace(\.bazel)?|module\.bazel|build\.bazel|sconstruct|premake\d*\.lua|.*\.vcxproj|.*\.vcproj)$/i;
const SOURCE_LANG: [RegExp, EnvDiscovery["uncovered_sources"][number]["language"], readonly EnvEcosystem[]][] = [
  [/\.(c|cc|cpp|cxx|h|hh|hpp|hxx|ipp)$/i, "cpp", ["cmake", "make"]],
  [/\.(cs|fs|vb)$/i, "csharp", ["dotnet"]],
  [/\.(py|pyi)$/i, "python", ["python"]],
  [/\.(js|mjs|cjs|ts|mts|cts|jsx|tsx)$/i, "node", ["node"]],
];
const PY_MANIFEST = /^(pyproject\.toml|setup\.py|setup\.cfg|pipfile)$/i;
const PY_REQUIREMENTS = /^requirements[^/]*\.txt$/i;

export function uncoveredPaths(paths: readonly string[], units: readonly { ecosystem: EnvEcosystem; dir?: string; id?: string }[], ecosystem: EnvEcosystem): string[] {
  const mapping = SOURCE_LANG.find(([, , ecos]) => ecos.includes(ecosystem));
  if (!mapping) return [];
  const [re, , ecos] = mapping;
  const dirs = units.filter((u) => ecos.includes(u.ecosystem)).map((u) => {
    if (u.dir !== undefined) return u.dir;
    const p = u.id?.slice(u.id.indexOf(":") + 1) ?? "";
    return p && p !== "(inferred)" ? dirOf(p) : "";
  });
  const dotnetDirs = paths.filter((q) => /\.(cs|fs|vb)proj$/i.test(q)).map(dirOf);
  return paths.filter((p) => re.test(p) && !dirs.some((d) => within(d, p)) && !isGeneratedPath(p, dotnetDirs));
}

/** The bin and obj folders of .NET projects: output of an earlier build, which a new build must not start from (the files may be Windows-built and not writable by the container user). */
export function dotnetBuildOutputPaths(paths: readonly string[]): string[] {
  const dirs = paths.filter((q) => /.(cs|fs|vb)proj$/i.test(q)).map(dirOf);
  return paths.filter((p) => { const segs = p.split("/"); return segs.slice(0, -1).some((s, i) => (s === "bin" || s === "obj") && dirs.some((d) => within(d, segs.slice(0, i).join("/") + "/x"))); });
}

/** Files a build or package manager wrote, not the project's own scripts: dependency folders, and bin/obj output below a .NET project. */
function isGeneratedPath(p: string, dotnetDirs: readonly string[]): boolean {
  const segs = p.split("/");
  if (segs.slice(0, -1).some((s) => s === "node_modules" || s === "site-packages" || s === "__pycache__")) return true;
  return segs.slice(0, -1).some((s, i) => (s === "bin" || s === "obj") && dotnetDirs.some((d) => within(d, segs.slice(0, i).join("/") + "/x")));
}

export function discoverEnvironment(src: EnvSource): EnvDiscovery {
  const r = new Reader(src);
  const paths = [...src.paths].sort(cmpStr);
  const units: EnvUnit[] = [];
  const unit = (ecosystem: EnvEcosystem, manifest: string, dir: string): EnvUnit => {
    const u: EnvUnit = { id: `${ecosystem}:${manifest}`, ecosystem, dir, manifest, declarations: [] };
    units.push(u);
    return u;
  };
  const files = (re: RegExp): string[] => paths.filter((p) => re.test(base(p)));

  // CMake: one unit per top-most CMakeLists.txt; every CMake file below it contributes.
  const lists = files(/^CMakeLists\.txt$/);
  // Directory nesting alone does not establish CMake ownership. A repository
  // can contain an unrelated project under a parent directory, so only a
  // literal add_subdirectory declaration joins a nested CMake manifest to its
  // parent. Dynamic declarations remain unresolved elsewhere in discovery.
  const cmakeChildren = new Map<string, Set<string>>();
  const cmakeParents = new Map<string, Set<string>>();
  for (const manifest of lists) {
    const source = r.get(manifest);
    if (!source) continue;
    for (const command of cmakeCommands(source.text)) {
      if (command.name !== "add_subdirectory" || command.conditional || !command.args[0]) continue;
      const child = command.args[0]!;
      if (EXPR.test(child) || child.startsWith("/") || /^[A-Za-z]:/.test(child)) continue;
      const target = posix.normalize(posix.join(dirOf(manifest), child, "CMakeLists.txt"));
      if (!lists.includes(target) || target === manifest || target === ".." || target.startsWith("../")) continue;
      const parents = cmakeParents.get(target) ?? new Set<string>();
      parents.add(manifest);
      cmakeParents.set(target, parents);
    }
  }
  for (const [child, parents] of cmakeParents) {
    if (parents.size !== 1) {
      r.problems.push({ path: child, message: `CMake manifest has multiple possible parents (${[...parents].sort(cmpStr).join(", ")}); ownership is unresolved` });
      continue;
    }
    const parent = [...parents][0]!;
    const children = cmakeChildren.get(parent) ?? new Set<string>();
    children.add(child);
    cmakeChildren.set(parent, children);
  }
  const claimedCmakeManifests = new Set([...cmakeChildren.values()].flatMap(children => [...children]));
  const cmakeRoots = lists.filter(manifest => !claimedCmakeManifests.has(manifest));
  if (lists.length > 0 && cmakeRoots.length === 0) {
    r.problems.push({ path: lists[0]!, message: "CMake subdirectory declarations form a cycle; project ownership remains unresolved" });
    cmakeRoots.push(...lists);
    cmakeChildren.clear();
  }
  const separateCmakeRoots = new Map(cmakeRoots.map(manifest => [manifest, dirOf(manifest)]));
  for (const top of cmakeRoots) {
    const u = unit("cmake", top, dirOf(top));
    const ownedManifests = new Set<string>([top]);
    const pending = [top];
    while (pending.length) {
      for (const child of cmakeChildren.get(pending.pop()!) ?? []) if (!ownedManifests.has(child)) { ownedManifests.add(child); pending.push(child); }
    }
    const separatelyOwned = [...separateCmakeRoots].filter(([manifest, dir]) => manifest !== top && dir !== "" && within(u.dir, dir)).map(([, dir]) => dir);
    const pathsForProject = paths.filter(path => within(u.dir, path) && !separatelyOwned.some(dir => within(dir, path)));
    for (const p of pathsForProject) {
      const b = base(p);
      const isList = b === "CMakeLists.txt";
      if (isList && ownedManifests.has(p) || !isList && /\.cmake$/i.test(b)) { const f = r.get(p); if (f) u.declarations.push(...cmakeDeclarations(p, f.text, f.sha256, !isList)); }
      else if (/^CMake(User)?Presets\.json$/.test(b)) { const f = r.get(p); if (f) u.declarations.push(...presetDeclarations(p, f.text, f.sha256, r.problems)); }
      else if (/^(vcpkg\.json|conanfile\.(txt|py))$/i.test(b)) { const f = r.get(p); if (f) u.declarations.push(decl("cmake.package_manager", p, null, b, f.sha256, false, `${b} dependencies have no Stage 15 generator yet`)); }
      else if (/\.(c|cc|cpp|cxx|h|hh|hpp|hxx|rc)$/i.test(b)) {
        const f = r.get(p);
        if (f && /^\s*#\s*include\s*[<"]windows\.h[>"]/im.test(f.text)) u.declarations.push(decl("cpp.windows_include", p, lineOf(f.text, /^\s*#\s*include\s*[<"]windows\.h[>"]/im), "windows.h", f.sha256, true));
      }
    }
  }

  // GNU Make: discover definitions recursively in the bound repository view.
  // An outer Makefile owns its descendant tree; nested definitions remain
  // visible to GNU Make through sub-make and must not replace the root build.
  const cmakeDirs = units.filter((u) => u.ecosystem === "cmake").map((u) => u.dir);
  const makeByDir = new Map<string, string>();
  const makeNamePriority = ["GNUmakefile", "makefile", "Makefile"];
  for (const p of files(/^(?:GNUmakefile|[Mm]akefile)$/)) {
    const d = dirOf(p);
    if (cmakeDirs.some((cd) => within(cd, d))) continue;
    const existing = makeByDir.get(d);
    if (!existing || makeNamePriority.indexOf(base(p)) < makeNamePriority.indexOf(base(existing))) makeByDir.set(d, p);
  }
  const makeFiles = [...makeByDir.values()].sort(cmpStr);
  const makeRoots = makeFiles.filter((p) => !makeFiles.some((q) => q !== p && dirOf(q) !== dirOf(p) && within(dirOf(p), dirOf(q))));
  for (const top of makeRoots) {
    const u = unit("make", top, dirOf(top));
    // Export every descendant Makefile with its own bound path and digest;
    // GNU Make may enter these through recursive make or included definitions.
    for (const p of makeFiles.filter((candidate) => within(u.dir, dirOf(candidate)))) {
      const f = r.get(p);
      if (f) u.declarations.push(...makeDeclarations(p, f.text, f.sha256));
    }
    for (const p of paths.filter((x) => within(u.dir, x))) {
      const b = base(p);
      const sourceLanguage = /\.c$/.test(b) ? "C"
        : /\.(?:cc|cpp|cxx|c\+\+)$/i.test(b) || /\.C$/.test(b) ? "C++"
          : /\.m$/i.test(b) ? "Objective-C"
            : /\.mm$/i.test(b) ? "Objective-C++" : null;
      if (sourceLanguage) {
        const source = r.get(p);
        if (source) u.declarations.push(decl("make.language", p, null, sourceLanguage, source.sha256));
      }
      if (/\.(c|cc|cpp|cxx|h|hh|hpp|hxx|rc)$/i.test(b)) {
        const g = r.get(p);
        if (g && /^\s*#\s*include\s*[<"]windows\.h[>"]/im.test(g.text)) u.declarations.push(decl("cpp.windows_include", p, lineOf(g.text, /^\s*#\s*include\s*[<"]windows\.h[>"]/im), "windows.h", g.sha256, true));
      }
    }
  }

  // .NET: one unit per project file; global.json / Directory.Build.props / Directory.Packages.props from its directory upward.
  for (const proj of files(/\.(csproj|fsproj|vbproj)$/i)) {
    const u = unit("dotnet", proj, dirOf(proj));
    const f = r.get(proj);
    if (f) u.declarations.push(...msbuildDeclarations(proj, f.text, f.sha256));
    // Obvious Windows-only code makes this a Windows project even when the project file does not say so.
    for (const p of paths.filter((x) => /\.(cs|vb|fs)$/i.test(x) && within(u.dir, x))) {
      const g = r.get(p);
      const hit = g ? windowsSignalIn(g.text) : null;
      if (g && hit) { u.declarations.push(decl("dotnet.windows_source", p, hit.line, hit.signal.label, g.sha256)); break; }
    }
    for (const a of ancestors(u.dir)) {
      const at = (n: string): string => (a === "" ? n : `${a}/${n}`);
      if (paths.includes(at("Directory.Build.props"))) { const g = r.get(at("Directory.Build.props")); if (g) u.declarations.push(...msbuildDeclarations(at("Directory.Build.props"), g.text, g.sha256).filter((d) => d.kind !== "dotnet.project_sdk")); break; }
    }
    for (const a of ancestors(u.dir)) {
      const at = (n: string): string => (a === "" ? n : `${a}/${n}`);
      if (paths.includes(at("Directory.Packages.props"))) { const g = r.get(at("Directory.Packages.props")); if (g) u.declarations.push(decl("dotnet.central_packages", at("Directory.Packages.props"), null, "Directory.Packages.props", g.sha256)); break; }
    }
    for (const a of ancestors(u.dir)) {
      const gj = a === "" ? "global.json" : `${a}/global.json`;
      if (!paths.includes(gj)) continue;
      const g = r.get(gj);
      if (g) {
        type GlobalJson = { sdk?: { version?: unknown; rollForward?: unknown; allowPrerelease?: unknown; paths?: unknown } };
        let doc: GlobalJson | null = null;
        let parseFailure: string | null = null;
        try { doc = JSON.parse(stripJsonComments(g.text)) as GlobalJson; } catch (e) { logSwallowed("env_discover.at_failed", e, {}, "INFO");
          parseFailure = `global.json is invalid JSON: ${(e as Error).message}`;
          r.problems.push({ path: gj, message: `${parseFailure}; its SDK selection is unresolved` });
        }
        const sdk = doc?.sdk;
        const malformedRollForward = sdk?.rollForward !== undefined && typeof sdk.rollForward !== "string";
        const rollForwardWithoutVersion = sdk?.rollForward !== undefined && typeof sdk.version !== "string" && sdk.rollForward !== "latestMajor";
        if (parseFailure || (sdk !== undefined && (typeof sdk !== "object" || sdk === null || Array.isArray(sdk))) || sdk?.version !== undefined || sdk?.paths !== undefined || malformedRollForward || rollForwardWithoutVersion) {
          const v = sdk?.version;
          const rf = typeof sdk?.rollForward === "string" ? `;rollForward=${sdk.rollForward}` : "";
          const ap = typeof sdk?.allowPrerelease === "boolean" ? `;allowPrerelease=${sdk.allowPrerelease}` : "";
          let unresolved = parseFailure;
          if (!unresolved && (sdk === undefined || typeof sdk !== "object" || sdk === null || Array.isArray(sdk))) unresolved = "global.json sdk must be an object";
          else if (!unresolved && sdk?.paths !== undefined) unresolved = "global.json sdk.paths changes SDK search locations and is not supported by the approved global SDK artifacts";
          else if (!unresolved && sdk?.version !== undefined && typeof v !== "string") unresolved = "global.json sdk.version must be an exact string";
          else if (!unresolved && sdk?.rollForward !== undefined && typeof sdk.rollForward !== "string") unresolved = "global.json sdk.rollForward must be a string";
          else if (!unresolved && sdk?.rollForward !== undefined && typeof sdk.version !== "string" && sdk.rollForward !== "latestMajor") unresolved = "global.json sdk.rollForward requires sdk.version unless rollForward is latestMajor";
          else if (!unresolved && sdk?.allowPrerelease !== undefined && typeof sdk.allowPrerelease !== "boolean") unresolved = "global.json sdk.allowPrerelease must be a boolean";
          const value = typeof v === "string" ? `${v}${rf}${ap}` : "(sdk version unspecified)";
          u.declarations.push(decl("dotnet.global_json_sdk", gj, lineOf(g.text, typeof v === "string" ? /"version"/ : /"paths"/), value, g.sha256, false, unresolved));
        }
      }
      break;
    }
    const lock = u.dir === "" ? "packages.lock.json" : `${u.dir}/packages.lock.json`;
    if (paths.includes(lock)) { const g = r.get(lock); if (g) u.declarations.push(decl("dotnet.lockfile", lock, null, "packages.lock.json", g.sha256)); }
  }

  // Node: one unit per package.json.
  const NODE_LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"];
  const dotnetProjectDirs = paths.filter((q) => /\.(cs|fs|vb)proj$/i.test(q)).map(dirOf);
  for (const pj of files(/^package\.json$/).filter((p) => !isGeneratedPath(p, dotnetProjectDirs))) {
    const u = unit("node", pj, dirOf(pj));
    const f = r.get(pj);
    if (!f) continue;
    let doc: Record<string, unknown> | null = null;
    try { doc = JSON.parse(f.text) as Record<string, unknown>; } catch (e) { logSwallowed("env_discover.at_failed_2", e, {}, "INFO");  r.problems.push({ path: pj, message: `not valid JSON (${(e as Error).message}); its declarations are unknown` }); continue; }
    const add = (kind: DeclKind, value: string, key: RegExp): void => { u.declarations.push(decl(kind, pj, lineOf(f.text, key), value, f.sha256)); };
    const engines = doc.engines as Record<string, unknown> | undefined;
    if (typeof engines?.node === "string") add("node.engines", engines.node, /"engines"/);
    if (typeof doc.packageManager === "string") add("node.package_manager", doc.packageManager, /"packageManager"/);
    const volta = doc.volta as Record<string, unknown> | undefined;
    if (typeof volta?.node === "string") add("node.volta", volta.node, /"volta"/);
    const deps = ["dependencies", "devDependencies", "optionalDependencies"].reduce((s, k) => s + Object.keys((doc![k] as object | undefined) ?? {}).length, 0);
    if (deps > 0) add("node.dependencies", String(deps), /"(dev|optional)?[dD]ependencies"/);
    if (doc.workspaces !== undefined) add("node.workspaces", JSON.stringify(doc.workspaces), /"workspaces"/);
    const scripts = (doc.scripts ?? {}) as Record<string, unknown>;
    for (const s of ["build", "test"]) if (typeof scripts[s] === "string") add("node.script", `${s}=${scripts[s] as string}`, new RegExp(`"${s}"\\s*:`));
    for (const l of NODE_LOCKS) { const lp = u.dir === "" ? l : `${u.dir}/${l}`; if (paths.includes(lp)) { const g = r.get(lp); if (g) u.declarations.push(decl("node.lockfile", lp, null, l, g.sha256)); } }
    for (const a of ancestors(u.dir)) {
      const vf = [".nvmrc", ".node-version"].map((n) => (a === "" ? n : `${a}/${n}`)).find((x) => paths.includes(x));
      if (vf === undefined) continue;
      const g = r.get(vf);
      if (g) { const v = g.text.split(/\r?\n/).map((s) => s.replace(/#.*/, "").trim()).filter(Boolean); u.declarations.push(decl("node.version_file", vf, 1, v.join(" "), g.sha256, false, v.length === 1 ? null : "not exactly one version")); }
      break;
    }
  }

  // Python: one unit per directory with a project manifest; requirements-only directories when no ancestor is a unit.
  const pyDirs = [...new Set(files(PY_MANIFEST).map(dirOf))].sort(cmpStr);
  const reqOnly = [...new Set(files(PY_REQUIREMENTS).map(dirOf))].filter((d) => !pyDirs.some((p) => within(p, d)));
  for (const d of [...pyDirs, ...reqOnly].sort(cmpStr)) {
    const names = paths.filter((p) => dirOf(p) === d).map(base);
    const manifest = ["pyproject.toml", "setup.py", "setup.cfg", "Pipfile"].find((n) => names.includes(n)) ?? names.filter((n) => PY_REQUIREMENTS.test(n)).sort(cmpStr)[0]!;
    const at = (n: string): string => (d === "" ? n : `${d}/${n}`);
    const u = unit("python", at(manifest), d);
    for (const n of names.sort(cmpStr)) {
      const p = at(n);
      if (PY_MANIFEST.test(n) || PY_REQUIREMENTS.test(n)) { const g = r.get(p); if (g) u.declarations.push(decl("python.manifest", p, null, n, g.sha256, false, n === "setup.py" ? "setup.py is executable code; its metadata is not read" : null)); }
      if (/^(pylock(?:\.[^.]+)?\.toml|uv\.lock|poetry\.lock|pipfile\.lock)$/i.test(n)) { const g = r.get(p); if (g) u.declarations.push(decl("python.lockfile", p, null, n, g.sha256)); }
      if (/^(pytest\.ini|conftest\.py|tox\.ini)$/i.test(n)) { const g = r.get(p); if (g) u.declarations.push(decl("python.test_config", p, null, n, g.sha256)); }
      if (PY_REQUIREMENTS.test(n)) {
        const g = r.get(p);
        if (!g) continue;
        const reqs = g.text.split(/\r?\n/).map((s) => s.replace(/\s+#.*$/, "").trim()).filter((s) => s !== "" && !s.startsWith("#"));
        const lines = reqs.filter((s) => !s.startsWith("-"));
        if (lines.length) u.declarations.push(decl("python.dependencies", p, null, String(lines.length), g.sha256));
        if (lines.length && g.text.includes("--hash=") && lines.every((s) => /--hash=/.test(s) || s.endsWith("\\"))) u.declarations.push(decl("python.lockfile", p, null, `${n} (hashed)`, g.sha256));
      }
      if (n === "pyproject.toml") {
        const g = r.get(p);
        if (!g) continue;
        if (/^\s*\[tool\.pytest\.ini_options\]/m.test(g.text)) u.declarations.push(decl("python.test_config", p, lineOf(g.text, /^\s*\[tool\.pytest\.ini_options\]/m), "[tool.pytest.ini_options]", g.sha256));
        const m = /^\s*dependencies\s*=\s*\[([^\]]*)\]/m.exec(g.text);
        if (m && /["']/.test(m[1]!)) u.declarations.push(decl("python.dependencies", p, lineAt(g.text, m.index), String((m[1]!.match(/["'][^"']+["']/g) ?? []).length), g.sha256));
        const poetryMatch = /^\s*\[tool\.poetry\.dependencies\]\s*$/m.exec(g.text);
        if (poetryMatch) {
          const after = g.text.slice(poetryMatch.index + poetryMatch[0].length);
          const nextSec = /^\s*\[/m.exec(after);
          const body = nextSec ? after.slice(0, nextSec.index) : after;
          if (/^\s*(?!python\s*=)[A-Za-z0-9_.-]+\s*=/m.test(body)) {
            u.declarations.push(decl("python.dependencies", p, lineAt(g.text, poetryMatch.index), "[tool.poetry.dependencies]", g.sha256));
          }
        }
      }
    }
  }

  // Bare-script units (Node and Python only)
  for (const eco of ["node", "python"] as const) {
    // Loose .py files beside a real project of another ecosystem (e.g. a Node project with a helper script) are tooling, not a
    // second project: no phantom Python unit. They stay bound and are still reported as uncovered source below.
    if (eco === "python" && units.some((u) => u.ecosystem !== "python" && u.manifest !== "(inferred)")) continue;
    if (uncoveredPaths(paths, units, eco).length > 0) {
      unit(eco, "(inferred)", "");
    }
  }

  // When bound C/C++ sources have no CMake or Make definition, export an
  // explicit inferred unit. Stage 15 may reconstruct a minimal Makefile in
  // the disposable worker; the source files remain the evidence for it.
  const cppSources = paths.filter((p) => /\.(?:c|cc|cpp|cxx|c\+\+|m|mm)$/i.test(p));
  if (cppSources.length && !units.some((u) => u.ecosystem === "cmake" || u.ecosystem === "make")) {
    const inferred = unit("make", "(inferred)", "");
    for (const source of cppSources) {
      const f = r.get(source);
      if (f) inferred.declarations.push(decl("make.reconstruction_source", source, null, source, f.sha256));
    }
  }

  // Repository-level: CI workflows and Dockerfiles.
  const repo: EnvDeclaration[] = [];
  for (const p of paths.filter((x) => /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(x))) { const f = r.get(p); if (f) repo.push(...workflowDeclarations(p, f.text, f.sha256)); }
  for (const p of paths.filter((x) => /^(dockerfile|.+\.dockerfile|dockerfile\..+)$/i.test(base(x)))) { const f = r.get(p); if (f) repo.push(...dockerDeclarations(p, f.text, f.sha256)); }

  const unsupported = paths.filter((p) => UNSUPPORTED_BUILD.test(base(p)));
  const uncovered: EnvDiscovery["uncovered_sources"] = [];
  for (const [re, language, ecos] of SOURCE_LANG) {
    const dirs = units.filter((u) => ecos.includes(u.ecosystem)).map((u) => u.dir);
    const miss = paths.filter((p) => re.test(p) && !dirs.some((d) => within(d, p)));
    if (miss.length) uncovered.push({ language, count: miss.length, sample: miss.slice(0, 10) });
  }

  const order = (a: EnvDeclaration, b: EnvDeclaration): number => cmpStr(a.path, b.path) || (a.line ?? 0) - (b.line ?? 0) || cmpStr(a.kind, b.kind) || cmpStr(a.value, b.value);
  for (const u of units) u.declarations.sort(order);
  units.sort((a, b) => cmpStr(a.id, b.id));
  return {
    schema: ENV_DISCOVERY_SCHEMA, units, repo_declarations: repo.sort(order), unsupported_build_files: unsupported,
    uncovered_sources: uncovered, problems: r.problems.sort((a, b) => cmpStr(a.path, b.path) || cmpStr(a.message, b.message)),
  };
}
