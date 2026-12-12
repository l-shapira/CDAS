import { frameworksForPackage, type FrameworkEntry } from "./catalog.js";
import { lineCol } from "./source.js";
import { logSwallowed } from "@cdas/core";

/**
 * Project/build metadata read strictly as DATA (Stage 4a). Nothing is evaluated: CMake is tokenized, not
 * configured; MSBuild XML is scanned, not evaluated (conditions/imports are reported as not evaluated);
 * package.json scripts are recorded as text, never run. Anything CDAS cannot interpret is reported with a status.
 */

export type ParseStatus = "PARSED" | "PARTIAL" | "NOT_PERFORMED" | "INCONCLUSIVE";

export interface Dependency { name: string; version: string | null; scope: string }
export interface EntryPoint { kind: string; value: string; line: number | null }
export interface Target { name: string; kind: string; sources: string[]; links: string[]; unresolved: boolean; line: number | null }

export interface ProjectRecord {
  path: string;
  format: string;
  language: "node" | "csharp" | "cpp" | "python";
  name: string | null;
  status: ParseStatus;
  reasons: string[];
  dependencies: Dependency[];
  entry_points: EntryPoint[];
  targets: Target[];
  /** Language standard / compiler / toolset declarations, as written. */
  toolchain: { key: string; value: string }[];
  /** Compiler/linker flags of security interest, as written (observations, not verdicts). */
  flags_of_interest: string[];
  references: string[];
  frameworks: string[];
}

const record = (path: string, format: string, language: ProjectRecord["language"]): ProjectRecord => ({
  path, format, language, name: null, status: "PARSED", reasons: [], dependencies: [], entry_points: [], targets: [],
  toolchain: [], flags_of_interest: [], references: [], frameworks: [],
});

const sortUniq = (xs: string[]): string[] => [...new Set(xs)].sort();
const dir = (p: string): string => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
const join = (d: string, rel: string): string => {
  const parts = (d ? `${d}/${rel}` : rel).replace(/\\/g, "/").split("/");
  const out: string[] = [];
  for (const s of parts) { if (s === "..") out.pop(); else if (s !== "." && s !== "") out.push(s); }
  return out.join("/");
};

function attachFrameworks(r: ProjectRecord, lang: FrameworkEntry["language"]): void {
  r.frameworks = sortUniq(r.dependencies.flatMap((d) => frameworksForPackage(lang, d.name).map((f) => f.id)));
}

/* ---------- Node: package.json ---------- */

export function parsePackageJson(path: string, text: string): ProjectRecord {
  const r = record(path, "package.json", "node");
  let j: Record<string, unknown>;
  try { j = JSON.parse(text) as Record<string, unknown>; } catch (e) { logSwallowed("metadata.parse_package_json_failed", e, {}, "INFO");
    r.status = "INCONCLUSIVE"; r.reasons.push(`malformed JSON: ${(e as Error).message}`); return r;
  }
  if (j === null || typeof j !== "object" || Array.isArray(j)) { r.status = "INCONCLUSIVE"; r.reasons.push("not a JSON object"); return r; }
  r.name = typeof j.name === "string" ? j.name : null;
  for (const scope of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
    const deps = j[scope];
    if (deps && typeof deps === "object") for (const [n, v] of Object.entries(deps as Record<string, unknown>))
      r.dependencies.push({ name: n, version: typeof v === "string" ? v : null, scope });
  }
  const at = (k: string): number | null => { const i = text.indexOf(`"${k}"`); return i >= 0 ? lineCol(text, i).line : null; };
  if (typeof j.main === "string") r.entry_points.push({ kind: "main", value: j.main, line: at("main") });
  if (typeof j.module === "string") r.entry_points.push({ kind: "module", value: j.module, line: at("module") });
  if (typeof j.bin === "string") r.entry_points.push({ kind: "bin", value: j.bin, line: at("bin") });
  else if (j.bin && typeof j.bin === "object") for (const [k, v] of Object.entries(j.bin as Record<string, unknown>)) if (typeof v === "string") r.entry_points.push({ kind: `bin:${k}`, value: v, line: at("bin") });
  if (typeof j.exports === "string") r.entry_points.push({ kind: "exports", value: j.exports, line: at("exports") });
  else if (j.exports && typeof j.exports === "object") r.entry_points.push({ kind: "exports", value: "(conditional exports map)", line: at("exports") });
  const scripts = j.scripts as Record<string, unknown> | undefined;
  if (scripts && typeof scripts === "object") for (const k of ["start", "serve", "dev"]) {
    const v = scripts[k];
    if (typeof v === "string") r.entry_points.push({ kind: `script:${k}`, value: v, line: at(k) });
  }
  if (scripts && Object.keys(scripts).length) r.reasons.push("package scripts recorded as text only; never executed");
  attachFrameworks(r, "node");
  return r;
}

/* ---------- Python: requirements.txt (declarations only; never resolved or installed) ---------- */

export function parseRequirementsTxt(path: string, text: string): ProjectRecord {
  const r = record(path, "requirements-txt", "python");
  const logicalLines: { text: string; line: number }[] = [];
  let pending = "", startLine = 1;
  for (const [index, physical] of text.split(/\r?\n/).entries()) {
    const part = physical.replace(/\s+#.*$/, "").trim();
    if (!pending) startLine = index + 1;
    const continued = /\\\s*$/.test(part);
    pending += part.replace(/\\\s*$/, "") + (continued ? " " : "");
    if (continued) continue;
    if (pending) logicalLines.push({ text: pending, line: startLine });
    pending = "";
  }
  if (pending) { r.status = "INCONCLUSIVE"; r.reasons.push(`line ${startLine}: unterminated continuation`); }
  for (const item of logicalLines) {
    const value = item.text.trim();
    if (!value || value.startsWith("#")) continue;
    if (value.startsWith("-") || value.startsWith(".") || value.startsWith("/") || value.includes(" @ ")) {
      r.status = "PARTIAL";
      r.reasons.push(`line ${item.line}: include, option, local, VCS, or direct URL requirement is recorded as unsupported data`);
      continue;
    }
    const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)$/.exec(value);
    if (!match) {
      r.status = "PARTIAL";
      r.reasons.push(`line ${item.line}: requirement syntax not recognized`);
      continue;
    }
    const tail = match[2]!.split(";")[0]!.trim().replace(/\s*,\s*/g, ",");
    r.dependencies.push({ name: match[1]!, version: tail || null, scope: "requirements" });
    if (value.includes(";")) {
      r.status = "PARTIAL";
      r.reasons.push(`line ${item.line}: environment marker retained only as an unevaluated constraint`);
    }
  }
  r.dependencies.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0) || ((a.version ?? "") < (b.version ?? "") ? -1 : (a.version ?? "") > (b.version ?? "") ? 1 : 0));
  return r;
}

/* ---------- MSBuild (C#, C++) ---------- */

const xmlValues = (text: string, tag: string): string[] =>
  [...text.matchAll(new RegExp(`<${tag}(?:\\s[^>]*)?>([^<]*)</${tag}>`, "g"))].map((m) => m[1]!.trim()).filter((v) => v.length > 0);
const xmlIncludes = (text: string, tag: string): { include: string; version: string | null }[] =>
  [...text.matchAll(new RegExp(`<${tag}\\s+[^>]*Include="([^"]+)"[^>]*?(?:/>|>([\\s\\S]*?)</${tag}>)`, "g"))].map((m) => {
    const attrV = /Version="([^"]+)"/.exec(m[0]);
    const elV = m[2] ? /<Version>([^<]+)<\/Version>/.exec(m[2]) : null;
    return { include: m[1]!, version: attrV?.[1] ?? elV?.[1] ?? null };
  });

function msbuildCommon(r: ProjectRecord, text: string): void {
  if (/\sCondition="/.test(text)) { r.status = "PARTIAL"; r.reasons.push("MSBuild Condition attributes not evaluated: values are listed for every configuration"); }
  if (/<Import\s/.test(text)) { r.status = "PARTIAL"; r.reasons.push("MSBuild <Import> files not evaluated"); }
}

export function parseCsproj(path: string, text: string): ProjectRecord {
  const r = record(path, "msbuild-csproj", "csharp");
  if (!/<Project[\s>]/.test(text)) { r.status = "INCONCLUSIVE"; r.reasons.push("no <Project> root element"); return r; }
  msbuildCommon(r, text);
  r.name = path.slice(path.lastIndexOf("/") + 1).replace(/\.(cs|fs|vb)proj$/i, "");
  const sdk = /<Project\s+[^>]*Sdk="([^"]+)"/.exec(text)?.[1];
  if (sdk) { r.toolchain.push({ key: "Sdk", value: sdk }); r.dependencies.push({ name: sdk, version: null, scope: "sdk" }); }
  for (const t of ["TargetFramework", "TargetFrameworks", "LangVersion", "Nullable", "OutputType", "AllowUnsafeBlocks"])
    for (const v of xmlValues(text, t)) r.toolchain.push({ key: t, value: v });
  for (const p of xmlIncludes(text, "PackageReference")) r.dependencies.push({ name: p.include, version: p.version, scope: "PackageReference" });
  for (const p of xmlIncludes(text, "FrameworkReference")) r.dependencies.push({ name: p.include, version: null, scope: "FrameworkReference" });
  for (const p of xmlIncludes(text, "ProjectReference")) r.references.push(join(dir(path), p.include));
  if (xmlValues(text, "AllowUnsafeBlocks").some((v) => /^true$/i.test(v))) r.flags_of_interest.push("AllowUnsafeBlocks=true");
  const exe = xmlValues(text, "OutputType").some((v) => /^(Exe|WinExe)$/i.test(v)) || /Microsoft\.NET\.Sdk\.(Web|Worker)/.test(sdk ?? "");
  if (exe) r.entry_points.push({ kind: "assembly-entry", value: "(Main / top-level statements: located by Stage 5 Roslyn)", line: null });
  attachFrameworks(r, "csharp");
  return r;
}

export function parseSln(path: string, text: string): ProjectRecord {
  const r = record(path, "sln", "csharp");
  for (const m of text.matchAll(/^Project\("\{[^}]+\}"\)\s*=\s*"([^"]*)",\s*"([^"]+)"/gm)) r.references.push(join(dir(path), m[2]!));
  for (const m of text.matchAll(/<Project\s+Path="([^"]+)"/g)) r.references.push(join(dir(path), m[1]!));
  r.references = sortUniq(r.references);
  if (r.references.length === 0) { r.status = "INCONCLUSIVE"; r.reasons.push("no project entries recognized"); }
  return r;
}

const VCX_FLAGS: [RegExp, string][] = [
  [/<BufferSecurityCheck>false</i, "BufferSecurityCheck=false (/GS-)"],
  [/<RandomizedBaseAddress>false</i, "RandomizedBaseAddress=false (/DYNAMICBASE:NO)"],
  [/<DataExecutionPrevention>false</i, "DataExecutionPrevention=false (/NXCOMPAT:NO)"],
  [/<ImageHasSafeExceptionHandlers>false</i, "ImageHasSafeExceptionHandlers=false (/SAFESEH:NO)"],
  [/<ControlFlowGuard>false</i, "ControlFlowGuard=false"],
  [/<WarningLevel>TurnOffAllWarnings</i, "WarningLevel=TurnOffAllWarnings"],
  [/<SDLCheck>false</i, "SDLCheck=false"],
];

export function parseVcxproj(path: string, text: string): ProjectRecord {
  const r = record(path, "msbuild-vcxproj", "cpp");
  if (!/<Project[\s>]/.test(text)) { r.status = "INCONCLUSIVE"; r.reasons.push("no <Project> root element"); return r; }
  msbuildCommon(r, text);
  r.name = path.slice(path.lastIndexOf("/") + 1).replace(/\.vcxproj$/i, "");
  for (const t of ["ConfigurationType", "PlatformToolset", "LanguageStandard", "LanguageStandard_C", "CLRSupport", "CharacterSet", "WindowsTargetPlatformVersion"])
    for (const v of sortUniq(xmlValues(text, t))) r.toolchain.push({ key: t, value: v });
  const sources = xmlIncludes(text, "ClCompile").map((c) => join(dir(path), c.include)).sort();
  const types = sortUniq(xmlValues(text, "ConfigurationType"));
  const links = sortUniq(xmlValues(text, "AdditionalDependencies").flatMap((v) => v.split(";")).map((s) => s.trim()).filter((s) => s && !s.startsWith("%(")));
  r.targets.push({ name: r.name, kind: types.join("|") || "unknown", sources, links, unresolved: types.length === 0, line: null });
  if (types.length === 0) r.reasons.push("ConfigurationType not declared (MSBuild default not assumed)");
  for (const p of xmlIncludes(text, "ProjectReference")) r.references.push(join(dir(path), p.include));
  for (const [re, label] of VCX_FLAGS) if (re.test(text)) r.flags_of_interest.push(label);
  if (types.includes("Application")) r.entry_points.push({ kind: "executable", value: r.name, line: null });
  r.dependencies = links.map((l) => ({ name: l.replace(/\.lib$/i, ""), version: null, scope: "AdditionalDependencies" }));
  attachFrameworks(r, "cpp");
  return r;
}

/* ---------- CMake (tokenized, never configured) ---------- */

export interface CMakeCommand { name: string; args: string[]; line: number }

export function cmakeCommands(text: string): CMakeCommand[] {
  const out: CMakeCommand[] = [];
  let i = 0;
  const n = text.length;
  const bracket = (at: number): { end: number; body: string } | null => {
    const m = /^\[(=*)\[/.exec(text.slice(at, at + 64));
    if (!m) return null;
    const close = `]${m[1]}]`;
    const e = text.indexOf(close, at + m[0].length);
    if (e < 0) return { end: n, body: text.slice(at + m[0].length) };
    return { end: e + close.length, body: text.slice(at + m[0].length, e) };
  };
  while (i < n) {
    const c = text[i]!;
    if (c === "#") {
      const b = bracket(i + 1);
      if (b) { i = b.end; continue; }
      const nl = text.indexOf("\n", i); i = nl < 0 ? n : nl + 1; continue;
    }
    const id = /^[A-Za-z_][A-Za-z0-9_]*/.exec(text.slice(i, i + 256));
    if (!id) { i++; continue; }
    let j = i + id[0].length;
    while (j < n && (text[j] === " " || text[j] === "\t")) j++;
    if (text[j] !== "(") { i = j; continue; }
    const line = lineCol(text, i).line;
    const args: string[] = [];
    let depth = 1, cur = "", k = j + 1;
    const flush = (): void => { if (cur.length) { args.push(cur); cur = ""; } };
    while (k < n && depth > 0) {
      const ch = text[k]!;
      if (ch === '"') {
        flush();
        let s = "", q = k + 1;
        while (q < n && text[q] !== '"') { if (text[q] === "\\" && q + 1 < n) { s += text[q + 1]; q += 2; } else s += text[q++]; }
        args.push(s); k = q + 1; continue;
      }
      if (ch === "[") { const b = bracket(k); if (b) { flush(); args.push(b.body); k = b.end; continue; } }
      if (ch === "#") { flush(); const b = bracket(k + 1); if (b) { k = b.end; continue; } const nl = text.indexOf("\n", k); k = nl < 0 ? n : nl + 1; continue; }
      if (ch === "(") { depth++; cur += ch; k++; continue; }
      if (ch === ")") { depth--; if (depth > 0) cur += ch; k++; continue; }
      if (/\s/.test(ch)) { flush(); k++; continue; }
      cur += ch; k++;
    }
    flush();
    out.push({ name: id[0].toLowerCase(), args, line });
    i = k;
  }
  return out;
}

const CMAKE_FLAGS = [
  "-fno-stack-protector", "-z execstack", "-zexecstack", "-Wl,-z,execstack", "-Wl,-z,norelro", "-D_FORTIFY_SOURCE=0", "-U_FORTIFY_SOURCE",
  "-fno-pie", "-no-pie", "-w", "-fpermissive", "/GS-", "/DYNAMICBASE:NO", "/NXCOMPAT:NO", "/SAFESEH:NO", "/W0", "-fno-strict-aliasing", "-fwrapv",
];
const LIB_KINDS = new Set(["STATIC", "SHARED", "MODULE", "OBJECT", "INTERFACE"]);
const KEYWORDS = new Set(["PUBLIC", "PRIVATE", "INTERFACE", "WIN32", "MACOSX_BUNDLE", "EXCLUDE_FROM_ALL", "IMPORTED", "ALIAS", "GLOBAL", "debug", "optimized", "general"]);

export function parseCMake(path: string, text: string): ProjectRecord {
  const r = record(path, "cmake", "cpp");
  const cmds = cmakeCommands(text);
  const d = dir(path);
  const unresolved = (s: string): boolean => s.includes("${") || s.includes("$<");
  const procedural = sortUniq(cmds.filter((c) => ["if", "foreach", "while", "function", "macro"].includes(c.name)).map((c) => c.name));
  if (procedural.length) { r.status = "PARTIAL"; r.reasons.push(`procedural CMake (${procedural.join(", ")}) not evaluated: values may differ per configuration`); }
  for (const c of cmds) {
    const a = c.args;
    switch (c.name) {
      case "cmake_minimum_required": if (a[1]) r.toolchain.push({ key: "cmake_minimum_required", value: a[1] }); break;
      case "project": r.name = a[0] ?? null; { const li = a.indexOf("LANGUAGES"); if (li >= 0) r.toolchain.push({ key: "LANGUAGES", value: a.slice(li + 1).join(" ") }); } break;
      case "enable_language": if (a.length) r.toolchain.push({ key: `enable_language (line ${c.line})`, value: a.join(" ") }); break;
      case "set":
        if (a[0] && /^CMAKE_(CXX|C)_(STANDARD|STANDARD_REQUIRED|EXTENSIONS|COMPILER|FLAGS.*)$/.test(a[0])) {
          r.toolchain.push({ key: a[0], value: a.slice(1).join(" ") });
          if (a[0].includes("FLAGS")) for (const f of CMAKE_FLAGS) if (a.slice(1).join(" ").split(/\s+/).includes(f)) r.flags_of_interest.push(`${f} (${a[0]}, line ${c.line})`);
        }
        break;
      case "add_executable": case "add_library": {
        if (a.includes("IMPORTED") || a.includes("ALIAS")) break;
        const name = a[0] ?? "";
        const kind = c.name === "add_executable" ? "executable" : (a.find((x) => LIB_KINDS.has(x))?.toLowerCase() ?? "library(default)");
        const sources = a.slice(1).filter((x) => !LIB_KINDS.has(x) && !KEYWORDS.has(x)).map((s) => (unresolved(s) ? s : join(d, s)));
        r.targets.push({ name, kind, sources, links: [], unresolved: unresolved(name) || sources.some(unresolved), line: c.line });
        if (kind === "executable") r.entry_points.push({ kind: "executable", value: name, line: c.line });
        break;
      }
      case "target_link_libraries": {
        const t = r.targets.find((x) => x.name === a[0]);
        const libs = a.slice(1).filter((x) => !KEYWORDS.has(x));
        if (t) t.links.push(...libs);
        for (const l of libs) r.dependencies.push({ name: l, version: null, scope: "target_link_libraries" });
        break;
      }
      case "target_compile_features":
        for (const f of a.filter((x) => /^cxx_std_\d+$/.test(x))) r.toolchain.push({ key: `target_compile_features(${a[0]})`, value: f });
        break;
      case "target_compile_options": case "add_compile_options": case "target_link_options": case "add_link_options":
        for (const f of a) if (CMAKE_FLAGS.includes(f)) r.flags_of_interest.push(`${f} (${c.name}, line ${c.line})`);
        break;
      case "find_package": if (a[0]) r.dependencies.push({ name: a[0], version: a[1] && /^\d/.test(a[1]) ? a[1] : null, scope: "find_package" }); break;
      case "fetchcontent_declare": case "cpmaddpackage": if (a[0]) r.dependencies.push({ name: a[0].replace(/^NAME$/, a[1] ?? ""), version: null, scope: c.name }); break;
      case "add_subdirectory": if (a[0]) r.references.push(unresolved(a[0]) ? a[0] : join(d, a[0])); break;
      default: break;
    }
  }
  if (r.targets.some((t) => t.unresolved)) r.reasons.push("target names or sources use variables/generator expressions that are not evaluated");
  attachFrameworks(r, "cpp");
  return r;
}

/* ---------- CMake presets, compile_commands, vcpkg, conan, node-gyp ---------- */

export function parseCMakePresets(path: string, text: string): ProjectRecord {
  const r = record(path, "cmake-presets", "cpp");
  try {
    const j = JSON.parse(text) as { configurePresets?: { name?: string; generator?: string; toolchainFile?: string; cacheVariables?: Record<string, unknown> }[] };
    for (const p of j.configurePresets ?? []) {
      const n = p.name ?? "(unnamed)";
      if (p.generator) r.toolchain.push({ key: `${n}.generator`, value: p.generator });
      if (p.toolchainFile) r.toolchain.push({ key: `${n}.toolchainFile`, value: p.toolchainFile });
      for (const [k, v] of Object.entries(p.cacheVariables ?? {}))
        if (/^CMAKE_(CXX_STANDARD|CXX_COMPILER|C_COMPILER|BUILD_TYPE|CXX_FLAGS)$/.test(k)) r.toolchain.push({ key: `${n}.${k}`, value: typeof v === "string" ? v : JSON.stringify(v) });
    }
  } catch (e) { logSwallowed("metadata.parse_cmake_presets_failed", e);  r.status = "INCONCLUSIVE"; r.reasons.push(`malformed JSON: ${(e as Error).message}`); }
  return r;
}

export interface CompileEntry {
  index: number;
  /** `file` and `directory` exactly as written (backslashes normalized to '/'). */
  file: string;
  directory: string;
  output: string | null;
  argv: string[];
  argv_basis: "arguments" | "command" | "none";
}
export interface CompileDb { record: ProjectRecord; files: string[]; entries: CompileEntry[] }

/**
 * Split a compile_commands `command` string as data: double/single quotes group, `\"` is a literal quote, and every
 * other backslash is kept (Windows paths). No shell expansion, substitution or globbing is performed.
 */
export function splitCommand(s: string): string[] {
  const out: string[] = [];
  let cur = "", has = false, q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === "\\" && (s[i + 1] === '"' || (q === null && s[i + 1] === "'"))) { cur += s[++i]; has = true; continue; }
    if (q) { if (c === q) q = null; else cur += c; continue; }
    if (c === '"' || c === "'") { q = c; has = true; continue; }
    if (/\s/.test(c)) { if (has) { out.push(cur); cur = ""; has = false; } continue; }
    cur += c; has = true;
  }
  if (has) out.push(cur);
  return out;
}

export function parseCompileCommands(path: string, text: string): CompileDb {
  const r = record(path, "compile-commands", "cpp");
  const files: string[] = [];
  const entries: CompileEntry[] = [];
  try {
    const j = JSON.parse(text) as unknown;
    if (!Array.isArray(j)) throw new Error("not a JSON array");
    const compilers = new Set<string>(), stds = new Set<string>();
    (j as { file?: unknown; directory?: unknown; command?: unknown; arguments?: unknown; output?: unknown }[]).forEach((e, index) => {
      if (typeof e?.file !== "string") { r.status = "PARTIAL"; r.reasons.push(`entry ${index} without a 'file' string`); return; }
      const file = e.file.replace(/\\/g, "/");
      files.push(file);
      const argv_basis = Array.isArray(e.arguments) ? "arguments" : typeof e.command === "string" ? "command" : "none";
      const argv = argv_basis === "arguments" ? (e.arguments as unknown[]).filter((x): x is string => typeof x === "string")
        : argv_basis === "command" ? splitCommand(e.command as string) : [];
      if (argv_basis === "none") { r.status = "PARTIAL"; r.reasons.push(`entry ${index} (${file}) has neither 'arguments' nor 'command'`); }
      if (typeof e.directory !== "string") { r.status = "PARTIAL"; r.reasons.push(`entry ${index} (${file}) without a 'directory' string`); }
      entries.push({ index, file, directory: typeof e.directory === "string" ? e.directory.replace(/\\/g, "/") : "", output: typeof e.output === "string" ? e.output : null, argv, argv_basis });
      if (argv[0]) compilers.add(argv[0].replace(/\\/g, "/").split("/").pop()!);
      for (const a of argv) { if (/^(-std=|\/std:)/.test(a)) stds.add(a); if (CMAKE_FLAGS.includes(a)) r.flags_of_interest.push(a); }
    });
    for (const c of [...compilers].sort()) r.toolchain.push({ key: "compiler", value: c });
    for (const s of [...stds].sort()) r.toolchain.push({ key: "std", value: s });
    r.flags_of_interest = sortUniq(r.flags_of_interest);
  } catch (e) { logSwallowed("metadata.parse_compile_commands_failed", e);  r.status = "INCONCLUSIVE"; r.reasons.push(`unreadable compilation database: ${(e as Error).message}`); }
  return { record: r, files: sortUniq(files), entries };
}

export function parseVcpkg(path: string, text: string): ProjectRecord {
  const r = record(path, "vcpkg", "cpp");
  try {
    const j = JSON.parse(text) as { name?: string; dependencies?: unknown[] };
    r.name = j.name ?? null;
    for (const d of j.dependencies ?? []) {
      const name = typeof d === "string" ? d : (d as { name?: string })?.name;
      if (name) r.dependencies.push({ name, version: null, scope: "vcpkg" });
    }
  } catch (e) { logSwallowed("metadata.parse_vcpkg_failed", e, {}, "INFO");  r.status = "INCONCLUSIVE"; r.reasons.push(`malformed JSON: ${(e as Error).message}`); }
  attachFrameworks(r, "cpp");
  return r;
}

export function parseConanTxt(path: string, text: string): ProjectRecord {
  const r = record(path, "conan-txt", "cpp");
  let section = "";
  for (const raw of text.split(/\r?\n/)) {
    const l = raw.trim();
    if (!l || l.startsWith("#")) continue;
    const s = /^\[(\w+)\]$/.exec(l);
    if (s) { section = s[1]!; continue; }
    if (section === "requires" || section === "tool_requires" || section === "build_requires") {
      const [name, version = null] = l.split("/") as [string, string?];
      r.dependencies.push({ name, version: version ?? null, scope: `conan:${section}` });
    }
  }
  attachFrameworks(r, "cpp");
  return r;
}

export function parseBindingGyp(path: string, text: string): ProjectRecord {
  const r = record(path, "node-gyp", "cpp");
  r.status = "PARTIAL";
  r.reasons.push("binding.gyp is a Python literal; target names/sources are read lexically, conditions are not evaluated");
  for (const m of text.matchAll(/["']target_name["']\s*:\s*["']([^"']+)["']/g))
    r.targets.push({ name: m[1]!, kind: "node-native-addon", sources: [], links: [], unresolved: false, line: lineCol(text, m.index).line });
  if (r.targets.length === 0) { r.status = "INCONCLUSIVE"; r.reasons.push("no target_name recognized"); }
  return r;
}

export function notParsed(path: string, format: string, language: ProjectRecord["language"]): ProjectRecord {
  const r = record(path, format, language);
  r.status = "NOT_PERFORMED";
  r.reasons.push(`no Stage 4a data reader for '${format}' (CDAS never executes build scripts to learn their contents)`);
  return r;
}

/* ---------- Dockerfile ---------- */

export function dockerfileFacts(text: string): { key: string; value: string; line: number }[] {
  const out: { key: string; value: string; line: number }[] = [];
  text.split(/\r?\n/).forEach((l, i) => {
    const m = /^\s*(FROM|ENTRYPOINT|CMD|EXPOSE|USER)\s+(.+)$/i.exec(l);
    if (m) out.push({ key: m[1]!.toUpperCase(), value: m[2]!.trim(), line: i + 1 });
  });
  return out;
}

/* ---------- API contracts: OpenAPI, protobuf, GraphQL SDL ---------- */

export interface DocumentedOperation { method: string; path: string; source: string; line: number | null; operation_id: string | null }
export interface ContractDoc {
  path: string; kind: "openapi" | "protobuf" | "graphql-sdl"; status: ParseStatus; reasons: string[];
  version: string | null; operations: DocumentedOperation[];
}

const HTTP_METHODS = ["get", "put", "post", "delete", "options", "head", "patch", "trace"];

/** Returns null when the file is not an OpenAPI/Swagger document. */
export function parseOpenApi(path: string, text: string): ContractDoc | null {
  const isJson = /\.json$/i.test(path);
  if (!isJson) {
    const m = /^["']?(openapi|swagger)["']?\s*:\s*["']?([^"'\s]+)/m.exec(text);
    if (!m) return null;
    return {
      path, kind: "openapi", status: "NOT_PERFORMED", version: m[2]!, operations: [],
      reasons: ["YAML OpenAPI detected; CDAS has no approved YAML parser dependency, so its operations are not extracted (documented coverage for it is NOT_PERFORMED)"],
    };
  }
  let j: Record<string, unknown>;
  try { j = JSON.parse(text) as Record<string, unknown>; } catch (e) { logSwallowed("metadata.parse_open_api_failed", e, {}, "INFO"); return null; }
  if (j === null || typeof j !== "object") return null;
  const version = typeof j.openapi === "string" ? j.openapi : typeof j.swagger === "string" ? j.swagger : null;
  if (version === null) return null;
  const doc: ContractDoc = { path, kind: "openapi", status: "PARSED", reasons: [], version, operations: [] };
  let prefix = "";
  if (typeof j.basePath === "string") prefix = j.basePath.replace(/\/$/, "");
  const servers = Array.isArray(j.servers) ? (j.servers as { url?: unknown }[]).map((s) => (typeof s?.url === "string" ? s.url : "")) : [];
  const serverPaths = sortUniq(servers.map((u) => u.replace(/^[a-z]+:\/\/[^/]+/i, "").replace(/\/$/, "")));
  if (serverPaths.length === 1) prefix = serverPaths[0]!;
  else if (serverPaths.length > 1) { doc.status = "PARTIAL"; doc.reasons.push(`servers declare different base paths (${serverPaths.join(", ")}); operations recorded without a base path`); }
  if (serverPaths.some((p) => p.includes("{"))) { doc.status = "PARTIAL"; doc.reasons.push("server URL uses variables; base path not resolved"); prefix = ""; }
  const paths = j.paths as Record<string, Record<string, unknown>> | undefined;
  for (const p of Object.keys(paths ?? {}).sort()) {
    const item = paths![p] ?? {};
    for (const m of HTTP_METHODS) {
      const op = item[m] as { operationId?: unknown } | undefined;
      if (!op) continue;
      const at = text.indexOf(`"${p}"`);
      doc.operations.push({
        method: m.toUpperCase(), path: `${prefix}${p}`, source: `${path}#/paths/${p.replace(/~/g, "~0").replace(/\//g, "~1")}/${m}`,
        line: at >= 0 ? lineCol(text, at).line : null, operation_id: typeof op.operationId === "string" ? op.operationId : null,
      });
    }
  }
  return doc;
}

const stripComments = (t: string, line: RegExp): string => t.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " ")).replace(line, (m) => " ".repeat(m.length));

function blocks(text: string, open: RegExp): { name: string; body: string; at: number }[] {
  const out: { name: string; body: string; at: number }[] = [];
  for (const m of text.matchAll(open)) {
    let depth = 1, k = m.index + m[0].length;
    while (k < text.length && depth > 0) { if (text[k] === "{") depth++; else if (text[k] === "}") depth--; k++; }
    out.push({ name: m[1]!, body: text.slice(m.index + m[0].length, k - 1), at: m.index });
  }
  return out;
}

export function parseProto(path: string, text: string): ContractDoc {
  const t = stripComments(text, /\/\/[^\n]*/g);
  const pkg = /\bpackage\s+([\w.]+)\s*;/.exec(t)?.[1] ?? null;
  const doc: ContractDoc = { path, kind: "protobuf", status: "PARSED", reasons: [], version: /\bsyntax\s*=\s*"([^"]+)"/.exec(t)?.[1] ?? null, operations: [] };
  for (const s of blocks(t, /\bservice\s+(\w+)\s*\{/g)) {
    for (const r of s.body.matchAll(/\brpc\s+(\w+)\s*\(\s*(stream\s+)?[\w.]+\s*\)\s*returns\s*\(\s*(stream\s+)?[\w.]+\s*\)/g)) {
      const full = `/${pkg ? `${pkg}.` : ""}${s.name}/${r[1]}`;
      doc.operations.push({ method: r[2] || r[3] ? "RPC-STREAM" : "RPC", path: full, source: `${path}#${s.name}.${r[1]}`, line: lineCol(text, s.at + (r.index ?? 0)).line, operation_id: r[1]! });
    }
  }
  return doc;
}

export function parseGraphqlSdl(path: string, text: string, startOffset = 0): ContractDoc {
  const t = stripComments(text, /#[^\n]*/g);
  const roots: Record<string, string> = { Query: "QUERY", Mutation: "MUTATION", Subscription: "SUBSCRIPTION" };
  const schema = blocks(t, /\bschema\s*()\{/g)[0];
  if (schema) for (const m of schema.body.matchAll(/(query|mutation|subscription)\s*:\s*(\w+)/g)) roots[m[2]!] = m[1]!.toUpperCase();
  const doc: ContractDoc = { path, kind: "graphql-sdl", status: "PARSED", reasons: [], version: null, operations: [] };
  for (const b of blocks(t, /\b(?:extend\s+)?type\s+(\w+)[^{]*\{/g)) {
    const kind = roots[b.name];
    if (!kind) continue;
    let body = b.body;
    for (let guard = 0; /\([^()]*\)/.test(body) && guard < 64; guard++) body = body.replace(/\([^()]*\)/g, "");
    for (const f of body.matchAll(/(\w+)\s*:/g))
      doc.operations.push({ method: kind, path: f[1]!, source: `${path}#${b.name}.${f[1]}`, line: lineCol(text, startOffset + b.at).line, operation_id: f[1]! });
  }
  return doc;
}
