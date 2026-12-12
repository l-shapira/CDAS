import { cmakeCommands, type CompileEntry } from "./metadata.js";
import { byCodeUnit } from "./source.js";

/**
 * Stage 4a: language evidence for ambiguous `.h` headers, read strictly as DATA. Nothing is configured, built,
 * preprocessed or executed: compile_commands.json entries, .vcxproj XML and CMake commands are parsed as written,
 * and `#include` directives are scanned in the bound sources.
 *
 * Three kinds of evidence are kept apart and never merged into one another:
 *  - project/target language (CMake `project()` / `enable_language()`, .vcxproj project items, CMake target
 *    membership): recorded under `project_context` / `declared_in`, never used to classify a header;
 *  - compilation context: a translation unit (TU) whose `#include` closure statically reaches the header, with the
 *    TU's language per compilation context (each compile_commands entry, each MSBuild configuration, each CMake
 *    source property, or the file extension when no metadata lists the TU). A header can legitimately be consumed
 *    from both C and C++ TUs;
 *  - direct compilation: the header itself is a compilation input.
 *
 * DEFINITE_C / DEFINITE_CPP require ALL of:
 *  1. at least one unconditional direct compilation of the header with an EXPLICIT language selection
 *     (compile_commands `-x c|c-header` / `-x c++|c++-header` for a GCC/Clang driver, `/TC` `/Tc<header>` /
 *     `/TP` `/Tp<header>` for an MSVC driver, CMake `LANGUAGE C|CXX` source property, MSBuild `CompileAs`
 *     `CompileAsC|CompileAsCpp` on a `<ClCompile>` item for the header) — a driver or extension default is not one;
 *  2. every direct compilation and every observed TU context (conditional or not) has that same, known language;
 *  3. no unresolved include (macro include, `#include_next`, or a quoted/angle include naming the header's file name
 *     that did not resolve) occurs in a TU context of another or unknown language.
 * Otherwise the observed contexts give C_CONTEXT / CPP_CONTEXT / BOTH_C_AND_CPP (consumption evidence, not a
 * classification), and with no TU or direct evidence the header is INCONCLUSIVE. Only DEFINITE_* is a per-header
 * language classification; everything else stays inconclusive for that purpose.
 */

export type Lang = "C" | "C++";
export type HeaderLanguageResult = "DEFINITE_C" | "DEFINITE_CPP" | "C_CONTEXT" | "CPP_CONTEXT" | "BOTH_C_AND_CPP" | "INCONCLUSIVE";

export interface CompileContext {
  language: Lang | null;
  /** How the language was determined (explicit flag/property, driver default, extension default, unknown). */
  basis: string;
  explicit: boolean;
  /** Where the context comes from: `compile_commands.json#3`, `Native/Native.vcxproj`, `CMakeLists.txt:6`, `file extension`. */
  source: string;
  configuration: string | null;
  /** Under an unevaluated condition (MSBuild Condition, CMake if/foreach/function, …): may not apply to every build. */
  conditional: boolean;
  quote_dirs: string[];
  include_dirs: string[];
  unresolved_include_dirs: string[];
}

export interface TranslationUnit { path: string; contexts: CompileContext[] }

export interface CompileEntryRecord {
  db: string; index: number; file: string; path: string | null; mapping: string;
  compiler: string | null; language: Lang | null; language_basis: string; explicit: boolean; configuration: string;
}

export interface Association {
  tu: string; language: Lang | null; language_basis: string; source: string; configuration: string | null;
  conditional: boolean; via: string[];
}

export interface HeaderAttribution {
  path: string;
  result: HeaderLanguageResult;
  reasons: string[];
  direct: { language: Lang | null; basis: string; explicit: boolean; source: string; configuration: string | null; conditional: boolean }[];
  included_by: Association[];
  possible_unresolved_consumers: string[];
  declared_in: { source: string; kind: string; detail: string; conditional: boolean }[];
  project_context: { source: string; kind: string; languages: string[]; basis: string; conditional: boolean }[];
}

export interface UnresolvedInclude { from: string; name: string; form: IncludeForm; reason: string; contexts: string[] }

export interface HeaderReport {
  translation_units: TranslationUnit[];
  compile_entries: CompileEntryRecord[];
  headers: HeaderAttribution[];
  unresolved_includes: UnresolvedInclude[];
  /** `<...>` / `"..."` includes whose file name matches no file in scope (system or external headers); counted, not attributed. */
  external_includes: number;
}

export interface HeaderInputs {
  files: string[];
  read(path: string): string | null;
  compileDbs: { path: string; entries: CompileEntry[] }[];
  vcxprojs: { path: string; text: string }[];
  cmakes: { path: string; text: string }[];
}

/* ---------- paths ---------- */

const dirOf = (p: string): string => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
const baseOf = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
const extOf = (p: string): string => (/\.([^./]+)$/.exec(p)?.[1] ?? "").toLowerCase();
const isAbs = (p: string): boolean => p.startsWith("/") || /^[A-Za-z]:\//.test(p);
/** Normalize `.`/`..`/empty segments; keeps a leading `/` or drive. */
function normPath(p: string): string {
  const s = p.replace(/\\/g, "/");
  const lead = s.startsWith("/") ? "/" : (/^[A-Za-z]:\//.exec(s)?.[0] ?? "");
  const out: string[] = [];
  for (const seg of s.slice(lead.length).split("/")) { if (seg === "..") out.pop(); else if (seg !== "." && seg !== "") out.push(seg); }
  return lead + out.join("/");
}
const joinRel = (d: string, rel: string): string => normPath(d ? `${d}/${rel}` : rel);
const absJoin = (d: string, rel: string): string => (isAbs(rel.replace(/\\/g, "/")) ? normPath(rel) : normPath(`${d}/${rel}`));
/** Drive paths compare case-insensitively (Windows); POSIX paths exactly. */
const cmpKey = (p: string): string => (/^[A-Za-z]:\//.test(p) ? p.toLowerCase() : p);

const C_EXT = new Set(["c", "i"]);
const CPP_EXT = new Set(["cpp", "cc", "cxx", "c++", "cp", "ixx", "cppm", "ii"]);
const HDR_CPP_EXT = new Set(["hpp", "hh", "hxx", "h++", "ipp", "tpp", "inl"]);
const isNative = (p: string): boolean => { const e = extOf(p); return e === "h" || C_EXT.has(e) || CPP_EXT.has(e) || HDR_CPP_EXT.has(e); };
const isTuExt = (p: string): boolean => { const e = extOf(p); return e === "c" || CPP_EXT.has(e); };

/* ---------- #include scanning (no preprocessing) ---------- */

export type IncludeForm = "quote" | "angle" | "macro" | "include_next";
export interface IncludeDirective { line: number; form: IncludeForm; name: string; conditional: boolean }

/** Blank comments (keeping newlines) while leaving string/char literals intact. */
function stripComments(t: string): string {
  let out = "", i = 0;
  while (i < t.length) {
    const c = t[i]!, d = t[i + 1];
    if (c === "/" && d === "*") { const e = t.indexOf("*/", i + 2); const end = e < 0 ? t.length : e + 2; out += t.slice(i, end).replace(/[^\n]/g, " "); i = end; continue; }
    if (c === "/" && d === "/") { let e = i; while (e < t.length && t[e] !== "\n") { if (t[e] === "\\" && t[e + 1] === "\n") e++; e++; } out += t.slice(i, e).replace(/[^\n]/g, " "); i = e; continue; }
    if (c === '"' || c === "'") { let e = i + 1; while (e < t.length && t[e] !== c && t[e] !== "\n") { if (t[e] === "\\") e++; e++; } out += t.slice(i, e + 1); i = e + 1; continue; }
    out += c; i++;
  }
  return out;
}

export function scanIncludes(text: string): IncludeDirective[] {
  const lines = stripComments(text.replace(/\r\n?/g, "\n")).split("\n");
  const dirs: { line: number; name: string; rest: string }[] = [];
  for (let i = 0; i < lines.length; i++) {
    const start = i;
    let l = lines[i]!;
    while (l.endsWith("\\") && i + 1 < lines.length) l = l.slice(0, -1) + lines[++i]!;
    const m = /^\s*#\s*([A-Za-z_]+)\s*(.*)$/.exec(l);
    if (m) dirs.push({ line: start + 1, name: m[1]!, rest: m[2]!.trim() });
  }
  const out: IncludeDirective[] = [];
  const stack: boolean[] = []; // true = include guard frame (not a condition)
  dirs.forEach((d, k) => {
    if (d.name === "if" || d.name === "ifdef" || d.name === "ifndef") {
      const guard = k === 0 && d.name === "ifndef" && dirs[1]?.name === "define" && dirs[1].rest.split(/\s+/)[0] === d.rest.split(/\s+/)[0];
      stack.push(guard);
    } else if (d.name === "endif") stack.pop();
    else if (d.name === "include" || d.name === "include_next" || d.name === "import") {
      const conditional = stack.some((g) => !g);
      const q = /^"([^"]+)"/.exec(d.rest), a = /^<([^>]+)>/.exec(d.rest);
      if (d.name === "include_next") out.push({ line: d.line, form: "include_next", name: q?.[1] ?? a?.[1] ?? d.rest, conditional });
      else if (q) out.push({ line: d.line, form: "quote", name: q[1]!, conditional });
      else if (a) out.push({ line: d.line, form: "angle", name: a[1]!, conditional });
      else out.push({ line: d.line, form: "macro", name: d.rest, conditional });
    }
  });
  return out;
}

/* ---------- compile_commands.json entries ---------- */

type Driver = { family: "gnu" | "msvc" | "unknown"; cxx: boolean; name: string };
const WRAPPERS = new Set(["ccache", "sccache", "distcc", "icecc", "buildcache"]);

function driverOf(argv: string[]): { driver: Driver; rest: number } {
  let k = 0;
  while (k < argv.length - 1 && WRAPPERS.has(baseOf(argv[k]!.replace(/\\/g, "/")).toLowerCase().replace(/\.exe$/, ""))) k++;
  const name = baseOf((argv[k] ?? "").replace(/\\/g, "/")).toLowerCase().replace(/\.exe$/, "");
  let d: Driver;
  if (/^(cl|clang-cl)$/.test(name)) d = { family: "msvc", cxx: false, name };
  else if (/(^|-)(g\+\+|c\+\+|clang\+\+)(-[\d.]+)?$/.test(name)) d = { family: "gnu", cxx: true, name };
  else if (/(^|-)(gcc|cc|clang)(-[\d.]+)?$/.test(name)) d = { family: "gnu", cxx: false, name };
  else d = { family: "unknown", cxx: false, name };
  for (const a of argv.slice(k + 1)) {
    const m = /^--driver-mode=(.+)$/.exec(a);
    if (m) d = m[1] === "cl" ? { family: "msvc", cxx: false, name: `${name} ${a}` } : m[1] === "g++" ? { family: "gnu", cxx: true, name: `${name} ${a}` } : m[1] === "gcc" ? { family: "gnu", cxx: false, name: `${name} ${a}` } : { family: "unknown", cxx: false, name: `${name} ${a}` };
  }
  return { driver: d, rest: k + 1 };
}

const X_LANG: Record<string, Lang> = { c: "C", "c-header": "C", "cpp-output": "C", "c++": "C++", "c++-header": "C++", "c++-cpp-output": "C++", "c++-system-header": "C++", "c++-user-header": "C++" };

/** Default language a driver gives an input by extension (no explicit flag). */
function extensionLanguage(driver: Driver | "msbuild" | "cmake" | "none", path: string): { language: Lang | null; basis: string } {
  const e = extOf(path);
  if (typeof driver === "string" || driver.family === "msvc") {
    // CMake classifies sources by extension (CMAKE_<LANG>_SOURCE_FILE_EXTENSIONS); cl.exe / MSBuild Default document only .c and .cpp/.cxx.
    const who = driver === "msbuild" ? "MSBuild CompileAs Default (cl.exe by extension)" : driver === "cmake" ? "CMake" : driver === "none" ? "file extension" : `MSVC driver '${driver.name}'`;
    const cxx = driver === "cmake" || driver === "none" ? CPP_EXT.has(e) : e === "cpp" || e === "cxx";
    if (e === "c") return { language: "C", basis: `${who}: '.c' is compiled as C` };
    if (cxx) return { language: "C++", basis: `${who}: '.${e}' is compiled as C++` };
    return { language: null, basis: `${who}: no documented default language for '.${e}'` };
  }
  if (driver.family === "unknown") return { language: null, basis: driver.name ? `unrecognized compiler driver '${driver.name}': language not assumed` : "entry has no compiler command: language not assumed" };
  if (driver.cxx) return { language: "C++", basis: `C++ driver '${driver.name}' compiles '.${e}' input as C++ (driver default, not an explicit flag)` };
  if (C_EXT.has(e) || e === "h") return { language: "C", basis: `driver '${driver.name}' compiles '.${e}' input as C by extension (not an explicit flag)` };
  if (CPP_EXT.has(e) || HDR_CPP_EXT.has(e)) return { language: "C++", basis: `driver '${driver.name}' compiles '.${e}' input as C++ by extension` };
  return { language: null, basis: `driver '${driver.name}': no default language for '.${e}'` };
}

interface EntryFacts { language: Lang | null; basis: string; explicit: boolean; quote: string[]; incl: string[]; driver: Driver }

function entryFacts(e: CompileEntry, fileAbs: string): EntryFacts & { dirs: string[] } {
  const { driver, rest } = driverOf(e.argv);
  const quote: string[] = [], incl: string[] = [], sys: string[] = [], after: string[] = [];
  let x: string | null = null, xAtFile: string | null | undefined, fileSeen = false;
  const msvc: { lang: Lang; flag: string }[] = [];
  const val = (a: string, flag: string, i: number): [string | null, number] => (a === flag ? [e.argv[i + 1] ?? null, i + 1] : [a.slice(flag.length), i]);
  for (let i = rest; i < e.argv.length; i++) {
    const a = e.argv[i]!;
    if (driver.family === "gnu") {
      if (a === "-x" || /^-x./.test(a)) { const [v, j] = val(a, "-x", i); i = j; x = v === "none" ? null : v; continue; }
      let hit = false;
      for (const [flag, list] of [["-iquote", quote], ["-isystem", sys], ["-idirafter", after], ["-I", incl]] as const) {
        if (a.startsWith(flag)) { const [v, j] = val(a, flag, i); i = j; if (v) list.push(v); hit = true; break; }
      }
      if (hit) continue;
    } else if (driver.family === "msvc") {
      const f = a.replace(/^-/, "/");
      if (f === "/TC") { msvc.push({ lang: "C", flag: a }); continue; }
      if (f === "/TP") { msvc.push({ lang: "C++", flag: a }); continue; }
      const t = /^\/T([cp])(.*)$/.exec(f);
      if (t) { const [v, j] = t[2] ? [t[2], i] : [e.argv[i + 1] ?? "", i + 1]; i = j; if (cmpKey(absJoin(e.directory, v)) === cmpKey(fileAbs)) { msvc.push({ lang: t[1] === "c" ? "C" : "C++", flag: `${a}${t[2] ? "" : ` ${v}`}` }); fileSeen = true; } continue; }
      const inc = /^\/(?:external:)?I(.*)$/.exec(f);
      if (inc) { const [v, j] = inc[1] ? [inc[1], i] : [e.argv[i + 1] ?? null, i + 1]; i = j; if (v) (f.startsWith("/external:") ? sys : incl).push(v); continue; }
    }
    if (!a.startsWith("-") && !a.startsWith("/") ? cmpKey(absJoin(e.directory, a)) === cmpKey(fileAbs) : (isAbs(a) && cmpKey(normPath(a)) === cmpKey(fileAbs))) {
      if (xAtFile === undefined) xAtFile = x;
      fileSeen = true;
    }
  }
  const dirs = [...incl, ...sys, ...after];
  const base = { quote, incl: dirs, driver, dirs };
  if (driver.family === "gnu") {
    const lastX = x;
    const xv = fileSeen ? xAtFile ?? null : lastX;
    if (!fileSeen && lastX !== null) return { ...base, language: null, basis: `'-x ${lastX}' present but the input file was not found in the argument list: language not assumed`, explicit: false };
    if (xv !== null) {
      const l = X_LANG[xv];
      return l ? { ...base, language: l, basis: `explicit '-x ${xv}'`, explicit: true } : { ...base, language: null, basis: `'-x ${xv}' is neither C nor C++`, explicit: false };
    }
  }
  if (driver.family === "msvc" && msvc.length) {
    const langs = [...new Set(msvc.map((m) => m.lang))];
    if (langs.length > 1) return { ...base, language: null, basis: `conflicting MSVC language flags ${msvc.map((m) => m.flag).join(", ")}: language not assumed`, explicit: false };
    return { ...base, language: langs[0]!, basis: `explicit MSVC '${msvc.map((m) => m.flag).join(" ")}'`, explicit: true };
  }
  return { ...base, ...extensionLanguage(driver, fileAbs), explicit: false };
}

/* ---------- minimal XML tree for .vcxproj (data only) ---------- */

interface XNode { name: string; attrs: Record<string, string>; children: XNode[]; text: string; parent: XNode | null }
const ENT: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };
const unent = (s: string): string => s.replace(/&(lt|gt|amp|quot|apos);/g, (_m, k: string) => ENT[k]!);

function parseXml(text: string): XNode {
  const root: XNode = { name: "#root", attrs: {}, children: [], text: "", parent: null };
  let cur = root;
  for (const m of text.matchAll(/<!--[\s\S]*?-->|<!\[CDATA\[([\s\S]*?)\]\]>|<\?[\s\S]*?\?>|<![^>]*>|<(\/?)([A-Za-z_][\w:.-]*)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)/g)) {
    if (m[1] !== undefined) { cur.text += m[1]; continue; }
    if (m[6] !== undefined) { cur.text += unent(m[6]); continue; }
    if (!m[3]) continue;
    if (m[2] === "/") { let n: XNode | null = cur; while (n && n.name !== m[3]) n = n.parent; if (n?.parent) cur = n.parent; continue; }
    const attrs: Record<string, string> = {};
    for (const a of (m[4] ?? "").matchAll(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs[a[1]!] = unent(a[2] ?? a[3] ?? "");
    const node: XNode = { name: m[3], attrs, children: [], text: "", parent: cur };
    cur.children.push(node);
    if (m[5] !== "/") cur = node;
  }
  return root;
}
const kids = (n: XNode, name: string): XNode[] => n.children.filter((c) => c.name === name);
const all = (n: XNode, name: string): XNode[] => [...(n.name === name ? [n] : []), ...n.children.flatMap((c) => all(c, name))];
const conditionOf = (n: XNode | null): string[] => { const out: string[] = []; for (let x = n; x; x = x.parent) if (x.attrs.Condition !== undefined) out.unshift(x.attrs.Condition); return out; };
const COMPILE_AS: Record<string, Lang | "Default"> = { CompileAsC: "C", CompileAsCpp: "C++", CompileAsCppModule: "C++", CompileAsCppModuleInternalPartition: "C++", CompileAsHeaderUnit: "C++", Default: "Default" };

/* ---------- CMake language facts ---------- */

interface CMakeFacts {
  path: string;
  projects: { line: number; languages: string[]; basis: string; conditional: boolean }[];
  enables: { line: number; languages: string[]; conditional: boolean }[];
  targets: { name: string; line: number; sources: string[]; unresolved: string[]; conditional: boolean; include_dirs: string[]; unresolved_dirs: string[] }[];
  dirIncludes: { line: number; dirs: string[]; unresolved: string[]; conditional: boolean }[];
  langProps: { path: string; language: string; line: number; conditional: boolean }[];
}
const OPEN = new Set(["if", "foreach", "while", "function", "macro", "block"]);
const CLOSE = new Set(["endif", "endforeach", "endwhile", "endfunction", "endmacro", "endblock"]);
const CMAKE_LANG: Record<string, Lang> = { C: "C", CXX: "C++" };

function cmakeFacts(path: string, text: string): CMakeFacts {
  const d = dirOf(path);
  const f: CMakeFacts = { path, projects: [], enables: [], targets: [], dirIncludes: [], langProps: [] };
  const subst = (s: string): string => s.replace(/\$\{CMAKE_CURRENT_(SOURCE|LIST)_DIR\}\/?/g, "./");
  const unresolved = (s: string): boolean => s.includes("${") || s.includes("$<");
  const resolve = (xs: string[]): { ok: string[]; bad: string[] } => {
    const ok: string[] = [], bad: string[] = [];
    for (const raw of xs) { const s = subst(raw); if (unresolved(s) || isAbs(s)) bad.push(raw); else ok.push(joinRel(d, s)); }
    return { ok, bad };
  };
  let depth = 0;
  for (const c of cmakeCommands(text)) {
    if (CLOSE.has(c.name)) { depth = Math.max(0, depth - 1); continue; }
    const conditional = depth > 0;
    if (OPEN.has(c.name)) { depth++; continue; }
    const a = c.args;
    switch (c.name) {
      case "project": {
        const rest = a.slice(1);
        const li = rest.indexOf("LANGUAGES");
        const KW = new Set(["VERSION", "DESCRIPTION", "HOMEPAGE_URL", "LANGUAGES"]);
        let langs: string[], basis: string;
        if (li >= 0) { langs = rest.slice(li + 1).filter((x) => !KW.has(x)); basis = "explicit LANGUAGES"; }
        else if (rest.length && !rest.some((x) => KW.has(x))) { langs = rest; basis = "short-form positional languages"; }
        else { langs = ["C", "CXX"]; basis = "CMake default when project() names no languages (C and CXX)"; }
        if (langs.some(unresolved)) basis += "; contains unevaluated variables";
        f.projects.push({ line: c.line, languages: langs, basis, conditional });
        break;
      }
      case "enable_language": f.enables.push({ line: c.line, languages: a.filter((x) => x !== "OPTIONAL"), conditional }); break;
      case "add_executable": case "add_library": {
        if (a.includes("IMPORTED") || a.includes("ALIAS") || !a[0]) break;
        const srcs = a.slice(1).filter((x) => !/^(STATIC|SHARED|MODULE|OBJECT|INTERFACE|WIN32|MACOSX_BUNDLE|EXCLUDE_FROM_ALL)$/.test(x));
        const r = resolve(srcs);
        f.targets.push({ name: a[0], line: c.line, sources: r.ok, unresolved: r.bad, conditional: conditional || unresolved(a[0]), include_dirs: f.dirIncludes.filter((x) => !x.conditional).flatMap((x) => x.dirs), unresolved_dirs: f.dirIncludes.flatMap((x) => [...x.unresolved, ...(x.conditional ? x.dirs.map((y) => `${y} (conditional include_directories, line ${x.line})`) : [])]) });
        break;
      }
      case "target_sources": {
        const t = f.targets.find((x) => x.name === a[0]);
        const r = resolve(a.slice(1).filter((x) => !/^(PUBLIC|PRIVATE|INTERFACE|FILE_SET|TYPE|HEADERS|CXX_MODULES|BASE_DIRS|FILES)$/.test(x)));
        if (t) { t.sources.push(...r.ok); t.unresolved.push(...r.bad); if (conditional) t.unresolved.push(...r.ok.map((s) => `${s} (conditional target_sources, line ${c.line})`)); }
        break;
      }
      case "include_directories": { const r = resolve(a.filter((x) => !/^(AFTER|BEFORE|SYSTEM)$/.test(x))); f.dirIncludes.push({ line: c.line, dirs: r.ok, unresolved: r.bad, conditional }); break; }
      case "target_include_directories": {
        const t = f.targets.find((x) => x.name === a[0]);
        const r = resolve(a.slice(1).filter((x) => !/^(SYSTEM|AFTER|BEFORE|PUBLIC|PRIVATE|INTERFACE)$/.test(x)));
        if (t) { if (conditional) t.unresolved_dirs.push(...r.ok.map((s) => `${s} (conditional, line ${c.line})`)); else t.include_dirs.push(...r.ok); t.unresolved_dirs.push(...r.bad); }
        break;
      }
      case "set_source_files_properties": {
        const pi = a.indexOf("PROPERTIES");
        if (pi < 0) break;
        let files = a.slice(0, pi);
        const di = files.findIndex((x) => x === "DIRECTORY" || x === "TARGET_DIRECTORY");
        if (di >= 0) files = files.slice(0, di);
        const props = a.slice(pi + 1);
        for (let i = 0; i + 1 < props.length; i += 2) if (props[i] === "LANGUAGE") for (const s of files) f.langProps.push({ path: unresolved(subst(s)) ? s : joinRel(d, subst(s)), language: props[i + 1]!, line: c.line, conditional });
        break;
      }
      case "set_property": {
        if (a[0] !== "SOURCE") break;
        const pi = a.indexOf("PROPERTY");
        if (pi < 0 || a[pi + 1] !== "LANGUAGE") break;
        const files = a.slice(1, pi).filter((x) => !/^(APPEND|APPEND_STRING)$/.test(x));
        const di = files.findIndex((x) => x === "DIRECTORY" || x === "TARGET_DIRECTORY");
        for (const s of di >= 0 ? files.slice(0, di) : files) f.langProps.push({ path: unresolved(subst(s)) ? s : joinRel(d, subst(s)), language: a[pi + 2] ?? "", line: c.line, conditional });
        break;
      }
      default: break;
    }
  }
  return f;
}

/* ---------- attribution ---------- */

export function attributeHeaders(inp: HeaderInputs): HeaderReport {
  const fileSet = new Set(inp.files);
  const byBase = new Map<string, string[]>();
  for (const p of inp.files) { const k = baseOf(p).toLowerCase(); (byBase.get(k) ?? byBase.set(k, []).get(k)!).push(p); }
  const headers = inp.files.filter((p) => extOf(p) === "h");
  const tus = new Map<string, CompileContext[]>();
  const addCtx = (p: string, c: CompileContext): void => { (tus.get(p) ?? tus.set(p, []).get(p)!).push(c); };
  const declared = new Map<string, HeaderAttribution["declared_in"]>();
  const addDecl = (p: string, x: HeaderAttribution["declared_in"][number]): void => { (declared.get(p) ?? declared.set(p, []).get(p)!).push(x); };
  const compile_entries: CompileEntryRecord[] = [];

  /* compile_commands.json: every entry is its own compilation context (configuration = database + output) */
  for (const db of inp.compileDbs) for (const e of db.entries) {
    const fileAbs = absJoin(e.directory, e.file);
    const key = cmpKey(fileAbs);
    let path: string | null = null;
    for (const cand of byBase.get(baseOf(fileAbs).toLowerCase()) ?? []) {
      const ck = /^[A-Za-z]:\//.test(fileAbs) ? cand.toLowerCase() : cand;
      if ((key === ck || key.endsWith(`/${ck}`)) && (!path || cand.length > path.length)) path = cand;
    }
    const facts = entryFacts(e, fileAbs);
    const configuration = `${db.path}${e.output ? ` (output ${e.output})` : ""}`;
    compile_entries.push({ db: db.path, index: e.index, file: e.file, path, mapping: path ? "path-suffix match against files in scope" : "no file in scope matches this entry", compiler: facts.driver.name || null, language: facts.language, language_basis: facts.basis, explicit: facts.explicit, configuration });
    if (!path) continue;
    const root = fileAbs.slice(0, fileAbs.length - path.length - 1);
    const toRepo = (raw: string): string | null => {
      const a = absJoin(e.directory, raw);
      if (cmpKey(a) === cmpKey(root)) return "";
      return cmpKey(a).startsWith(`${cmpKey(root)}/`) ? a.slice(root.length + 1) : null;
    };
    const unresolved_include_dirs: string[] = [];
    const mapDirs = (xs: string[]): string[] => xs.flatMap((x) => { const r = toRepo(x); if (r === null) { unresolved_include_dirs.push(`${x} (outside the scanned repository)`); return []; } return [r]; });
    addCtx(path, {
      language: facts.language, basis: facts.basis, explicit: facts.explicit, source: `${db.path}#${e.index}`, configuration, conditional: false,
      quote_dirs: mapDirs(facts.quote), include_dirs: mapDirs(facts.incl), unresolved_include_dirs,
    });
  }

  /* .vcxproj: ClCompile items with item-level and ItemDefinitionGroup CompileAs, per Condition */
  for (const v of inp.vcxprojs) {
    const x = parseXml(v.text);
    const pd = dirOf(v.path);
    const imports = all(x, "Import").length > 0;
    const note = imports ? "; <Import>ed property sheets are not evaluated and may set CompileAs" : "";
    const defs = all(x, "ItemDefinitionGroup").flatMap((g) => kids(g, "ClCompile").map((cl) => ({ cl, cond: conditionOf(cl) })));
    const defLangs = defs.flatMap(({ cl }) => kids(cl, "CompileAs").map((n) => ({ value: n.text.trim(), cond: conditionOf(n) })));
    const dirsRaw = defs.flatMap(({ cl }) => kids(cl, "AdditionalIncludeDirectories").flatMap((n) => n.text.split(";").map((s) => ({ s: s.trim(), cond: conditionOf(n) })))).filter((d) => d.s && !d.s.startsWith("%("));
    const incDirs: string[] = [], badDirs: string[] = [];
    for (const d of dirsRaw) {
      const s = d.s.replace(/\$\((ProjectDir|MSBuildProjectDirectory|MSBuildThisFileDirectory)\)[\\/]?/g, "./").replace(/\\/g, "/");
      if (s.includes("$(") || isAbs(s)) badDirs.push(`${d.s} (MSBuild property or absolute path not evaluated)`);
      else if (d.cond.length) badDirs.push(`${joinRel(pd, s)} (under Condition ${d.cond.join(" && ")})`);
      else incDirs.push(joinRel(pd, s));
    }
    for (const g of all(x, "ItemGroup")) {
      for (const item of [...kids(g, "ClCompile"), ...kids(g, "ClInclude")]) {
        const inc = item.attrs.Include ?? "";
        const itemCond = conditionOf(item);
        for (const raw of inc.split(";").map((s) => s.trim()).filter(Boolean)) {
          if (/[*?]|\$\(|%\(|@\(/.test(raw)) { addDecl(`?${v.path}`, { source: v.path, kind: "vcxproj-unresolved-item", detail: `${item.name} Include="${raw}" (wildcard or MSBuild property not evaluated)`, conditional: true }); continue; }
          const p = joinRel(pd, raw);
          if (!fileSet.has(p)) continue;
          if (item.name === "ClInclude") { addDecl(p, { source: v.path, kind: "vcxproj-ClInclude", detail: "declared as a header project item (not a language declaration)", conditional: itemCond.length > 0 }); continue; }
          const own = kids(item, "CompileAs").map((n) => ({ value: n.text.trim(), cond: conditionOf(n) }));
          const ctxs: { value: string | null; cond: string[]; from: string }[] = own.map((o) => ({ ...o, from: "item CompileAs" }));
          if (!own.some((o) => o.cond.length === itemCond.length)) {
            ctxs.push(...defLangs.map((o) => ({ ...o, from: "ItemDefinitionGroup CompileAs" })));
            if (!defLangs.some((o) => o.cond.length === 0)) ctxs.push({ value: null, cond: itemCond, from: "no CompileAs" });
          }
          for (const c of ctxs) {
            const mapped = c.value === null ? "Default" : COMPILE_AS[c.value];
            const ext = extensionLanguage("msbuild", p);
            const language = mapped === undefined ? null : mapped === "Default" ? ext.language : mapped;
            const basis = mapped === undefined ? `unrecognized CompileAs '${c.value}'` : mapped === "Default" ? `${c.from === "no CompileAs" ? "no CompileAs declared" : `${c.from} Default`}; ${ext.basis}` : `explicit ${c.from} ${c.value}`;
            addCtx(p, {
              language, basis: basis + note, explicit: mapped === "C" || mapped === "C++", source: v.path,
              configuration: c.cond.length ? c.cond.join(" && ") : null, conditional: c.cond.length > 0 || imports,
              quote_dirs: [], include_dirs: incDirs, unresolved_include_dirs: badDirs,
            });
          }
        }
      }
    }
  }

  /* CMake: target sources with LANGUAGE properties or extension defaults */
  const cmakes = inp.cmakes.map((c) => cmakeFacts(c.path, c.text));
  for (const cf of cmakes) {
    for (const t of cf.targets) for (const s of t.sources) {
      if (!fileSet.has(s) || !isNative(s)) continue;
      const props = cf.langProps.filter((p) => p.path === s);
      const ctx = (language: Lang | null, basis: string, explicit: boolean, conditional: boolean, line: number): CompileContext => ({
        language, basis, explicit, source: `${cf.path}:${line}`, configuration: null, conditional: conditional || t.conditional,
        quote_dirs: [], include_dirs: t.include_dirs, unresolved_include_dirs: [...t.unresolved_dirs],
      });
      for (const p of props) {
        const l = CMAKE_LANG[p.language] ?? null;
        addCtx(s, ctx(l, l ? `explicit CMake LANGUAGE ${p.language} source property (target '${t.name}')` : `CMake LANGUAGE '${p.language}' is not C or CXX (or not evaluated)`, l !== null, p.conditional, p.line));
      }
      if (!props.some((p) => !p.conditional)) {
        if (extOf(s) === "h" || HDR_CPP_EXT.has(extOf(s))) addDecl(s, { source: `${cf.path}:${t.line}`, kind: "cmake-target-source", detail: `listed in sources of target '${t.name}' (CMake does not compile headers without a LANGUAGE property)`, conditional: t.conditional });
        else { const ext = extensionLanguage("cmake", s); addCtx(s, ctx(ext.language, `CMake target '${t.name}' source; ${ext.basis} (by extension)`, false, false, t.line)); }
      }
    }
  }

  /* every remaining C/C++ source is a TU by extension only */
  for (const p of inp.files) if (isTuExt(p) && !tus.has(p)) {
    const ext = extensionLanguage("none", p);
    addCtx(p, { language: ext.language, basis: `${ext.basis} (no compilation metadata lists this file)`, explicit: false, source: "file extension", configuration: null, conditional: false, quote_dirs: [], include_dirs: [], unresolved_include_dirs: [] });
  }

  /* include closure per TU context */
  const scanned = new Map<string, IncludeDirective[] | null>();
  const includesOf = (p: string): IncludeDirective[] | null => { if (!scanned.has(p)) { const t = inp.read(p); scanned.set(p, t === null ? null : scanIncludes(t)); } return scanned.get(p)!; };
  const assoc = new Map<string, Association[]>();
  const unresolved = new Map<string, UnresolvedInclude>();
  let external = 0;
  const externalSeen = new Set<string>();
  const ctxLabel = (tu: string, c: CompileContext): string => `${tu} [${c.language ?? "unknown"} via ${c.source}]`;
  for (const [tu, ctxs] of [...tus].sort((a, b) => byCodeUnit(a[0], b[0]))) for (const c of ctxs) {
    const seen = new Map<string, boolean>(); // header -> reached unconditionally
    const queue: { file: string; conditional: boolean; via: string[] }[] = [{ file: tu, conditional: c.conditional, via: [] }];
    while (queue.length) {
      const cur = queue.shift()!;
      for (const inc of includesOf(cur.file) ?? []) {
        const at = `${cur.file}:${inc.line}`;
        const conditional = cur.conditional || inc.conditional;
        let target: string | null = null;
        if (inc.form === "quote" || inc.form === "angle") {
          const search = inc.form === "quote" ? [dirOf(cur.file), ...c.quote_dirs, ...c.include_dirs] : c.include_dirs;
          if (!isAbs(inc.name)) for (const d of search) { const p = joinRel(d, inc.name); if (fileSet.has(p)) { target = p; break; } }
        }
        if (target === null) {
          const matches = byBase.get(baseOf(inc.name).toLowerCase()) ?? [];
          if ((inc.form === "angle" || inc.form === "quote") && matches.length === 0) { if (!externalSeen.has(at)) { externalSeen.add(at); external++; } continue; }
          const reason = inc.form === "macro" ? "computed (macro) include: target not evaluated"
            : inc.form === "include_next" ? "#include_next depends on the compiler's search-path position: not evaluated"
            : `not found at the include search paths known for this context, but a file with the same name is in scope: ${matches.join(", ")}`;
          const u = unresolved.get(`${at}|${inc.name}`) ?? { from: at, name: inc.name, form: inc.form, reason, contexts: [] };
          u.contexts.push(ctxLabel(tu, c));
          unresolved.set(`${at}|${inc.name}`, u);
          continue;
        }
        const via = [...cur.via, at];
        if (extOf(target) === "h") {
          const list = assoc.get(target) ?? assoc.set(target, []).get(target)!;
          const prev = list.find((x) => x.tu === tu && x.source === c.source && x.configuration === c.configuration && x.language === c.language);
          if (!prev) list.push({ tu, language: c.language, language_basis: c.basis, source: c.source, configuration: c.configuration, conditional, via });
          else if (prev.conditional && !conditional) { prev.conditional = false; prev.via = via; }
        }
        const before = seen.get(target);
        if (before === undefined || (before === false && !conditional)) { seen.set(target, !conditional); queue.push({ file: target, conditional, via }); }
      }
    }
  }

  /* project-level context for each header (recorded only, never classifying) */
  const projectContext = (h: string): HeaderAttribution["project_context"] => {
    const out: HeaderAttribution["project_context"] = [];
    for (const cf of cmakes) {
      const d = dirOf(cf.path);
      if (d && !(h === d || h.startsWith(`${d}/`))) continue;
      for (const p of cf.projects) out.push({ source: `${cf.path}:${p.line}`, kind: "cmake-project", languages: p.languages, basis: p.basis, conditional: p.conditional });
      for (const e of cf.enables) out.push({ source: `${cf.path}:${e.line}`, kind: "cmake-enable_language", languages: e.languages, basis: "enable_language()", conditional: e.conditional });
    }
    return out;
  };

  const report: HeaderAttribution[] = headers.map((h) => {
    const directCtx = tus.get(h) ?? [];
    const direct = directCtx.map((c) => ({ language: c.language, basis: c.basis, explicit: c.explicit, source: c.source, configuration: c.configuration, conditional: c.conditional }));
    const included_by = (assoc.get(h) ?? []).sort((a, b) => byCodeUnit(`${a.tu} ${a.source}`, `${b.tu} ${b.source}`));
    const declared_in = declared.get(h) ?? [];
    const project_context = projectContext(h);
    const observed = [...direct.map((d) => d.language), ...included_by.map((a) => a.language)];
    const langs = new Set(observed.filter((l): l is Lang => l !== null));
    const reasons: string[] = [];
    const unknown = observed.filter((l) => l === null).length;
    if (unknown) reasons.push(`${unknown} compilation context(s) of unknown language`);
    const conditionalCtx = [...direct, ...included_by].filter((x) => x.conditional).length;
    if (conditionalCtx) reasons.push(`${conditionalCtx} context(s) under unevaluated conditions or configurations`);
    const name = baseOf(h).toLowerCase();
    const possibleCtx = [...unresolved.values()].filter((u) => u.form === "macro" || u.form === "include_next" || baseOf(u.name).toLowerCase() === name);
    let result: HeaderLanguageResult;
    const definite = (l: Lang): boolean => {
      if (!direct.some((d) => d.explicit && !d.conditional && d.language === l)) return false;
      if (unknown || langs.size !== 1 || !langs.has(l)) return false;
      const blockers = possibleCtx.filter((u) => u.contexts.some((c) => !c.includes(`[${l} via`)));
      if (blockers.length) { reasons.push(`unresolved includes in contexts of another or unknown language may reach this header: ${blockers.map((u) => `${u.from} ${u.name}`).join(", ")}`); return false; }
      return true;
    };
    if (definite("C")) result = "DEFINITE_C";
    else if (definite("C++")) result = "DEFINITE_CPP";
    else if (langs.size === 2) result = "BOTH_C_AND_CPP";
    else if (langs.has("C")) result = "C_CONTEXT";
    else if (langs.has("C++")) result = "CPP_CONTEXT";
    else result = "INCONCLUSIVE";
    if (result.endsWith("_CONTEXT") || result === "BOTH_C_AND_CPP") {
      reasons.unshift(`observed compilation context only (${[...langs].sort().join(" and ")}); not a definitive language classification: ${direct.some((d) => d.explicit && !d.conditional) ? "an explicit direct compilation exists, but other contexts or unresolved includes differ from it" : "no unconditional direct compilation of this header with an explicit language flag or property"}`);
    }
    if (result === "INCONCLUSIVE") {
      reasons.unshift(direct.length || included_by.length ? "every observed context has an unknown language" : "no translation unit in scope was observed including this header and it is not itself a compilation input");
      if (project_context.length || declared_in.length) reasons.push("project/target-level language declarations are recorded but never establish a header's language");
    }
    return { path: h, result, reasons, direct, included_by, possible_unresolved_consumers: possibleCtx.map((u) => `${u.from} ${u.name}`).sort(byCodeUnit), declared_in, project_context };
  });

  const unresolvedVcx = [...declared].filter(([k]) => k.startsWith("?")).flatMap(([, v]) => v);
  return {
    translation_units: [...tus].filter(([p]) => extOf(p) !== "h").map(([path, contexts]) => ({ path, contexts })).sort((a, b) => byCodeUnit(a.path, b.path)),
    compile_entries,
    headers: report,
    unresolved_includes: [
      ...[...unresolved.values()].map((u) => ({ ...u, contexts: [...new Set(u.contexts)].sort(byCodeUnit) })),
      ...unresolvedVcx.map((d) => ({ from: d.source, name: d.detail, form: "macro" as const, reason: "project item list not evaluated", contexts: [] })),
    ].sort((a, b) => byCodeUnit(`${a.from} ${a.name}`, `${b.from} ${b.name}`)),
    external_includes: external,
  };
}
