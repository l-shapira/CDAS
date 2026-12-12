import { closeSync, openSync, readSync, fstatSync } from "node:fs";
import { logSwallowed } from "@cdas/core";

/**
 * Stage 10.10: native dependency detection. Pure text reading, deterministic, nothing is fetched, built, executed or loaded.
 * Native files are only listed by path (or, for a .nupkg, by the names in its zip directory). Every result says "found by reading the text".
 */
export type NativeEcosystem = "cpp" | "csharp" | "node" | "python";
export type NativeSource = "declared_pinned" | "declared_unpinned" | "system" | "vendored" | "unknown";
export interface NativeItem {
  ecosystem: NativeEcosystem;
  kind: string;
  name: string;
  where: string;
  source: NativeSource;
  windows_only: boolean;
  note: "found by reading the text";
}
export interface NativeResult { items: NativeItem[]; not_listed: Record<string, number>; skipped_files: number }
export interface NativeInput {
  paths: readonly string[];
  /** May throw (size limit, scope); a throw counts the file as skipped. */
  read: (path: string) => string | null;
  /** Names inside a .nupkg zip directory. Optional; absent means .nupkg files are not looked at. */
  listZip?: (path: string) => string[];
}

export const NATIVE_CAP_PER_KIND = 500;
const NOTE = "found by reading the text" as const;
const WINDOWS_LIBS = new Set(["kernel32", "user32", "advapi32", "gdi32", "ntdll", "shell32", "ole32", "oleaut32", "ws2_32", "winmm", "comctl32", "comdlg32", "shlwapi", "version", "crypt32", "secur32", "iphlpapi", "psapi", "wininet", "winhttp", "setupapi", "bcrypt", "wtsapi32", "dwmapi", "user32.dll", "kernel32.dll"]);
const VENDORED_EXT = new Set([".lib", ".dll", ".a", ".so", ".dylib", ".node", ".pyd"]);
const NODE_NATIVE_TOOLS = ["node-gyp", "prebuild-install", "node-pre-gyp", "@mapbox/node-pre-gyp", "prebuildify", "node-gyp-build", "cmake-js"];
const CMAKE_KEYWORDS = new Set(["PUBLIC", "PRIVATE", "INTERFACE", "debug", "optimized", "general"]);

const baseName = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
const extOf = (p: string): string => { const b = baseName(p); const i = b.lastIndexOf("."); return i < 0 ? "" : b.slice(i).toLowerCase(); };
const lineOf = (text: string, index: number): number => { let n = 1; for (let i = 0; i < index && i < text.length; i += 1) if (text.charCodeAt(i) === 10) n += 1; return n; };
const inNodeModules = (p: string): boolean => p.split("/").includes("node_modules") || p.startsWith(".git/");

function stripCmakeComments(text: string): string {
  // Replace comments with spaces so line numbers and offsets stay the same.
  return text.replace(/#[^\n]*/g, (m) => " ".repeat(m.length));
}

/** Arguments of every `name(...)` call: [{ index, args }]. */
function cmakeCalls(text: string, names: string[]): Array<{ cmd: string; index: number; args: string[] }> {
  const out: Array<{ cmd: string; index: number; args: string[] }> = [];
  const re = new RegExp(`\\b(${names.join("|")})\\s*\\(`, "gi");
  for (let m = re.exec(text); m; m = re.exec(text)) {
    let depth = 1;
    let i = re.lastIndex;
    const start = i;
    for (; i < text.length && depth > 0; i += 1) { if (text[i] === "(") depth += 1; else if (text[i] === ")") depth -= 1; }
    const body = text.slice(start, i - 1);
    const args = (body.match(/"[^"]*"|[^\s"]+/g) ?? []).map((a) => a.replace(/^"|"$/g, ""));
    out.push({ cmd: m[1]!.toLowerCase(), index: m.index, args });
  }
  return out;
}

function vendoredNames(paths: string[]): Set<string> {
  const s = new Set<string>();
  for (const p of paths) if (VENDORED_EXT.has(extOf(p)) && !inNodeModules(p)) s.add(baseName(p).toLowerCase());
  return s;
}

function isVendored(lib: string, have: Set<string>): boolean {
  const l = lib.toLowerCase();
  return [l, `${l}.dll`, `${l}.so`, `lib${l}.so`, `${l}.dylib`, `lib${l}.dylib`, `${l}.lib`, `lib${l}.a`, `${l}.node`, `${l}.pyd`].some((c) => have.has(c));
}

export function detectNativeDependencies(input: NativeInput): NativeResult {
  const items: NativeItem[] = [];
  let skipped = 0;
  const paths = [...input.paths].filter((p) => !inNodeModules(p)).sort();
  const have = vendoredNames(paths);
  const add = (ecosystem: NativeEcosystem, kind: string, name: string, where: string, source: NativeSource, windowsOnly: boolean): void => {
    items.push({ ecosystem, kind, name, where, source, windows_only: windowsOnly, note: NOTE });
  };
  const text = (p: string): string | null => { try { return input.read(p); } catch (e) { logSwallowed("native_deps.text_failed", e);  skipped += 1; return null; } };

  // Checked-in compiled files.
  for (const p of paths) {
    const e = extOf(p);
    if (!VENDORED_EXT.has(e)) continue;
    const eco: NativeEcosystem = e === ".node" ? "node" : e === ".pyd" ? "python" : "cpp";
    add(eco, "prebuilt_file", baseName(p), p, "vendored", e === ".dll" || e === ".lib" || e === ".pyd");
    const m = /(^|\/)runtimes\/([^/]+)\/native\//.exec(p);
    if (m) add("csharp", "runtimes_native", `${m[2]}/${baseName(p)}`, p, "vendored", m[2]!.startsWith("win"));
  }

  // C++ / CMake.
  const cmakeFiles = paths.filter((p) => /(^|\/)CMakeLists\.txt$/i.test(p) || extOf(p) === ".cmake");
  const cmakeTexts = cmakeFiles.map((p) => ({ p, t: text(p) })).filter((x): x is { p: string; t: string } => x.t !== null).map((x) => ({ p: x.p, t: stripCmakeComments(x.t) }));
  const ownTargets = new Set<string>();
  for (const { t } of cmakeTexts) for (const c of cmakeCalls(t, ["add_library", "add_executable"])) if (c.args[0]) ownTargets.add(c.args[0].toLowerCase());
  for (const { p, t } of cmakeTexts) {
    for (const c of cmakeCalls(t, ["find_package", "FetchContent_Declare", "ExternalProject_Add", "target_link_libraries"])) {
      const where = `${p}:${lineOf(t, c.index)}`;
      if (c.cmd === "find_package") {
        const name = c.args[0];
        if (!name) continue;
        const versioned = c.args.slice(1).some((a) => /^\d+(\.\d+)*$/.test(a)) && c.args.some((a) => a.toUpperCase() === "EXACT");
        // A find_package call names a required provider; it does not establish
        // that the package is installed on the host or which package manager
        // will satisfy it. A vcpkg baseline pins only packages named by that
        // vcpkg manifest, not every unrelated find_package call.
        add("cpp", "find_package", name, where, versioned ? "declared_pinned" : "unknown", false);
      } else if (c.cmd === "fetchcontent_declare" || c.cmd === "externalproject_add") {
        const name = c.args[0] ?? "?";
        const at = (key: string): string | undefined => { const i = c.args.indexOf(key); return i >= 0 ? c.args[i + 1] : undefined; };
        const tag = at("GIT_TAG");
        const pinned = (tag !== undefined && /^[0-9a-f]{40}$/i.test(tag)) || c.args.includes("URL_HASH");
        add("cpp", c.cmd === "fetchcontent_declare" ? "fetch_content" : "external_project", name, where, pinned ? "declared_pinned" : "declared_unpinned", false);
      } else {
        for (const a of c.args.slice(1)) {
          if (CMAKE_KEYWORDS.has(a) || /[$:()<>]/.test(a) || ownTargets.has(a.toLowerCase())) continue;
          const lib = a.startsWith("-l") ? a.slice(2) : a;
          if (!/^[A-Za-z0-9_+.-]+$/.test(lib) || lib.length === 0) continue;
          add("cpp", "link_library", lib, where, isVendored(lib, have) ? "vendored" : "unknown", WINDOWS_LIBS.has(lib.toLowerCase()));
        }
      }
    }
  }
  for (const p of paths.filter((x) => /(^|\/)vcpkg\.json$/i.test(x))) {
    const t = text(p);
    if (t === null) continue;
    let doc: { dependencies?: unknown; "builtin-baseline"?: unknown; overrides?: unknown };
    try { doc = JSON.parse(t) as typeof doc; } catch (e) { logSwallowed("native_deps.pinned_failed", e, {}, "INFO");  skipped += 1; continue; }
    const overrides = new Set((Array.isArray(doc.overrides) ? doc.overrides : []).flatMap((o) => (o && typeof o === "object" && typeof (o as { name?: unknown }).name === "string" && typeof (o as { version?: unknown }).version === "string") ? [(o as { name: string }).name] : []));
    for (const d of Array.isArray(doc.dependencies) ? doc.dependencies : []) {
      const name = typeof d === "string" ? d : (d && typeof d === "object" && typeof (d as { name?: unknown }).name === "string" ? (d as { name: string }).name : null);
      if (!name) continue;
      const idx = t.indexOf(`"${name}"`);
      add("cpp", "vcpkg", name, `${p}:${idx >= 0 ? lineOf(t, idx) : 1}`, doc["builtin-baseline"] !== undefined || overrides.has(name) ? "declared_pinned" : "declared_unpinned", false);
    }
  }
  for (const p of paths.filter((x) => /(^|\/)conanfile\.(txt|py)$/i.test(x))) {
    const t = text(p);
    if (t === null) continue;
    const lines = t.split("\n");
    let inRequires = !p.endsWith(".txt");
    lines.forEach((ln, i) => {
      const s = ln.trim();
      if (p.endsWith(".txt")) { if (/^\[.*\]$/.test(s)) inRequires = s === "[requires]"; if (!inRequires || s === "" || s.startsWith("#") || s.startsWith("[")) return; }
      else if (!/requires/.test(s)) return;
      const re = /(?:^|["'\s])([A-Za-z0-9_.+-]+)\/([^"'@\s,)]+)(?:@[^"'\s,)]*)?/g;
      for (let m = re.exec(s); m; m = re.exec(s)) {
        add("cpp", "conan", m[1]!, `${p}:${i + 1}`, /^\d[\w.+-]*$/.test(m[2]!) ? "declared_pinned" : "declared_unpinned", false);
      }
    });
  }

  // C#.
  for (const p of paths.filter((x) => extOf(x) === ".cs")) {
    const t = text(p);
    if (t === null) continue;
    const re = /\[\s*(?:[\w.]*\.)?(DllImport|LibraryImport)\s*\(\s*@?"([^"]+)"/g;
    for (let m = re.exec(t); m; m = re.exec(t)) {
      const lib = m[2]!;
      const l = lib.toLowerCase().replace(/\.dll$/, "");
      const knownWindowsSystemLibrary = WINDOWS_LIBS.has(l);
      add("csharp", m[1] === "DllImport" ? "dllimport" : "libraryimport", lib, `${p}:${lineOf(t, m.index)}`, isVendored(lib, have) ? "vendored" : knownWindowsSystemLibrary ? "system" : "unknown", WINDOWS_LIBS.has(l) || lib.toLowerCase().endsWith(".dll"));
    }
  }
  if (input.listZip) {
    for (const p of paths.filter((x) => extOf(x) === ".nupkg")) {
      let names: string[] = [];
      try { names = input.listZip(p); } catch (e) { logSwallowed("native_deps.pinned_failed_2", e);  skipped += 1; continue; }
      for (const n of names.filter((x) => /^runtimes\/[^/]+\/native\//i.test(x)).sort()) {
        add("csharp", "nupkg_native", `${baseName(p)}!${n}`, p, "declared_pinned", /^runtimes\/win/i.test(n));
      }
    }
  }

  // Node.
  for (const p of paths.filter((x) => baseName(x) === "binding.gyp")) {
    const t = text(p);
    if (t === null) continue;
    const re = /['"]target_name['"]\s*:\s*['"]([^'"]+)['"]/g;
    for (let m = re.exec(t); m; m = re.exec(t)) add("node", "node_gyp", m[1]!, `${p}:${lineOf(t, m.index)}`, "vendored", false);
  }
  for (const p of paths.filter((x) => baseName(x) === "package-lock.json")) {
    const t = text(p);
    if (t === null) continue;
    try {
      const lock = JSON.parse(t) as { packages?: Record<string, { hasInstallScript?: boolean; dependencies?: Record<string, string>; optionalDependencies?: Record<string, string>; link?: boolean; version?: string }> };
      for (const [k, v] of Object.entries(lock.packages ?? {}).sort(([a], [b]) => (a < b ? -1 : 1))) {
        if (!k || !v || v.link === true || v.hasInstallScript !== true) continue;
        const deps = Object.keys({ ...(v.dependencies ?? {}), ...(v.optionalDependencies ?? {}) });
        if (!deps.some((d) => NODE_NATIVE_TOOLS.includes(d))) continue;
        add("node", "native_addon", k.replace(/^.*node_modules\//, ""), p, typeof v.version === "string" ? "declared_pinned" : "unknown", false);
      }
    } catch (e) { logSwallowed("native_deps.pinned_failed_3", e);  skipped += 1; }
  }

  // Python.
  for (const p of paths) {
    const e = extOf(p);
    if (e === ".pyx" || e === ".pxd") { add("python", "cython", baseName(p), p, "vendored", false); continue; }
    if (e !== ".py" && baseName(p) !== "pyproject.toml") continue;
    const t = text(p);
    if (t === null) continue;
    if (baseName(p) === "setup.py") {
      const re = /\b(?:Extension|CythonExtension)\s*\(\s*["']([^"']+)["']/g;
      for (let m = re.exec(t); m; m = re.exec(t)) add("python", "extension", m[1]!, `${p}:${lineOf(t, m.index)}`, "vendored", false);
    }
    if (baseName(p) === "pyproject.toml") {
      const m = /^\s*ext[-_]modules\b/m.exec(t);
      if (m) add("python", "extension", "ext-modules", `${p}:${lineOf(t, m.index)}`, "vendored", false);
      continue;
    }
    const re = /\b((?:ctypes\.)?(?:CDLL|WinDLL|OleDLL|PyDLL)|cdll\.LoadLibrary|ffi\.dlopen|(?:ctypes\.util\.)?find_library)\s*\(\s*["']([^"']+)["']/g;
    for (let m = re.exec(t); m; m = re.exec(t)) {
      const lib = m[2]!;
      const win = /WinDLL|OleDLL/.test(m[1]!) || lib.toLowerCase().endsWith(".dll");
      add("python", "ctypes", lib, `${p}:${lineOf(t, m.index)}`, isVendored(lib, have) ? "vendored" : "unknown", win);
    }
  }

  // Deterministic order, then the per-kind cap.
  const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  items.sort((a, b) => cmp(a.ecosystem, b.ecosystem) || cmp(a.kind, b.kind) || cmp(a.name, b.name) || cmp(a.where, b.where));
  const seen = new Set<string>();
  const unique = items.filter((i) => { const k = `${i.ecosystem}|${i.kind}|${i.name}|${i.where}`; if (seen.has(k)) return false; seen.add(k); return true; });
  const perKind = new Map<string, number>();
  const kept: NativeItem[] = [];
  const notListed: Record<string, number> = {};
  for (const i of unique) {
    const k = `${i.ecosystem}/${i.kind}`;
    const n = (perKind.get(k) ?? 0) + 1;
    perKind.set(k, n);
    if (n > NATIVE_CAP_PER_KIND) notListed[k] = (notListed[k] ?? 0) + 1; else kept.push(i);
  }
  return { items: kept, not_listed: notListed, skipped_files: skipped };
}

const ECO_LABEL: Record<NativeEcosystem, string> = { cpp: "C++", csharp: "C#", node: "Node", python: "Python" };
const KIND_LABEL: Record<string, string> = {
  prebuilt_file: "Compiled file", find_package: "find_package", fetch_content: "FetchContent", external_project: "ExternalProject", link_library: "Linked library",
  vcpkg: "vcpkg package", conan: "Conan package", dllimport: "DllImport", libraryimport: "LibraryImport", runtimes_native: "Native runtime file",
  nupkg_native: "Native file inside a NuGet package", node_gyp: "node-gyp target", native_addon: "Node package with native code", cython: "Cython source", extension: "Python extension", ctypes: "Library loaded with ctypes",
};
const SOURCE_PHRASE: Record<NativeSource, string> = {
  declared_pinned: "pinned to a fixed version", declared_unpinned: "not pinned to a fixed version or commit", system: "provided by the operating system", vendored: "included in the project", unknown: "whose provider and version are not established from source",
};
const SOURCE_RANK: Record<NativeSource, number> = { declared_unpinned: 0, system: 1, unknown: 2, vendored: 3, declared_pinned: 4 };

/** Plain-language notes: one summary per ecosystem, at most five item lines, and the Windows-only sentence. */
export function nativeDependencyNotes(result: NativeResult): string[] {
  const notes: string[] = [];
  for (const eco of ["cpp", "csharp", "node", "python"] as const) {
    const list = result.items.filter((i) => i.ecosystem === eco);
    if (list.length === 0) continue;
    const c = (s: NativeSource): number => list.filter((i) => i.source === s).length;
    const parts = [
      c("declared_pinned") ? `${c("declared_pinned")} pinned` : "",
      c("declared_unpinned") ? `${c("declared_unpinned")} unpinned` : "",
      c("system") ? `${c("system")} from your system` : "",
      c("vendored") ? `${c("vendored")} included in the project` : "",
      c("unknown") ? `${c("unknown")} with provider/version not established` : "",
    ].filter(Boolean);
    notes.push(`Native dependencies found (${ECO_LABEL[eco]}): ${list.length} (${parts.join(", ")}). CDAS did not fetch, build or run them. The review continues from source.`);
    const lines = [...list].sort((a, b) => SOURCE_RANK[a.source] - SOURCE_RANK[b.source]).slice(0, 5);
    for (const i of lines) notes.push(`${KIND_LABEL[i.kind] ?? i.kind} '${i.name}' at ${i.where} is ${SOURCE_PHRASE[i.source]} (${i.note}).`);
    if (list.length > 5) notes.push(`${list.length - 5} more ${ECO_LABEL[eco]} native dependencies are in the native_dependencies list.`);
    const win = list.filter((i) => i.windows_only).length;
    if (win) notes.push(`${win} of these only exist on Windows, so they are only used in a Windows container (Docker in Windows containers mode; Windows 10 version 1809 or newer needed).`);
  }
  for (const [k, n] of Object.entries(result.not_listed).sort()) notes.push(`${n} more native dependencies of kind ${k} are not listed.`);
  if (result.skipped_files) notes.push(`${result.skipped_files} file(s) were over the size limit or could not be read, so they were not checked for native dependencies. The review continues.`);
  return notes;
}

/** Reads only the file names from a zip's central directory (never extracts). */
export function listZipNames(absPath: string): string[] {
  const fd = openSync(absPath, "r");
  try {
    const size = fstatSync(fd).size;
    const tailLen = Math.min(size, 66_000);
    const tail = Buffer.alloc(tailLen);
    readSync(fd, tail, 0, tailLen, size - tailLen);
    let eocd = -1;
    for (let i = tailLen - 22; i >= 0; i -= 1) if (tail.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
    if (eocd < 0) return [];
    const count = tail.readUInt16LE(eocd + 10);
    const cdSize = tail.readUInt32LE(eocd + 12);
    const cdOff = tail.readUInt32LE(eocd + 16);
    if (cdSize > 16 * 1024 * 1024) return [];
    const cd = Buffer.alloc(cdSize);
    readSync(fd, cd, 0, cdSize, cdOff);
    const names: string[] = [];
    let o = 0;
    for (let n = 0; n < count && o + 46 <= cdSize; n += 1) {
      if (cd.readUInt32LE(o) !== 0x02014b50) break;
      const nl = cd.readUInt16LE(o + 28), xl = cd.readUInt16LE(o + 30), cl = cd.readUInt16LE(o + 32);
      names.push(cd.toString("utf8", o + 46, o + 46 + nl));
      o += 46 + nl + xl + cl;
    }
    return names;
  } finally { closeSync(fd); }
}
