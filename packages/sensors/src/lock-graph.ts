/**
 * Lockfile readers and dependency-graph evidence (lock-evidence.ts). Each reader parses one lock format statically (nothing is
 * executed or resolved) into the package names it locks and a graph fact:
 *
 * - formats that record dependency edges (npm v2/v3, NuGet packages.lock.json, Cargo.lock, composer.lock, Gemfile.lock,
 *   poetry.lock, uv.lock, pdm.lock, pylock.toml with edges): RESOLVED only when every edge points to a locked package; an edge to
 *   an unlocked package is MISSING (incomplete inventory); a structural defect is MALFORMED;
 * - formats with no edges (gradle.lockfile, Pipfile.lock, hashed requirements files, pylock.toml without edges): INCONCLUSIVE;
 * - Go: RESOLVED only when go.mod says go >= 1.17 (its require list is then the full pruned module graph) and go.sum holds a
 *   checksum for every required module version.
 */

import { parse as parseToml } from "smol-toml";
import { base, dirOf, isRecord, join, parseJson, sortedUnique, type GraphEvidence } from "./lock-evidence.js";
import { logSwallowed } from "@cdas/core";

export type Read<T> = { ok: true; value: T } | { ok: false; reason: string };

const LIST = 5;
const some = (xs: string[]): string => (xs.length > LIST ? `${xs.slice(0, LIST).join(", ")} and ${xs.length - LIST} more` : xs.join(", "));
const closed = (what: string, n: number): GraphEvidence => ({ status: "RESOLVED", reason: `every dependency edge in ${what} points to a locked package (${n} package(s))` });
const gaps = (what: string, missing: string[]): GraphEvidence =>
  ({ status: "MISSING", reason: `${what} references dependencies it does not lock: ${some(sortedUnique(missing))}; the dependency inventory is incomplete` });
const defects = (what: string, bad: string[]): GraphEvidence => ({ status: "MALFORMED", reason: `${what}: ${some(sortedUnique(bad))}` });
export const edgeless = (what: string, n: number): GraphEvidence =>
  ({ status: "INCONCLUSIVE", reason: `${what} records ${n} resolved package(s) but no dependency edges; transitive completeness cannot be established` });

export function toml(text: string, what: string): Read<Record<string, unknown>> {
  try {
    return { ok: true, value: parseToml(text) as Record<string, unknown> };
  } catch (e) { logSwallowed("lock_graph.toml_failed", e, {}, "INFO");
    return { ok: false, reason: `${what} is not valid TOML (${(e as Error).message.split("\n")[0]})` };
  }
}

const strings = (v: unknown): string[] => (isRecord(v) ? Object.keys(v) : []);

// ---------------------------------------------------------------------------------------------------------------------------------
// npm package-lock.json / npm-shrinkwrap.json (lockfileVersion >= 2)
// ---------------------------------------------------------------------------------------------------------------------------------

export const NPM_DEP_FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;

/** A package path is a project (root or workspace) rather than an installed package. */
const isProjectKey = (k: string): boolean => !k.split("/").includes("node_modules");

/** Node's resolution: <dir>/node_modules/<name>, walking up to the lock root (skipping node_modules directories themselves). */
function npmResolve(pkgs: Record<string, unknown>, from: string, name: string): string | null {
  let dir = from;
  for (;;) {
    if (base(dir) !== "node_modules") {
      const key = join(dir, `node_modules/${name}`);
      if (isRecord(pkgs[key])) return key;
    }
    if (dir === "") return null;
    dir = dirOf(dir);
  }
}

/** Graph reachable from one project key of a v2/v3 lock (`packages` already shown to be an object). */
export function npmGraph(lock: string, pkgs: Record<string, unknown>, projectKey: string): GraphEvidence {
  const missing: string[] = [];
  const bad: string[] = [];
  const seen = new Set<string>();
  const queue = [projectKey];
  while (queue.length) {
    const k = queue.shift()!;
    if (seen.has(k)) continue;
    seen.add(k);
    const e = pkgs[k];
    if (!isRecord(e)) { bad.push(`"${k}" is not an object`); continue; }
    if (e["link"] === true) {
      const t = e["resolved"];
      if (typeof t !== "string") bad.push(`"${k}" is a link without a target`);
      else if (!isRecord(pkgs[t])) missing.push(`${t} (link target of ${k})`);
      else queue.push(t);
      continue;
    }
    const project = isProjectKey(k);
    if (!project && typeof e["version"] !== "string") bad.push(`"${k}" has no resolved version`);
    const optionalPeers = new Set(Object.entries(isRecord(e["peerDependenciesMeta"]) ? e["peerDependenciesMeta"] : {})
      .filter(([, m]) => isRecord(m) && m["optional"] === true).map(([n]) => n));
    for (const field of NPM_DEP_FIELDS) {
      if (field === "devDependencies" && !project) continue; // a dependency's own dev dependencies are never installed
      for (const name of strings(e[field])) {
        if (field === "peerDependencies" && optionalPeers.has(name)) continue;
        const r = npmResolve(pkgs, k, name);
        if (r === null) missing.push(`${name} (needed by ${k || "the root project"})`);
        else queue.push(r);
      }
    }
  }
  if (bad.length) return defects(lock, bad);
  if (missing.length) return gaps(lock, missing);
  return closed(`${lock} reachable from ${projectKey === "" ? "the root project" : `"${projectKey}"`}`, seen.size);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// NuGet packages.lock.json
// ---------------------------------------------------------------------------------------------------------------------------------

export interface NugetLockEntry { name: string; type: string; requested: string | null }
/** Target framework (and RID) section -> lower-cased package id -> entry. */
export type NugetLock = Map<string, Map<string, NugetLockEntry & { deps: string[]; resolved: unknown }>>;

export function readNugetLock(lock: string, text: string): Read<NugetLock> {
  const j = parseJson(text);
  if (j === null) return { ok: false, reason: `${lock} is not a JSON object` };
  if (j["version"] !== 1 && j["version"] !== 2) return { ok: false, reason: `${lock}: version ${String(j["version"])} is not a NuGet lock version CDAS reads (1 or 2)` };
  if (!isRecord(j["dependencies"])) return { ok: false, reason: `${lock} has no "dependencies" object` };
  const out: NugetLock = new Map();
  for (const [tfm, sec] of Object.entries(j["dependencies"])) {
    if (!isRecord(sec)) return { ok: false, reason: `${lock}: section "${tfm}" is not an object` };
    const m = new Map<string, NugetLockEntry & { deps: string[]; resolved: unknown }>();
    for (const [name, e] of Object.entries(sec)) {
      if (!isRecord(e) || typeof e["type"] !== "string") return { ok: false, reason: `${lock}: "${tfm}" entry ${name} has no type` };
      m.set(name.toLowerCase(), { name, type: e["type"], requested: typeof e["requested"] === "string" ? e["requested"] : null, deps: strings(e["dependencies"]), resolved: e["resolved"] });
    }
    out.set(tfm, m);
  }
  return { ok: true, value: out };
}

export function nugetGraph(lock: string, l: NugetLock): GraphEvidence {
  const missing: string[] = [];
  const bad: string[] = [];
  let n = 0;
  for (const [tfm, sec] of [...l.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    for (const e of sec.values()) {
      n++;
      if (!["Direct", "Transitive", "Project", "CentralTransitive"].includes(e.type)) bad.push(`"${tfm}" ${e.name} has unknown type ${e.type}`);
      if (e.type !== "Project" && typeof e.resolved !== "string") bad.push(`"${tfm}" ${e.name} has no resolved version`);
      for (const d of e.deps) if (!sec.has(d.toLowerCase())) missing.push(`${d} (needed by ${e.name}, ${tfm})`);
    }
  }
  if (l.size === 0) return { status: "INCONCLUSIVE", reason: `${lock} records no target framework sections` };
  if (bad.length) return defects(lock, bad);
  if (missing.length) return gaps(lock, missing);
  return closed(lock, n);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Cargo.lock
// ---------------------------------------------------------------------------------------------------------------------------------

export interface CargoPackage { name: string; version: string; source: string | null; deps: string[] }

export function readCargoLock(lock: string, text: string): Read<CargoPackage[]> {
  const t = toml(text, lock);
  if (!t.ok) return t;
  const pk = t.value["package"] ?? [];
  if (!Array.isArray(pk)) return { ok: false, reason: `${lock}: "package" is not an array of tables` };
  const out: CargoPackage[] = [];
  for (const p of pk) {
    if (!isRecord(p) || typeof p["name"] !== "string" || typeof p["version"] !== "string") return { ok: false, reason: `${lock}: a [[package]] has no name or version` };
    const deps = p["dependencies"] ?? [];
    if (!Array.isArray(deps) || deps.some((d) => typeof d !== "string")) return { ok: false, reason: `${lock}: ${p["name"]} dependencies is not a list of strings` };
    out.push({ name: p["name"], version: p["version"], source: typeof p["source"] === "string" ? p["source"] : null, deps: deps as string[] });
  }
  return { ok: true, value: out };
}

/** A Cargo.lock dependency reference: "name", "name version" or "name version (source)". */
export function cargoResolve(pkgs: CargoPackage[], ref: string): CargoPackage[] {
  const m = /^(\S+)(?: (\S+))?(?: \((.+)\))?$/.exec(ref);
  if (m === null) return [];
  return pkgs.filter((p) => p.name === m[1] && (m[2] === undefined || p.version === m[2]) && (m[3] === undefined || p.source === m[3]));
}

export function cargoGraph(lock: string, pkgs: CargoPackage[]): GraphEvidence {
  const missing: string[] = [];
  const bad: string[] = [];
  for (const p of pkgs)
    for (const d of p.deps) {
      const r = cargoResolve(pkgs, d);
      if (r.length === 0) missing.push(`${d} (needed by ${p.name} ${p.version})`);
      else if (r.length > 1) bad.push(`${p.name} ${p.version} references "${d}", which matches ${r.length} locked packages`);
    }
  if (bad.length) return defects(lock, bad);
  if (missing.length) return gaps(lock, missing);
  return closed(lock, pkgs.length);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// composer.lock
// ---------------------------------------------------------------------------------------------------------------------------------

/** Platform requirements (PHP itself, extensions, system libraries, Composer APIs) are not packages a lock records. */
export const isComposerPlatform = (n: string): boolean =>
  /^(php(-64bit|-ipv6|-zts|-debug)?|hhvm|composer|composer-(plugin|runtime)-api)$/i.test(n) || /^(ext|lib)-/i.test(n);

export interface ComposerLock { names: Set<string>; packages: { name: string; require: string[] }[] }

export function readComposerLock(lock: string, text: string): Read<ComposerLock> {
  const j = parseJson(text);
  if (j === null) return { ok: false, reason: `${lock} is not a JSON object` };
  const names = new Set<string>();
  const packages: ComposerLock["packages"] = [];
  for (const key of ["packages", "packages-dev"]) {
    const list = j[key] ?? [];
    if (!Array.isArray(list)) return { ok: false, reason: `${lock}: "${key}" is not an array` };
    for (const p of list) {
      if (!isRecord(p) || typeof p["name"] !== "string" || typeof p["version"] !== "string") return { ok: false, reason: `${lock}: a "${key}" entry has no name or version` };
      const name = p["name"].toLowerCase();
      names.add(name);
      for (const alias of [...strings(p["provide"]), ...strings(p["replace"])]) names.add(alias.toLowerCase());
      packages.push({ name, require: strings(p["require"]).map((r) => r.toLowerCase()) });
    }
  }
  return { ok: true, value: { names, packages } };
}

export function composerGraph(lock: string, l: ComposerLock): GraphEvidence {
  const missing = l.packages.flatMap((p) => p.require.filter((r) => !isComposerPlatform(r) && !l.names.has(r)).map((r) => `${r} (needed by ${p.name})`));
  return missing.length ? gaps(lock, missing) : closed(lock, l.packages.length);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Gemfile.lock
// ---------------------------------------------------------------------------------------------------------------------------------

export interface GemLock { specs: Map<string, string[]>; direct: string[]; bundler: boolean }

export function readGemLock(lock: string, text: string): Read<GemLock> {
  const specs = new Map<string, string[]>();
  const direct: string[] = [];
  let section = "";
  let inSpecs = false;
  let current: string | null = null;
  let bundler = false;
  for (const raw of text.split(/\r?\n/)) {
    if (raw.trim() === "") continue;
    if (!raw.startsWith(" ")) { section = raw.trim(); inSpecs = false; current = null; if (section === "BUNDLED WITH") bundler = true; continue; }
    if (["GEM", "GIT", "PATH", "PLUGIN SOURCE"].includes(section)) {
      if (raw === "  specs:") { inSpecs = true; continue; }
      if (!inSpecs) continue;
      const spec = /^ {4}([^\s(]+) \(([^)]+)\)$/.exec(raw);
      const dep = /^ {6}([^\s(]+)(?: \([^)]*\))?$/.exec(raw);
      if (spec) { current = spec[1]!; if (!specs.has(current)) specs.set(current, []); }
      else if (dep && current !== null) specs.get(current)!.push(dep[1]!);
      else return { ok: false, reason: `${lock}: unrecognised specs line "${raw.trim()}" in ${section}` };
    } else if (section === "DEPENDENCIES") {
      const d = /^ {2}([^\s(!]+)!?(?: \([^)]*\))?$/.exec(raw);
      if (!d) return { ok: false, reason: `${lock}: unrecognised DEPENDENCIES line "${raw.trim()}"` };
      direct.push(d[1]!);
    }
  }
  if (specs.size === 0 && direct.length === 0) return { ok: false, reason: `${lock} has no specs and no DEPENDENCIES section` };
  return { ok: true, value: { specs, direct, bundler } };
}

export function gemGraph(lock: string, l: GemLock): GraphEvidence {
  const has = (n: string): boolean => l.specs.has(n) || (n === "bundler" && l.bundler);
  const missing = [
    ...l.direct.filter((d) => !has(d)).map((d) => `${d} (listed in DEPENDENCIES)`),
    ...[...l.specs.entries()].flatMap(([s, deps]) => deps.filter((d) => !has(d)).map((d) => `${d} (needed by ${s})`)),
  ];
  return missing.length ? gaps(lock, missing) : closed(lock, l.specs.size);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Python: poetry.lock, uv.lock, pdm.lock, pylock.toml, Pipfile.lock, hashed requirements files
// ---------------------------------------------------------------------------------------------------------------------------------

/** PEP 503 normalized name. */
export const pyName = (n: string): string => n.toLowerCase().replace(/[-_.]+/g, "-");
/** Name of a PEP 508 requirement string, or null. */
export const pyReqName = (r: string): string | null => {
  const m = /^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)/.exec(r);
  return m === null ? null : pyName(m[1]!);
};

export interface PyLock { format: string; names: Set<string>; graph: GraphEvidence }

function pyTables(lock: string, doc: Record<string, unknown>, key: string): Read<Record<string, unknown>[]> {
  const pk = doc[key] ?? [];
  if (!Array.isArray(pk) || pk.some((p) => !isRecord(p) || typeof p["name"] !== "string")) return { ok: false, reason: `${lock}: "${key}" is not an array of named tables` };
  return { ok: true, value: pk as Record<string, unknown>[] };
}

function pyClosure(lock: string, edges: [string, string[]][]): GraphEvidence {
  const names = new Set(edges.map(([n]) => n));
  const missing = edges.flatMap(([n, ds]) => ds.filter((d) => !names.has(d)).map((d) => `${d} (needed by ${n})`));
  return missing.length ? gaps(lock, missing) : closed(lock, names.size);
}

export function readPyLock(lock: string, text: string): Read<PyLock> {
  const b = base(lock);
  if (b === "Pipfile.lock") {
    const j = parseJson(text);
    if (j === null) return { ok: false, reason: `${lock} is not a JSON object` };
    if (!isRecord(j["default"] ?? {}) || !isRecord(j["develop"] ?? {})) return { ok: false, reason: `${lock}: "default" / "develop" are not objects` };
    const names = new Set([...strings(j["default"]), ...strings(j["develop"])].map(pyName));
    return { ok: true, value: { format: "pipfile", names, graph: edgeless(lock, names.size) } };
  }
  if (/^requirements[^/]*\.txt$/.test(b)) {
    const r = readHashedRequirements(text);
    if (!r.ok) return { ok: false, reason: `${lock}: ${r.reason}` };
    return { ok: true, value: { format: "requirements", names: new Set(r.value), graph: edgeless(lock, r.value.length) } };
  }
  const t = toml(text, lock);
  if (!t.ok) return t;
  if (b === "poetry.lock") {
    const pk = pyTables(lock, t.value, "package");
    if (!pk.ok) return pk;
    const edges: [string, string[]][] = pk.value.map((p) => {
      const deps = isRecord(p["dependencies"]) ? Object.entries(p["dependencies"]) : [];
      // A dependency is optional (an extra) only when every constraint for it says optional = true.
      const req = deps.filter(([, s]) => !(Array.isArray(s) ? s.length > 0 && s.every((x) => isRecord(x) && x["optional"] === true) : isRecord(s) && s["optional"] === true));
      return [pyName(p["name"] as string), req.map(([n]) => pyName(n)).filter((n) => n !== "python")];
    });
    return { ok: true, value: { format: "poetry", names: new Set(edges.map(([n]) => n)), graph: pyClosure(lock, edges) } };
  }
  if (b === "uv.lock") {
    const pk = pyTables(lock, t.value, "package");
    if (!pk.ok) return pk;
    const named = (v: unknown): string[] => (Array.isArray(v) ? v.flatMap((d) => (isRecord(d) && typeof d["name"] === "string" ? [pyName(d["name"])] : [])) : []);
    const groups = (v: unknown): string[] => (isRecord(v) ? Object.values(v).flatMap(named) : []);
    const edges: [string, string[]][] = pk.value.map((p) => {
      const src = isRecord(p["source"]) ? p["source"] : {};
      const root = src["editable"] === "." || src["virtual"] === ".";
      // The project's own extras and dev groups are locked; a dependency's extras are locked only where something requests them.
      return [pyName(p["name"] as string), [...named(p["dependencies"]), ...(root ? [...groups(p["optional-dependencies"]), ...groups(p["dev-dependencies"])] : [])]];
    });
    return { ok: true, value: { format: "uv", names: new Set(edges.map(([n]) => n)), graph: pyClosure(lock, edges) } };
  }
  if (b === "pdm.lock") {
    const pk = pyTables(lock, t.value, "package");
    if (!pk.ok) return pk;
    const edges: [string, string[]][] = pk.value.map((p) => [pyName(p["name"] as string),
      (Array.isArray(p["dependencies"]) ? p["dependencies"] : []).flatMap((d) => { const n = typeof d === "string" ? pyReqName(d) : null; return n === null ? [] : [n]; })]);
    return { ok: true, value: { format: "pdm", names: new Set(edges.map(([n]) => n)), graph: pyClosure(lock, edges) } };
  }
  if (/^pylock(\.[^/]+)?\.toml$/.test(b)) {
    const pk = pyTables(lock, t.value, "packages");
    if (!pk.ok) return pk;
    const names = new Set(pk.value.map((p) => pyName(p["name"] as string)));
    if (pk.value.length === 0 || !pk.value.every((p) => Array.isArray(p["dependencies"])))
      return { ok: true, value: { format: "pylock", names, graph: edgeless(lock, names.size) } };
    const edges: [string, string[]][] = pk.value.map((p) => [pyName(p["name"] as string),
      (p["dependencies"] as unknown[]).flatMap((d) => (isRecord(d) && typeof d["name"] === "string" ? [pyName(d["name"])] : []))]);
    return { ok: true, value: { format: "pylock", names, graph: pyClosure(lock, edges) } };
  }
  return { ok: false, reason: `${lock}: not a Python lock format CDAS reads` };
}

/**
 * A requirements file is a lock only when every requirement is an exact `name==version` pin carrying at least one --hash, and the file
 * is self-contained (no -r / -c includes, editable or URL requirements). Returns the normalized names, or why it is not a lock.
 */
export function readHashedRequirements(text: string): Read<string[]> {
  const logical = text.replace(/\\\r?\n/g, " ").split(/\r?\n/).map((l) => l.replace(/(^|\s)#.*$/, "").trim()).filter((l) => l !== "");
  const names: string[] = [];
  for (const l of logical) {
    if (l.startsWith("-")) {
      if (/^(-r|--requirement|-c|--constraint|-e|--editable)\b/.test(l)) return { ok: false, reason: `"${l.split(/\s/)[0]}" makes it depend on other input; it is not a self-contained lock` };
      continue; // index / option lines
    }
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;*]+)(\s*;.*?)?((?:\s+--hash[=\s]+\S+)*)\s*$/.exec(l);
    if (m === null) return { ok: false, reason: `"${l.slice(0, 80)}" is not an exact == pin` };
    if (!/--hash[=\s]+sha(256|384|512):[0-9a-f]+/.test(m[5] ?? "")) return { ok: false, reason: `${m[1]}==${m[3]} carries no --hash` };
    names.push(pyName(m[1]!));
  }
  if (names.length === 0) return { ok: false, reason: "it pins no requirements" };
  return { ok: true, value: sortedUnique(names) };
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Gradle lockfile (edgeless)
// ---------------------------------------------------------------------------------------------------------------------------------

export function gradleLockGraph(lock: string, text: string): GraphEvidence {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== "" && !l.startsWith("#"));
  const bad = lines.filter((l) => !/^([^:=\s]+:[^:=\s]+:[^:=\s]+=[\w,-]*|empty=[\w,-]*)$/.test(l));
  if (bad.length) return defects(lock, bad.map((l) => `unrecognised line "${l.slice(0, 80)}"`));
  return edgeless(lock, lines.filter((l) => !l.startsWith("empty=")).length);
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Go
// ---------------------------------------------------------------------------------------------------------------------------------

export interface GoMod { module: string | null; go: string | null; require: { path: string; version: string }[]; replace: { from: string; fromVersion: string | null; to: string; toVersion: string | null }[] }

/** go.mod directives (module, go, require, replace); other directives are accepted and ignored. */
export function readGoMod(path: string, text: string): Read<GoMod> {
  const out: GoMod = { module: null, go: null, require: [], replace: [] };
  let block: string | null = null;
  const lines = text.split(/\r?\n/).map((l) => l.replace(/\/\/.*$/, "").trim());
  for (const l of lines) {
    if (l === "") continue;
    if (block !== null) {
      if (l === ")") { block = null; continue; }
      if (!directive(block, l)) return { ok: false, reason: `${path}: unrecognised ${block} line "${l}"` };
      continue;
    }
    const m = /^(\w+)\s*(.*)$/.exec(l);
    if (m === null) return { ok: false, reason: `${path}: unrecognised line "${l}"` };
    if (m[2] === "(") { block = m[1]!; continue; }
    if (!directive(m[1]!, m[2]!)) return { ok: false, reason: `${path}: unrecognised ${m[1]} directive "${m[2]}"` };
  }
  if (block !== null) return { ok: false, reason: `${path}: unterminated ${block} block` };
  return { ok: true, value: out };

  function directive(kind: string, rest: string): boolean {
    const unq = (s: string): string => s.replace(/^"(.*)"$/, "$1");
    if (kind === "module") { out.module = unq(rest); return rest !== ""; }
    if (kind === "go") { out.go = rest; return /^\d+\.\d+(\.\d+)?$/.test(rest); }
    if (kind === "require") {
      const r = /^(\S+)\s+(\S+)$/.exec(rest);
      if (r === null) return false;
      out.require.push({ path: unq(r[1]!), version: r[2]! });
      return true;
    }
    if (kind === "replace") {
      const r = /^(\S+)(?:\s+(\S+))?\s+=>\s+(\S+)(?:\s+(\S+))?$/.exec(rest);
      if (r === null) return false;
      out.replace.push({ from: unq(r[1]!), fromVersion: r[2] ?? null, to: unq(r[3]!), toVersion: r[4] ?? null });
      return true;
    }
    return true; // exclude, retract, toolchain, godebug, tool, ignore: no effect on which versions are required
  }
}

const goAtLeast117 = (v: string): boolean => { const [ma, mi] = v.split(".").map(Number); return ma! > 1 || (ma === 1 && mi! >= 17); };

export function goGraph(gomod: string, mod: GoMod, gosum: string, sumText: string): GraphEvidence {
  const lines = sumText.split(/\r?\n/).filter((l) => l.trim() !== "");
  const bad = lines.filter((l) => !/^\S+ \S+ h1:[A-Za-z0-9+/=]+$/.test(l));
  if (bad.length) return defects(gosum, bad.map((l) => `unrecognised line "${l.slice(0, 80)}"`));
  if (mod.go === null || !goAtLeast117(mod.go))
    return { status: "INCONCLUSIVE", reason: `${gomod} declares go ${mod.go ?? "(none)"}; below go 1.17 the require list is not the full module graph, so go.sum alone cannot show it resolved` };
  const sums = new Set(lines.map((l) => { const [p, v] = l.split(" "); return `${p} ${v!.replace(/\/go\.mod$/, "")}`; }));
  const missing: string[] = [];
  const local: string[] = [];
  for (const r of mod.require) {
    const rep = mod.replace.find((x) => x.from === r.path && (x.fromVersion === null || x.fromVersion === r.version));
    if (rep !== undefined && rep.toVersion === null) { local.push(`${r.path} => ${rep.to}`); continue; } // in-tree module: no checksum
    const [p, v] = rep !== undefined ? [rep.to, rep.toVersion!] : [r.path, r.version];
    if (!sums.has(`${p} ${v}`)) missing.push(`${p} ${v}`);
  }
  if (missing.length) return { status: "MISSING", reason: `${gosum} has no checksum for ${some(missing)}; the module graph is not shown resolved` };
  return { status: "RESOLVED", reason: `go ${mod.go}: ${gosum} has a checksum for every one of ${mod.require.length - local.length} required module version(s)${local.length ? `; ${local.length} local replacement(s) are in-tree (${some(local)})` : ""}` };
}
