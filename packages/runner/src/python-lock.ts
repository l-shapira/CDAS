import { sha256Hex, logSwallowed } from "@cdas/core";
import { parse as parseToml } from "smol-toml";
import type { PythonImage } from "./python-images.js";
import { evaluateMarker, imageMarkerEnv, normalizeName, parseWheelName, supportedTags, wheelRank, type MarkerEnv } from "./python-markers.js";
import { pep440Spec, poetrySpec, type BoundFileReader } from "./python-runtime.js";

/**
 * Python lockfiles (audit §6.1 "Lockfiles"). Five formats are read: pylock.toml (PEP 751), uv.lock, requirements.txt with
 * `--hash`, poetry.lock and Pipfile.lock. Each is reduced to the exact package versions the selected image needs (markers and
 * dependency groups evaluated for that image) with the sha256 digests the lockfile records. CDAS never resolves versions: a
 * package without an exact version and at least one sha256, a non-index source (VCS, path, URL, editable), an unevaluable
 * marker or an unsupported option refuses the whole plan with a precise reason. A matching hash proves integrity, not safety.
 */

export type LockFormat = "pylock" | "uv" | "requirements" | "poetry" | "pipfile";

export interface LockedFile {
  /** Distribution filename, or null when the lockfile records only a digest (resolved later via the index JSON API). */
  filename: string | null;
  url: string | null;
  sha256: string;
}

export interface LockedPackage {
  /** PEP 503 normalized name. */
  name: string;
  version: string;
  /** Every artifact digest the lockfile allows for this version. */
  files: LockedFile[];
}

export interface LockPlan {
  format: LockFormat;
  path: string;
  /** SHA-256 of the lockfile bytes. */
  sha256: string;
  /** Dependency groups actually included. */
  groups: string[];
  /** Packages the image needs, sorted by name. */
  packages: LockedPackage[];
  notes: string[];
}

export type LockResult = { ok: true; plan: LockPlan } | { ok: false; format: LockFormat | null; path: string; reasons: string[] };

export const MAX_LOCKFILE_BYTES = 16 * 1024 * 1024;

/** Lockfile names CDAS looks for at the repository root (the approval may name any of these formats at another path). */
export const LOCKFILE_CANDIDATES = ["pylock.toml", "uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt"] as const;

export function lockFormatOf(path: string): LockFormat | null {
  const base = path.split("/").pop()!;
  if (base === "pylock.toml" || /^pylock\.[^.]+\.toml$/.test(base)) return "pylock";
  if (base === "uv.lock") return "uv";
  if (base === "poetry.lock") return "poetry";
  if (base === "Pipfile.lock") return "pipfile";
  if (base.endsWith(".txt")) return "requirements";
  return null;
}

/** Repository signals that third-party packages are needed, with the files that show it. Empty means standard-library only. */
export function dependencySignals(read: BoundFileReader): string[] {
  const s: string[] = [];
  const pp = read("pyproject.toml");
  if (pp !== null) {
    try {
      const doc: unknown = parseToml(pp.toString("utf8"));
      const deps = at(doc, "project", "dependencies");
      if (Array.isArray(deps) && deps.length > 0) s.push(`pyproject.toml [project].dependencies lists ${deps.length} package(s)`);
      const opt = obj(at(doc, "project", "optional-dependencies"));
      if (Object.keys(opt).length > 0) s.push(`pyproject.toml [project].optional-dependencies declares ${Object.keys(opt).length} extra(s)`);
      if (Object.keys(obj(at(doc, "tool", "poetry", "dependencies"))).some((k) => k !== "python")) s.push("pyproject.toml [tool.poetry.dependencies] lists packages");
      const groups = Object.keys(obj(at(doc, "dependency-groups")));
      if (groups.length > 0) s.push(`pyproject.toml [dependency-groups] declares ${groups.join(", ")}`);
    } catch (e) { logSwallowed("python_lock.dependency_signals_failed", e);  s.push("pyproject.toml is present but not valid TOML, so its dependencies cannot be ruled out"); }
  }
  for (const f of ["requirements.txt", "Pipfile", "setup.py", "setup.cfg", ...LOCKFILE_CANDIDATES.filter((x) => x !== "requirements.txt")])
    if (read(f) !== null) s.push(f === "setup.py" ? "setup.py is present (its install_requires cannot be read without running it)" : `${f} is present`);
  return s;
}

/** Untyped document access: parsed TOML/JSON is `unknown` until each field is checked. */
type Rec = Record<string, unknown>;
const obj = (x: unknown): Rec => (x !== null && typeof x === "object" && !Array.isArray(x) ? x as Rec : {});
const arr = (x: unknown): unknown[] => (Array.isArray(x) ? x as unknown[] : []);
const recs = (x: unknown): Rec[] => arr(x).map(obj);
const at = (x: unknown, ...keys: string[]): unknown => keys.reduce<unknown>((v, k) => obj(v)[k], x);

const SHA = /^[0-9a-f]{64}$/;
const shaOf = (h: unknown): string | null => {
  if (typeof h !== "string") return null;
  const m = /^sha256[:=]([0-9a-fA-F]{64})$/.exec(h.trim());
  return m ? m[1]!.toLowerCase() : null;
};
const basename = (u: string) => decodeURIComponent(u.split(/[?#]/)[0]!.split("/").pop()!);

/** A PEP 508 requirement string (name, extras, specifier, marker); URL requirements are refused. */
export function parseRequirement(s: string): { name: string; extras: string[]; spec: string; marker: string | null } | string {
  const m = /^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[([^\]]*)\])?\s*([^;@]*?)\s*(?:;\s*(.+))?$/.exec(s);
  if (!m) return /@/.test(s) ? `'${s}' is a direct URL requirement; only index packages can be locked and verified` : `'${s}' is not a valid requirement`;
  return { name: normalizeName(m[1]!), extras: (m[2] ?? "").split(",").map((e) => e.trim()).filter(Boolean), spec: m[3]!.replace(/^\(|\)$/g, "").trim(), marker: m[4]?.trim() ?? null };
}

interface Ctx { env: MarkerEnv; groups: string[]; reasons: string[] }
/** Marker truth for this image; an unevaluable marker records a reason and counts as included (so the plan is refused). */
function applies(c: Ctx, marker: unknown, where: string, extras: readonly string[] = []): boolean {
  if (marker === undefined || marker === null || marker === "") return true;
  if (typeof marker !== "string") { c.reasons.push(`${where}: marker is not a string`); return true; }
  const v = evaluateMarker(marker, c.env, extras, c.groups);
  if (typeof v === "string") { c.reasons.push(`${where}: ${v}`); return true; }
  return v;
}

function finish(format: LockFormat, path: string, bytes: Buffer, c: Ctx, pkgs: Map<string, LockedPackage>, notes: string[]): LockResult {
  for (const p of pkgs.values()) {
    if (p.files.length === 0) c.reasons.push(`${p.name} ${p.version}: the lockfile records no sha256 for any artifact; it cannot be verified`);
    for (const f of p.files) if (!SHA.test(f.sha256)) c.reasons.push(`${p.name} ${p.version}: '${f.sha256}' is not a sha256 digest`);
  }
  if (c.reasons.length) return { ok: false, format, path, reasons: [...new Set(c.reasons)] };
  const packages = [...pkgs.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
  return { ok: true, plan: { format, path, sha256: sha256Hex(bytes), groups: [...c.groups].sort(), packages, notes } };
}

function add(c: Ctx, pkgs: Map<string, LockedPackage>, p: LockedPackage) {
  const prev = pkgs.get(p.name);
  if (prev !== undefined && prev.version !== p.version) c.reasons.push(`${p.name}: both ${prev.version} and ${p.version} apply to this image; one environment cannot hold both`);
  else pkgs.set(p.name, p);
}

function readPylock(path: string, doc: Rec, c: Ctx, pkgs: Map<string, LockedPackage>, notes: string[]) {
  if (typeof doc["lock-version"] !== "string" || !/^1\.\d+$/.test(doc["lock-version"])) c.reasons.push(`${path}: lock-version ${JSON.stringify(doc["lock-version"])} is not a supported PEP 751 version (1.x)`);
  const unknownGroups = c.groups.filter((g) => !arr(doc["dependency-groups"]).includes(g));
  if (unknownGroups.length) c.reasons.push(`${path}: dependency group(s) ${unknownGroups.join(", ")} are not declared by the lockfile`);
  c.groups = [...new Set([...c.groups, ...arr(doc["default-groups"]).map(String)])];
  if (doc["requires-python"] !== undefined) notes.push(`${path} requires-python '${String(doc["requires-python"])}'`);
  for (const p of recs(doc.packages)) {
    const name = normalizeName(String(p.name)), where = `${path} package ${name}`;
    if (!applies(c, p.marker, where)) continue;
    if (p.vcs !== undefined || p.directory !== undefined || p.archive !== undefined) { c.reasons.push(`${where}: a ${p.vcs !== undefined ? "VCS" : p.directory !== undefined ? "directory" : "archive"} source cannot be fetched and verified from the index`); continue; }
    if (typeof p.version !== "string") { c.reasons.push(`${where}: no exact version`); continue; }
    const files: LockedFile[] = [];
    for (const f of [...recs(p.wheels), ...(p.sdist !== undefined ? [obj(p.sdist)] : [])]) {
      if (f.path !== undefined && f.url === undefined) { c.reasons.push(`${where}: artifact '${String(f.path)}' is a local path, not an index file`); continue; }
      const filename = typeof f.name === "string" ? f.name : typeof f.url === "string" ? basename(f.url) : null;
      files.push({ filename, url: typeof f.url === "string" ? f.url : null, sha256: String(at(f, "hashes", "sha256") ?? "").toLowerCase() });
    }
    add(c, pkgs, { name, version: p.version, files });
  }
}

function readUv(path: string, doc: Rec, c: Ctx, pkgs: Map<string, LockedPackage>, notes: string[]) {
  if (doc.version !== 1) c.reasons.push(`${path}: uv lock version ${JSON.stringify(doc.version)} is not supported (1)`);
  const all = recs(doc.package);
  const byName = new Map<string, Rec[]>();
  for (const p of all) { const n = normalizeName(String(p.name)); byName.set(n, [...(byName.get(n) ?? []), p]); }
  const roots = all.filter((p) => at(p, "source", "editable") !== undefined || at(p, "source", "virtual") !== undefined);
  if (roots.length === 0) { c.reasons.push(`${path}: no workspace package (editable or virtual source) to start from`); return; }
  notes.push(`${path}: workspace member(s) ${roots.map((r) => String(r.name)).sort().join(", ")} are the reviewed project itself and are not installed from the index`);
  const seen = new Set<string>();
  const groupSeen = new Set<string>();
  const visit = (p: Rec, extras: string[]) => {
    const key = `${normalizeName(String(p.name))}@${String(p.version)}[${[...extras].sort().join(",")}]`;
    if (seen.has(key)) return;
    seen.add(key);
    const name = normalizeName(String(p.name)), where = `${path} package ${name}`;
    const isRoot = roots.includes(p);
    if (!isRoot) {
      if (at(p, "source", "registry") === undefined) c.reasons.push(`${where}: source ${JSON.stringify(p.source)} is not an index registry; it cannot be fetched and verified`);
      else {
        const files: LockedFile[] = [...recs(p.wheels), ...(p.sdist !== undefined ? [obj(p.sdist)] : [])].map((f) =>
          ({ filename: typeof f.url === "string" ? basename(f.url) : null, url: typeof f.url === "string" ? f.url : null, sha256: shaOf(f.hash) ?? String(f.hash) }));
        add(c, pkgs, { name, version: String(p.version), files });
      }
    }
    const edges: Rec[] = recs(p.dependencies);
    for (const e of extras) edges.push(...recs(at(p, "optional-dependencies", e)));
    if (isRoot) for (const g of c.groups) { const d = at(p, "dev-dependencies", g); if (d !== undefined) { groupSeen.add(g); edges.push(...recs(d)); } }
    for (const e of edges) {
      const en = normalizeName(String(e.name));
      if (!applies(c, e.marker, `${where} -> ${en}`)) continue;
      const cands = (byName.get(en) ?? []).filter((x) => e.version === undefined || x.version === e.version);
      if (cands.length !== 1) { c.reasons.push(`${where} -> ${en}: ${cands.length === 0 ? "not in the lockfile" : "several locked versions and the edge names none"}`); continue; }
      visit(cands[0]!, arr(e.extra).map(String));
    }
  };
  for (const r of roots) visit(r, []);
  const missing = c.groups.filter((g) => !groupSeen.has(g));
  if (missing.length) c.reasons.push(`${path}: dependency group(s) ${missing.join(", ")} are not declared by any workspace member`);
}

function readPoetry(path: string, doc: Rec, read: BoundFileReader, c: Ctx, pkgs: Map<string, LockedPackage>, notes: string[]) {
  const pp = read("pyproject.toml");
  let proj: unknown = {};
  try { proj = pp === null ? {} : parseToml(pp.toString("utf8")); } catch (e) { logSwallowed("python_lock.read_poetry_failed", e, {}, "INFO");  c.reasons.push(`pyproject.toml is not valid TOML: ${(e as Error).message.split("\n")[0]}`); return; }
  if (pp === null) { c.reasons.push("poetry.lock needs pyproject.toml to know which packages are direct dependencies"); return; }
  const all = recs(doc.package);
  const byName = new Map<string, Rec[]>();
  for (const p of all) { const n = normalizeName(String(p.name)); byName.set(n, [...(byName.get(n) ?? []), p]); }
  // Direct dependencies: PEP 621 strings and/or Poetry tables (main, then requested groups).
  type Edge = { name: string; extras: string[]; marker: unknown; python?: unknown; where: string };
  const direct: Edge[] = [];
  for (const s of arr(at(proj, "project", "dependencies"))) {
    const r = parseRequirement(String(s));
    if (typeof r === "string") c.reasons.push(`pyproject.toml: ${r}`); else direct.push({ name: r.name, extras: r.extras, marker: r.marker, where: "pyproject.toml [project]" });
  }
  const tableEdges = (t: unknown, where: string) => {
    for (const [k, v] of Object.entries(obj(t))) {
      if (k === "python") continue;
      for (const one of Array.isArray(v) ? v : [v]) {
        const o = obj(one);
        if (o.optional === true) continue;
        if (o.git !== undefined || o.path !== undefined || o.url !== undefined) { c.reasons.push(`${where} ${k}: a ${o.git !== undefined ? "git" : o.path !== undefined ? "path" : "URL"} dependency cannot be fetched and verified from the index`); continue; }
        direct.push({ name: normalizeName(k), extras: arr(o.extras).map(String), marker: o.markers, python: o.python, where });
      }
    }
  };
  tableEdges(at(proj, "tool", "poetry", "dependencies"), "pyproject.toml [tool.poetry.dependencies]");
  for (const g of c.groups) {
    const t = at(proj, "tool", "poetry", "group", g, "dependencies") ?? (g === "dev" ? at(proj, "tool", "poetry", "dev-dependencies") : undefined);
    if (t === undefined) c.reasons.push(`pyproject.toml declares no Poetry dependency group '${g}'`);
    tableEdges(t, `pyproject.toml group ${g}`);
  }
  const pyOk = (python: unknown, where: string): boolean => {
    if (python === undefined) return true;
    const t = typeof python === "string" ? poetrySpec(python) : null;
    if (t === null) { c.reasons.push(`${where}: python constraint ${JSON.stringify(python)} cannot be evaluated`); return true; }
    return t(c.env.python_full_version!.split(".").map(Number));
  };
  const seen = new Set<string>();
  const visit = (e: Edge) => {
    if (!applies(c, e.marker, `${e.where} -> ${e.name}`) || !pyOk(e.python, `${e.where} -> ${e.name}`)) return;
    const cands = byName.get(e.name) ?? [];
    if (cands.length !== 1) { c.reasons.push(`${e.where} -> ${e.name}: ${cands.length === 0 ? "not in poetry.lock" : "several locked versions; CDAS does not choose between them"}`); return; }
    const p = cands[0]!;
    const key = `${e.name}[${[...e.extras].sort().join(",")}]`;
    if (seen.has(key)) return;
    seen.add(key);
    const where = `${path} package ${e.name}`;
    if (p.source !== undefined && at(p, "source", "type") !== "pypi") { c.reasons.push(`${where}: source type '${String(at(p, "source", "type"))}' is not the index; it cannot be fetched and verified`); return; }
    add(c, pkgs, { name: e.name, version: String(p.version), files: recs(p.files).map((f) => ({ filename: String(f.file), url: null, sha256: shaOf(f.hash) ?? String(f.hash) })) });
    const deps: Rec = { ...obj(p.dependencies) };
    for (const x of e.extras) for (const req of arr(at(p, "extras", x)).map(String)) { const r = parseRequirement(req); if (typeof r !== "string") deps[r.name] ??= { optional: false, markers: r.marker ?? undefined }; }
    for (const [k, v] of Object.entries(deps))
      for (const one of Array.isArray(v) ? v : [v]) {
        const o = obj(one);
        if (o.optional === true && !e.extras.some((x) => arr(at(p, "extras", x)).some((r) => normalizeName(String(r).split(/[\s[(;<>=!~]/)[0]!) === normalizeName(k)))) continue;
        visit({ name: normalizeName(k), extras: arr(o.extras).map(String), marker: o.markers, python: o.python, where });
      }
  };
  for (const d of direct) visit(d);
  notes.push(`${path}: direct dependencies from pyproject.toml (${direct.length}); files have no URLs and are resolved through the index JSON API by name, version and sha256`);
}

function readPipfile(path: string, doc: Rec, c: Ctx, pkgs: Map<string, LockedPackage>, notes: string[]) {
  const sections = ["default", ...c.groups];
  for (const g of c.groups) if (doc[g] === undefined) c.reasons.push(`${path} has no '${g}' section`);
  for (const sec of sections)
    for (const [k, raw] of Object.entries(obj(doc[sec]))) {
      const v = obj(raw);
      const name = normalizeName(k), where = `${path} [${sec}] ${name}`;
      if (!applies(c, v.markers, where)) continue;
      if (v.git !== undefined || v.path !== undefined || v.file !== undefined || v.editable !== undefined) { c.reasons.push(`${where}: a non-index source cannot be fetched and verified`); continue; }
      const m = /^===?(\S+)$/.exec(String(v.version ?? ""));
      if (!m) { c.reasons.push(`${where}: version ${JSON.stringify(v.version)} is not an exact pin`); continue; }
      add(c, pkgs, { name, version: m[1]!, files: arr(v.hashes).map((h) => ({ filename: null, url: null, sha256: shaOf(h) ?? String(h) })) });
    }
  notes.push(`${path}: sections ${sections.join(", ")}; files are resolved through the index JSON API by name, version and sha256`);
}

const REQ_OPTION_OK = /^(?:-i|--index-url)(?:\s+|=)https:\/\/pypi\.org\/simple\/?$/;
function readRequirements(path: string, text: string, c: Ctx, pkgs: Map<string, LockedPackage>, notes: string[]) {
  const logical = text.replace(/\\\r?\n/g, " ").split(/\r?\n/).map((l) => l.replace(/(^|\s)#.*$/, "").trim()).filter((l) => l !== "");
  for (const line of logical) {
    if (line.startsWith("-")) {
      if (REQ_OPTION_OK.test(line)) continue;
      c.reasons.push(`${path}: option '${line.split(/\s+/)[0]}' is not supported (includes, constraints, editables, other indexes and binary policy options change what is installed)`);
      continue;
    }
    const hashes = [...line.matchAll(/--hash[=\s]+(\S+)/g)].map((m) => m[1]!);
    const req = line.replace(/--hash[=\s]+\S+/g, "").trim();
    const r = parseRequirement(req);
    if (typeof r === "string") { c.reasons.push(`${path}: ${r}`); continue; }
    if (!applies(c, r.marker, `${path} ${r.name}`, [])) continue;
    const m = /^===?\s*([^\s,]+)$/.exec(r.spec);
    if (!m || m[1]!.includes("*")) { c.reasons.push(`${path} ${r.name}: '${r.spec || "(none)"}' is not an exact == pin`); continue; }
    if (hashes.length === 0) { c.reasons.push(`${path} ${r.name}: no --hash; every requirement must carry the sha256 of its artifacts`); continue; }
    const files = hashes.map((h) => ({ filename: null, url: null, sha256: shaOf(h) ?? h }));
    add(c, pkgs, { name: r.name, version: m[1]!, files });
    if (r.extras.length) notes.push(`${path} ${r.name}[${r.extras.join(",")}]: extras are already expanded by the hashed file`);
  }
  notes.push(`${path}: a hashed requirements file is a complete list; its files are resolved through the index JSON API by name, version and sha256`);
}

/** Read one lockfile into the exact plan for `img`. `groups` are the dependency groups the user approved (none = runtime only). */
export function readLockfile(path: string, read: BoundFileReader, img: PythonImage, groups: readonly string[] = []): LockResult {
  const format = lockFormatOf(path);
  if (format === null) return { ok: false, format: null, path, reasons: [`${path} is not a supported lockfile (supported: pylock.toml, uv.lock, requirements .txt with --hash, poetry.lock, Pipfile.lock)`] };
  const bytes = read(path);
  if (bytes === null) return { ok: false, format, path, reasons: [`${path} is not in the reviewed repository`] };
  if (bytes.length > MAX_LOCKFILE_BYTES) return { ok: false, format, path, reasons: [`${path} is ${bytes.length} bytes, above the ${MAX_LOCKFILE_BYTES}-byte lockfile limit`] };
  const text = bytes.toString("utf8").replace(/^﻿/, "");
  const c: Ctx = { env: imageMarkerEnv(img), groups: [...groups], reasons: [] };
  const pkgs = new Map<string, LockedPackage>();
  const notes: string[] = [];
  try {
    if (format === "requirements") readRequirements(path, text, c, pkgs, notes);
    else if (format === "pipfile") readPipfile(path, obj(JSON.parse(text)), c, pkgs, notes);
    else {
      const doc = obj(parseToml(text));
      if (format === "pylock") readPylock(path, doc, c, pkgs, notes);
      else if (format === "uv") readUv(path, doc, c, pkgs, notes);
      else readPoetry(path, doc, read, c, pkgs, notes);
    }
  } catch (e) { logSwallowed("python_lock.read_lockfile_failed", e, {}, "INFO");
    return { ok: false, format, path, reasons: [`${path} cannot be parsed: ${(e as Error).message.split("\n")[0]}`] };
  }
  return finish(format, path, bytes, c, pkgs, notes);
}

/** The artifact to install for one package: the best compatible wheel, else the sdist, else a precise reason. */
export type ArtifactChoice = { ok: true; file: LockedFile & { filename: string }; kind: "wheel" | "sdist"; tag: string | null } | { ok: false; reason: string };

export function chooseArtifact(p: LockedPackage, img: PythonImage): ArtifactChoice {
  const tags = supportedTags(img);
  const named = p.files.filter((f): f is LockedFile & { filename: string } => f.filename !== null);
  const wheels = named.filter((f) => { const wheel = parseWheelName(f.filename); return wheel && normalizeName(wheel.name) === p.name && wheel.version === p.version; })
    .map((f) => ({ f, rank: wheelRank(f.filename, tags) }))
    .filter((x): x is { f: LockedFile & { filename: string }; rank: number } => x.rank !== null)
    .sort((a, b) => a.rank - b.rank || a.f.filename.localeCompare(b.f.filename));
  if (wheels.length) {
    const w = wheels[0]!;
    const wn = parseWheelName(w.f.filename)!;
    return { ok: true, file: w.f, kind: "wheel", tag: wn.tags.find((t) => tags.indexOf(t) === w.rank) ?? null };
  }
  const sdist = named.find((f) => /\.(tar\.gz|zip)$/.test(f.filename));
  if (sdist) return { ok: true, file: sdist, kind: "sdist", tag: null };
  const n = named.filter((f) => f.filename.endsWith(".whl")).length;
  return { ok: false, reason: `${p.name} ${p.version}: none of the ${n} locked wheel(s) matches Python ${img.python} on manylinux glibc ${img.glibc.join(".")} ${"x86_64"}, and no sdist is locked to build from` };
}

/** Prove the supported static project's runtime declarations are covered by a lock.
 * No backend is imported; unsupported metadata stays a required discovery gap. */
export function validatePythonProjectLock(manifest: string, plan: LockPlan, read: BoundFileReader, img: PythonImage): string[] {
  if (!manifest.endsWith("pyproject.toml")) return plan.format === "requirements" && manifest === plan.path ? [] : ["Only static PEP621 pyproject metadata or a complete hashed requirements manifest is supported"];
  const bytes = read(manifest);
  if (!bytes) return ["Python project manifest is unreadable"];
  try {
    const project = obj(obj(parseToml(bytes.toString("utf8"))).project);
    if (!Object.keys(project).length || arr(project.dynamic).some(v => ["dependencies", "optional-dependencies"].includes(String(v)))) return ["Dynamic or non-PEP621 dependencies require bound metadata"];
    if (project.dependencies !== undefined && !Array.isArray(project.dependencies)) return ["project.dependencies must be an array"];
    const reasons: string[] = [];
    for (const value of arr(project.dependencies)) {
      if (typeof value !== "string") { reasons.push("Invalid Python dependency declaration"); continue; }
      const declaration = parseRequirement(value);
      if (typeof declaration === "string") { reasons.push(declaration); continue; }
      if (declaration.marker) {
        const applies = evaluateMarker(declaration.marker, imageMarkerEnv(img));
        if (applies === false) continue;
        if (typeof applies === "string") { reasons.push(applies); continue; }
      }
      const locked = plan.packages.find(p => p.name === declaration.name);
      if (!locked) { reasons.push(`${declaration.name} is absent from the selected lock graph`); continue; }
      if (declaration.extras.length) { reasons.push(`${declaration.name}: extra dependency closure needs explicit metadata`); continue; }
      if (declaration.spec) {
        const predicate = pep440Spec(declaration.spec);
        if (!predicate || !/^\d+(?:\.\d+)*$/.test(locked.version) || !predicate(locked.version.split(".").map(Number))) reasons.push(`${declaration.name}@${locked.version} does not establish declared constraint ${declaration.spec}`);
      }
    }
    return reasons;
  } catch (error) { logSwallowed("python_lock.project_metadata_invalid", error, {}, "INFO"); return ["Python project metadata cannot be parsed"]; }
}
