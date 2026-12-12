/**
 * Project discovery and lock links for every ecosystem except npm (lock-coverage.ts). Each assessor decides, from bound files only:
 * which files declare the project's dependencies, which lockfile (if any) is proven to belong to it, and — when one is — what the
 * lock shows about the dependency graph (lock-graph.ts). A lock merely existing in a parent directory never covers a project.
 */

import {
  ancestors, base, dirOf, filesIn, graphWithoutLink, isRecord, join, parseJson, relTo, sortedUnique,
  type AssessCtx, type DeclarationEvidence, type GraphEvidence, type LockCoverageStatus,
} from "./lock-evidence.js";
import {
  cargoGraph, cargoResolve, composerGraph, edgeless, gemGraph, goGraph, gradleLockGraph, isComposerPlatform, nugetGraph, pyName,
  readCargoLock, readComposerLock, readGemLock, readGoMod, readHashedRequirements, readNugetLock, readPyLock, toml,
} from "./lock-graph.js";
import {
  cargoClass, composerClass, constraint, gemClass, goClass, nugetClass, pep508, pipfileClass, poetryClass, sortConstraints, type DeclaredConstraint,
} from "./lock-constraints.js";

export interface Assessment {
  declaration: DeclarationEvidence;
  lockfile: string | null;
  status: LockCoverageStatus;
  reason: string;
  paths: string[];
  graph: GraphEvidence;
}

/** The manifest declares no dependencies requiring resolution, as far as CDAS reads this format; `reason` states that reading's limits. */
export interface NoDeclarations { none: string; files?: string[] }

export interface Assessor {
  ecosystem: string;
  isManifest(path: string): boolean;
  /** `text` is the manifest's bound content. null: the file is not a project here (a hashed requirements file serving as a lock). */
  assess(path: string, text: string, ctx: AssessCtx): Assessment | NoDeclarations | null;
}

export const bound = (files: string[], constraints: DeclaredConstraint[] | null, reason = "declarations bound to the source snapshot"): DeclarationEvidence => ({
  status: "BOUND", files: sortedUnique(files), dependencies: constraints === null ? null : sortedUnique(constraints.map((c) => c.name)),
  constraints: constraints === null ? null : sortConstraints(constraints), reason,
});

/** A project whose lock link is not COVERED (its graph cannot be shown). */
export function unlinked(declaration: DeclarationEvidence, status: Exclude<LockCoverageStatus, "COVERED">, lockfile: string | null, reason: string, paths: string[] = []): Assessment {
  return { declaration, lockfile, status, reason, paths: sortedUnique([...declaration.files, ...paths, ...(lockfile !== null ? [lockfile] : [])]), graph: graphWithoutLink(status) };
}

export function malformedDeclaration(files: string[], reason: string): Assessment {
  const declaration: DeclarationEvidence = { status: "MALFORMED", files: sortedUnique(files), dependencies: null, constraints: null, reason };
  return unlinked(declaration, "MALFORMED", null, reason);
}

/**
 * The link for a lock beside (or proven to own) the project: MISSING when the lock lacks a declared dependency (out of date),
 * otherwise COVERED with the lock's graph fact.
 */
export function linked(declaration: DeclarationEvidence, lockfile: string, absent: string[], graph: GraphEvidence, covered: string, paths: string[] = []): Assessment {
  if (absent.length) return unlinked(declaration, "MISSING", lockfile, `${lockfile} lacks declared dependencies ${sortedUnique(absent).join(", ")} (lockfile out of date)`, paths);
  return { declaration, lockfile, status: "COVERED", reason: covered, paths: sortedUnique([...declaration.files, lockfile, ...paths]), graph };
}

function readOr(ctx: AssessCtx, path: string): { text: string } | { problem: string } {
  return ctx.present.has(path) ? ctx.read(path) : { problem: `${path}: not in the bound tree` };
}

/** Nearest file named `name` in `dir` or an ancestor (MSBuild's Directory.* lookup). */
function nearest(ctx: AssessCtx, dir: string, name: string): string | null {
  for (const d of [dir, ...ancestors(dir)]) if (ctx.present.has(join(d, name))) return join(d, name);
  return null;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// Go: go.mod declares, go.sum holds checksums; a nested module never shares an ancestor's go.sum
// ---------------------------------------------------------------------------------------------------------------------------------

function goWorkUses(text: string): string[] {
  const out: string[] = [];
  let inUse = false;
  for (const raw of text.split(/\r?\n/)) {
    const l = raw.replace(/\/\/.*$/, "").trim();
    if (inUse) { if (l === ")") inUse = false; else if (l !== "") out.push(l.replace(/^"(.*)"$/, "$1")); continue; }
    if (/^use\s*\($/.test(l)) { inUse = true; continue; }
    const m = /^use\s+(\S+)$/.exec(l);
    if (m) out.push(m[1]!.replace(/^"(.*)"$/, "$1"));
  }
  return out.map((u) => u.replace(/^\.\/?/, "").replace(/\/+$/, ""));
}

export const goAssessor: Assessor = {
  ecosystem: "go",
  isManifest: (p) => base(p) === "go.mod",
  assess(path, text, ctx) {
    const mod = readGoMod(path, text);
    if (!mod.ok) return malformedDeclaration([path], mod.reason);
    if (mod.value.require.length === 0) return { none: `${path} has no require directive` };
    const d = dirOf(path);
    const declaration = bound([path], mod.value.require.map((r) => {
      const rp = mod.value.replace.find((x) => x.from === r.path && (x.fromVersion === null || x.fromVersion === r.version));
      return constraint(r.path, r.version, goClass(r.version, rp === undefined ? null : `${rp.to}${rp.toVersion !== null ? ` ${rp.toVersion}` : ""}`), path, "require");
    }));
    const gosum = join(d, "go.sum");
    if (ctx.present.has(gosum)) {
      const s = ctx.read(gosum);
      if ("problem" in s) return unlinked(declaration, "MALFORMED", gosum, s.problem);
      return linked(declaration, gosum, [], goGraph(path, mod.value, gosum, s.text), `${gosum} beside ${path} (checksums for this module only)`);
    }
    for (const a of ancestors(d)) {
      const work = join(a, "go.work");
      if (!ctx.present.has(work)) continue;
      const w = ctx.read(work);
      if ("problem" in w) return unlinked(declaration, "MALFORMED", work, w.problem);
      if (goWorkUses(w.text).includes(relTo(a, d)))
        return unlinked(declaration, "UNSUPPORTED", work, `${path} is a module of the ${work} workspace; its checksums may live in go.work.sum, which CDAS does not evaluate`);
    }
    const parentSum = ancestors(d).map((a) => join(a, "go.sum")).find((s) => ctx.present.has(s));
    return unlinked(declaration, "MISSING", null, parentSum !== undefined
      ? `no go.sum beside ${path}; ${parentSum} belongs to the module in ${dirOf(parentSum) || "."} (a nested module has its own go.sum)`
      : `no go.sum beside ${path}; go.sum records the checksums of the required module versions`);
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// Gradle: project roots from settings.gradle(.kts); per-project gradle.lockfile; version catalogs are declarations, not locks
// ---------------------------------------------------------------------------------------------------------------------------------

const SETTINGS = /^settings\.gradle(\.kts)?$/;
const stripJvmComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");

type Settings = { file: string; includes: string[] } | { file: string; unsupported: string } | { file: string; malformed: string };

/** Literal `include` arguments only; any construct that computes the project set makes membership unevaluable. */
export function readGradleSettings(file: string, text: string): Settings {
  const t = stripJvmComments(text);
  const dynamic = /\b(includeFlat|projectDir|rootProject\.children|fileTree|listFiles|eachDir|forEach|each)\b|\bfor\s*\(/.exec(t);
  if (dynamic) return { file, unsupported: `${file} uses \`${dynamic[0]}\`, which computes the project set; CDAS evaluates literal include(...) only` };
  const includes: string[] = [];
  for (const m of t.matchAll(/\binclude\b\s*(?:\(([^)]*)\)|([^\n]*))/g)) {
    if (m[2] !== undefined && m[2].trim().endsWith(",")) return { file, unsupported: `${file}: an include list continues onto the next line, which CDAS does not evaluate` };
    for (const arg of (m[1] ?? m[2] ?? "").split(",").map((a) => a.trim()).filter((a) => a !== "")) {
      const lit = /^(['"])([^'"$]+)\1$/.exec(arg);
      if (lit === null) return { file, unsupported: `${file}: include argument ${arg.slice(0, 60)} is not a string literal` };
      includes.push(lit[2]!.replace(/^:/, "").replace(/:/g, "/"));
    }
  }
  return { file, includes: sortedUnique(includes) };
}

const settingsCache = new WeakMap<AssessCtx, Map<string, Settings>>();
function settingsAt(ctx: AssessCtx, dir: string): Settings | null {
  const found = filesIn(ctx, dir, SETTINGS);
  if (found.length === 0) return null;
  let cache = settingsCache.get(ctx);
  if (cache === undefined) settingsCache.set(ctx, (cache = new Map()));
  if (!cache.has(dir)) {
    if (found.length > 1) cache.set(dir, { file: found.join(" + "), unsupported: `${dir || "."} holds both ${found.join(" and ")}` });
    else {
      const r = ctx.read(found[0]!);
      cache.set(dir, "problem" in r ? { file: found[0]!, malformed: r.problem } : readGradleSettings(found[0]!, r.text));
    }
  }
  return cache.get(dir)!;
}

export const gradleAssessor: Assessor = {
  ecosystem: "gradle",
  isManifest: (p) => /^build\.gradle(\.kts)?$/.test(base(p)),
  assess(path, text, ctx) {
    const code = stripJvmComments(text);
    if (!/\bdependencies\s*\{/.test(code)) {
      // Versioned or catalog plugins and buildscript classpaths are resolved dependencies too; CDAS does not assess them, so they are
      // not "no dependencies". A core plugin (`id 'java'`, no version) resolves nothing.
      const build = /\bbuildscript\s*\{/.test(code) ? "a buildscript { } classpath"
        : /\bplugins\s*\{[^}]*(\bversion\b|\balias\s*\()/.test(code) ? "a plugins { } block with versioned or catalog plugins" : null;
      if (build !== null) return unlinked(bound([path], null, `declarations bound; ${path} is code`), "UNSUPPORTED", null, `${path} resolves build dependencies through ${build}, which CDAS does not assess`);
      return { none: `${path} has no dependencies { } block, buildscript classpath or versioned plugin; the build script is code, and CDAS reads only those literal blocks` };
    }
    const d = dirOf(path);
    // Every build root at or above the project, and which of them include it.
    const roots = [d, ...ancestors(d)].flatMap((r) => { const s = settingsAt(ctx, r); return s === null ? [] : [{ root: r, s }]; });
    const declFiles = [path, ...roots.map((r) => r.s.file.split(" + ")).flat()];
    const notBuilt = (status: "UNSUPPORTED" | "AMBIGUOUS" | "MALFORMED", reason: string): Assessment => unlinked(bound(declFiles, null), status, null, reason);
    const bad = roots.find((r) => "malformed" in r.s);
    if (bad !== undefined && "malformed" in bad.s) return notBuilt("MALFORMED", bad.s.malformed);
    const dyn = roots.find((r) => "unsupported" in r.s);
    if (dyn !== undefined && "unsupported" in dyn.s) return notBuilt("UNSUPPORTED", dyn.s.unsupported);
    const claims = roots.filter((r) => r.root === d || ("includes" in r.s && r.s.includes.includes(relTo(r.root, d))));
    if (claims.length > 1) return notBuilt("AMBIGUOUS", `${path} is claimed by several builds: ${claims.map((c) => c.s.file).join(", ")}`);
    if (claims.length === 0 && roots.length > 0) return notBuilt("UNSUPPORTED", `${path} is not a project of ${roots[0]!.s.file} (not included); CDAS cannot tell which build resolves it`);
    const buildRoot = claims[0]?.root ?? d;
    const catalog = join(buildRoot, "gradle/libs.versions.toml");
    const files = [path, ...(claims[0] !== undefined ? [claims[0].s.file] : [])];
    if (ctx.present.has(catalog)) {
      const c = ctx.read(catalog);
      if ("problem" in c) return malformedDeclaration([...files, catalog], c.problem);
      const t = toml(c.text, catalog);
      if (!t.ok) return malformedDeclaration([...files, catalog], t.reason);
      files.push(catalog);
    }
    const declaration = bound(files, null, `declarations bound; ${path} is code, so its declared coordinates are not extracted${ctx.present.has(catalog) ? `; ${catalog} declares versions` : ""}`);
    const lock = join(d, "gradle.lockfile");
    if (ctx.present.has(lock)) {
      const l = ctx.read(lock);
      if ("problem" in l) return unlinked(declaration, "MALFORMED", lock, l.problem);
      const project = d === buildRoot ? "the root project" : `project ':${relTo(buildRoot, d).replace(/\//g, ":")}'`;
      return linked(declaration, lock, [], gradleLockGraph(lock, l.text), `${lock} of ${project}${claims[0] !== undefined ? ` in the build defined by ${claims[0].s.file}` : " (standalone build)"}`);
    }
    if (ctx.files.some((f) => f.startsWith(`${join(d, "gradle/dependency-locks")}/`)))
      return unlinked(declaration, "UNSUPPORTED", null, `${join(d, "gradle/dependency-locks")} holds pre-Gradle-6.8 per-configuration lockfiles, which CDAS does not evaluate`);
    const rootLock = d !== buildRoot && ctx.present.has(join(buildRoot, "gradle.lockfile")) ? join(buildRoot, "gradle.lockfile") : null;
    const why = [
      rootLock !== null ? `Gradle writes one lockfile per project; ${rootLock} covers only the project in ${buildRoot || "."}` : `no gradle.lockfile beside ${path} (dependency locking not enabled)`,
      ...(ctx.present.has(catalog) ? [`${catalog} declares versions, and a version catalog is not a lockfile`] : []),
    ];
    return unlinked(declaration, "MISSING", rootLock, why.join("; "));
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// .NET: project files, Directory.Build.*, central package management (Directory.Packages.props), packages.lock.json
// ---------------------------------------------------------------------------------------------------------------------------------

interface PackageRef { name: string; version: string | null; override: string | null; file: string }

const attr = (attrs: string, name: string): string | null => {
  const m = new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`, "i").exec(attrs);
  return m === null ? null : m[1]!;
};
const child = (body: string, name: string): string | null => {
  const m = new RegExp(`<${name}>\\s*([^<]*?)\\s*</${name}>`, "i").exec(body);
  return m === null ? null : m[1]!;
};

/** `<Item Include="x" Version="1" />` or with child elements, for one item type. */
export function msbuildItems(text: string, item: string, file: string): PackageRef[] {
  const out: PackageRef[] = [];
  const re = new RegExp(`<${item}\\b([^>]*?)(?:\\/>|>([\\s\\S]*?)<\\/${item}\\s*>)`, "gi");
  for (const m of text.replace(/<!--[\s\S]*?-->/g, "").matchAll(re)) {
    const include = attr(m[1]!, "Include");
    if (include === null) continue; // Update / Remove items change existing items; they declare nothing new
    for (const name of include.split(";").map((s) => s.trim()).filter((s) => s !== ""))
      out.push({ name, version: attr(m[1]!, "Version") ?? child(m[2] ?? "", "Version"), override: attr(m[1]!, "VersionOverride") ?? child(m[2] ?? "", "VersionOverride"), file });
  }
  return out;
}

const property = (text: string, name: string): string | null => child(text.replace(/<!--[\s\S]*?-->/g, ""), name);

export const nugetAssessor: Assessor = {
  ecosystem: "nuget",
  isManifest: (p) => /^.+\.(csproj|fsproj|vbproj)$/.test(base(p)),
  assess(path, text, ctx) {
    const d = dirOf(path);
    const extra: { file: string; text: string }[] = [];
    for (const name of ["Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props"]) {
      const f = nearest(ctx, d, name);
      if (f === null) continue;
      const r = ctx.read(f);
      if ("problem" in r) return malformedDeclaration([path, f], r.problem);
      extra.push({ file: f, text: r.text });
    }
    const all = [{ file: path, text }, ...extra];
    const cpmFile = extra.find((e) => base(e.file) === "Directory.Packages.props");
    const refs = all.filter((e) => e !== cpmFile).flatMap((e) => msbuildItems(e.text, "PackageReference", e.file));
    const globals = cpmFile !== undefined ? msbuildItems(cpmFile.text, "GlobalPackageReference", cpmFile.file) : [];
    const files = all.map((e) => e.file);
    const imports = all.filter((e) => /<Import\b|GetPathOfFileAbove/i.test(e.text)).map((e) => e.file);
    if (refs.length + globals.length === 0) {
      // An import may add PackageReference items CDAS cannot see: that is unproven, not "no dependencies".
      if (imports.length) return unlinked(bound(files, null, `declarations bound; ${imports.join(", ")} import further MSBuild files`), "UNSUPPORTED", null, `no PackageReference items in the bound files, but ${imports.join(", ")} import further MSBuild files, which CDAS does not evaluate`);
      return { none: `no PackageReference or GlobalPackageReference items in ${files.join(", ")} (packages.config is not assessed)`, files };
    }

    // Central package management: the project's own setting wins over Directory.Packages.props, which wins over Directory.Build.props.
    const cpmSetting = [text, cpmFile?.text, extra.find((e) => base(e.file) === "Directory.Build.props")?.text]
      .map((t) => (t === undefined ? null : property(t, "ManagePackageVersionsCentrally"))).find((v) => v !== null && v !== undefined);
    const cpm = cpmSetting?.toLowerCase() === "true";
    const central = new Map((cpmFile !== undefined ? msbuildItems(cpmFile.text, "PackageVersion", cpmFile.file) : []).map((v) => [v.name.toLowerCase(), v.version]));
    const declared = [
      ...refs.map((r) => r.override !== null ? constraint(r.name, r.override, nugetClass(r.override), r.file, "PackageReference VersionOverride")
        : cpm && r.version === null && cpmFile !== undefined ? constraint(r.name, central.get(r.name.toLowerCase()) ?? null, nugetClass(central.get(r.name.toLowerCase()) ?? null), cpmFile.file, "PackageVersion")
        : constraint(r.name, r.version, nugetClass(r.version), r.file, "PackageReference Version")),
      ...globals.map((g) => constraint(g.name, g.version, nugetClass(g.version), g.file, "GlobalPackageReference Version")),
    ];
    const declaration = bound(files, declared,
      imports.length ? `declarations bound; ${imports.join(", ")} import further MSBuild files, which CDAS does not evaluate` : "declarations bound to the source snapshot");
    const expected = new Map<string, string | null>();
    for (const r of refs) {
      if (cpm && r.version !== null && r.override === null)
        return unlinked(declaration, "AMBIGUOUS", null, `${r.file}: PackageReference ${r.name} sets Version while central package management is on (NU1008); two version sources contradict`);
      const v = r.override ?? (cpm ? central.get(r.name.toLowerCase()) ?? null : r.version);
      if (cpm && v === null) return unlinked(declaration, "MALFORMED", null, `${r.file}: PackageReference ${r.name} has no PackageVersion in ${cpmFile?.file ?? "a Directory.Packages.props"} (NU1010)`);
      expected.set(r.name, v);
    }
    for (const g of globals) expected.set(g.name, g.version);

    if (all.some((e) => property(e.text, "NuGetLockFilePath") !== null))
      return unlinked(declaration, "UNSUPPORTED", null, "NuGetLockFilePath moves the lockfile to a path CDAS does not evaluate");
    const projName = base(path).replace(/\.[^.]+$/, "");
    const generic = join(d, "packages.lock.json");
    const specific = join(d, `packages.${projName}.lock.json`);
    const locks = [generic, specific].filter((l) => ctx.present.has(l));
    if (locks.length > 1) return unlinked(declaration, "AMBIGUOUS", null, `both ${generic} and ${specific} exist`, locks);
    const siblings = filesIn(ctx, d, /^.+\.(csproj|fsproj|vbproj)$/);
    if (locks[0] === generic && siblings.length > 1)
      return unlinked(declaration, "AMBIGUOUS", generic, `${generic} is shared by ${siblings.join(", ")}; NuGet needs packages.<project>.lock.json to tell them apart`);
    if (locks.length === 0)
      return unlinked(declaration, "MISSING", null, cpm
        ? `central package versions in ${cpmFile?.file ?? "Directory.Packages.props"} are declarations; no packages.lock.json records the resolved graph`
        : `no packages.lock.json beside ${path}`);
    const lock = locks[0]!;
    const l = ctx.read(lock);
    if ("problem" in l) return unlinked(declaration, "MALFORMED", lock, l.problem);
    const parsed = readNugetLock(lock, l.text);
    if (!parsed.ok) return unlinked(declaration, "MALFORMED", lock, parsed.reason);
    const absent: string[] = [];
    const stale: string[] = [];
    for (const [name, v] of [...expected.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
      const direct = [...parsed.value.values()].flatMap((sec) => { const e = sec.get(name.toLowerCase()); return e !== undefined && e.type === "Direct" ? [e] : []; });
      if (direct.length === 0) { absent.push(name); continue; }
      if (v !== null && !v.includes("$(")) {
        const want = /^[[(]/.test(v) ? v : `[${v}, )`;
        const got = direct.find((e) => e.requested !== want);
        if (got !== undefined) stale.push(`${name} is requested as ${got.requested ?? "(none)"} in ${lock} but declared as ${want}`);
      }
    }
    if (stale.length) return unlinked(declaration, "MISSING", lock, `${stale.join("; ")} (lockfile out of date)`);
    return linked(declaration, lock, absent, nugetGraph(lock, parsed.value), `${lock} beside ${path}${cpm ? " (central package management)" : ""}`);
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// Python: pyproject.toml, Pipfile, requirements*.in and unpinned requirements*.txt declare; locks are read by format
// ---------------------------------------------------------------------------------------------------------------------------------

const REQ_TXT = /^requirements[^/]*\.txt$/;

/**
 * A requirements file's declarations. Lines naming a URL, VCS or path (`git+https://…`, `./pkg`, `-e …`) are recorded as
 * UNSPECIFIED_OR_DYNAMIC; `-r` / `-c` includes are returned separately (CDAS does not follow them).
 */
function requirementConstraints(text: string, file: string): { constraints: DeclaredConstraint[]; includes: string[] } {
  const constraints: DeclaredConstraint[] = [];
  const includes: string[] = [];
  const source = (target: string): DeclaredConstraint => {
    const egg = /[#&]egg=([A-Za-z0-9._-]+)/.exec(target);
    return constraint(egg !== null ? pyName(egg[1]!) : target, target, { class: "UNSPECIFIED_OR_DYNAMIC", note: "URL, VCS or path requirement, not a registry version" }, file, "requirement");
  };
  for (const l of text.replace(/\\\r?\n/g, " ").split(/\r?\n/).map((x) => x.replace(/(^|\s)#(?!egg=).*$/, "").trim())) {
    if (l === "") continue;
    const opt = /^(-r|--requirement|-c|--constraint|-e|--editable)(?:\s+|=)(\S+)/.exec(l);
    if (opt !== null) { if (/^-(e|-editable)$/.test(opt[1]!)) constraints.push(source(opt[2]!)); else includes.push(opt[2]!); continue; }
    if (l.startsWith("-")) continue; // index and option lines
    if (/^([a-z][a-z0-9+.-]*:\/\/|\.{0,2}\/|[A-Za-z]:\\)/i.test(l)) { constraints.push(source(l.split(/\s/)[0]!)); continue; }
    const r = pep508(l.replace(/\s+--hash[=\s]+\S+/g, ""));
    if (r !== null) constraints.push(constraint(r.name, r.written, r.cls, file, "requirement"));
  }
  return { constraints, includes };
}

/** pyproject declarations: main (runtime) and extra (optional / dev groups), minus the project's own name. */
function pyprojectConstraints(doc: Record<string, unknown>, file: string): { main: DeclaredConstraint[]; extra: DeclaredConstraint[] } {
  const project = isRecord(doc["project"]) ? doc["project"] : {};
  const tool = isRecord(doc["tool"]) ? doc["tool"] : {};
  const poetry = isRecord(tool["poetry"]) ? tool["poetry"] : {};
  const pdm = isRecord(tool["pdm"]) ? tool["pdm"] : {};
  const uv = isRecord(tool["uv"]) ? tool["uv"] : {};
  const reqs = (v: unknown, field: string): DeclaredConstraint[] => (Array.isArray(v)
    ? v.flatMap((r) => { const p = typeof r === "string" ? pep508(r) : null; return p === null ? [] : [constraint(p.name, p.written, p.cls, file, field)]; }) : []);
  const lists = (v: unknown, field: string): DeclaredConstraint[] => (isRecord(v) ? Object.entries(v).flatMap(([g, l]) => reqs(l, `${field}.${g}`)) : []);
  const table = (v: unknown, field: string): DeclaredConstraint[] => (isRecord(v)
    ? Object.entries(v).map(([k, spec]) => { const c = poetryClass(spec); return constraint(pyName(k), c.written, c.cls, file, field); }) : []);
  const groups = isRecord(poetry["group"]) ? Object.entries(poetry["group"]).flatMap(([g, t]) => (isRecord(t) ? table(t["dependencies"], `tool.poetry.group.${g}.dependencies`) : [])) : [];
  const self = [project["name"], poetry["name"]].flatMap((n) => (typeof n === "string" ? [pyName(n)] : []));
  const drop = (xs: DeclaredConstraint[]): DeclaredConstraint[] => xs.filter((c) => c.name !== "python" && !self.includes(c.name));
  return {
    main: drop([...reqs(project["dependencies"], "project.dependencies"), ...table(poetry["dependencies"], "tool.poetry.dependencies")]),
    extra: drop([...lists(project["optional-dependencies"], "project.optional-dependencies"), ...lists(doc["dependency-groups"], "dependency-groups"),
      ...table(poetry["dev-dependencies"], "tool.poetry.dev-dependencies"), ...groups,
      ...reqs(uv["dev-dependencies"], "tool.uv.dev-dependencies"), ...lists(pdm["dev-dependencies"], "tool.pdm.dev-dependencies")]),
  };
}

const namesOf = (cs: DeclaredConstraint[]): string[] => sortedUnique(cs.map((c) => c.name));

export const pythonAssessor: Assessor = {
  ecosystem: "pypi",
  isManifest: (p) => ["pyproject.toml", "Pipfile"].includes(base(p)) || REQ_TXT.test(base(p)) || /^requirements[^/]*\.in$/.test(base(p)),
  assess(path, text, ctx) {
    const b = base(path);
    const d = dirOf(path);
    if (REQ_TXT.test(b)) {
      const asLock = readHashedRequirements(text);
      if (asLock.ok) {
        // A hashed, self-contained requirements file is a lock: of the pyproject.toml or requirements*.in beside it, or of itself.
        const input = join(d, b.replace(/\.txt$/, ".in"));
        const pp = join(d, "pyproject.toml");
        const ppText = ctx.present.has(pp) ? ctx.read(pp) : null;
        const ppDoc = ppText !== null && "text" in ppText ? toml(ppText.text, pp) : null;
        const ppDeclares = ppText !== null && (!("text" in ppText) || ppDoc === null || !ppDoc.ok || (() => { const n = pyprojectConstraints(ppDoc.value, pp); return n.main.length + n.extra.length > 0; })());
        if (ctx.present.has(input) || ppDeclares) return null;
        return linked(bound([path], requirementConstraints(text, path).constraints), path, [], edgeless(path, asLock.value.length), `${path} pins every requirement exactly with hashes (it is its own lock)`);
      }
      const req = requirementConstraints(text, path);
      const included = req.includes.length ? `; it includes ${req.includes.join(", ")} (-r / -c), which CDAS does not follow` : "";
      if (req.constraints.length === 0) {
        if (req.includes.length) return unlinked(bound([path], null, `declarations bound${included}`), "UNSUPPORTED", null, `${path} declares its requirements only through includes (${req.includes.join(", ")}), which CDAS does not follow`);
        return { none: `${path} lists no requirements` };
      }
      return unlinked(bound([path], req.constraints, `declarations bound${included}`), "MISSING", null, `${path} is a declaration, not a lock (${asLock.reason}); no lockfile records its resolved versions`);
    }
    if (b.endsWith(".in")) {
      const req = requirementConstraints(text, path);
      const names = namesOf(req.constraints);
      if (names.length === 0) {
        if (req.includes.length) return unlinked(bound([path], null), "UNSUPPORTED", null, `${path} declares its requirements only through includes (${req.includes.join(", ")}), which CDAS does not follow`);
        return { none: `${path} lists no requirements` };
      }
      const declaration = bound([path], req.constraints, req.includes.length ? `declarations bound; it includes ${req.includes.join(", ")}, which CDAS does not follow` : undefined);
      const out = join(d, b.replace(/\.in$/, ".txt"));
      if (!ctx.present.has(out)) return unlinked(declaration, "MISSING", null, `no ${out} compiled from ${path}`);
      const o = ctx.read(out);
      if ("problem" in o) return unlinked(declaration, "MALFORMED", out, o.problem);
      const lock = readPyLock(out, o.text);
      if (!lock.ok) return unlinked(declaration, "MISSING", out, `${out} is not a lock: ${lock.reason.replace(`${out}: `, "")}`);
      return linked(declaration, out, names.filter((n) => !lock.value.names.has(n)), lock.value.graph, `${out} compiled from ${path} (exact pins with hashes)`);
    }
    const t = toml(text, path);
    if (!t.ok) return malformedDeclaration([path], t.reason);
    if (b === "Pipfile") {
      const declared = ["packages", "dev-packages"].flatMap((field) => (isRecord(t.value[field])
        ? Object.entries(t.value[field]).map(([k, v]) => { const c = pipfileClass(v); return constraint(pyName(k), c.written, c.cls, path, field); }) : []));
      const names = namesOf(declared);
      if (names.length === 0) return { none: `${path} has no [packages] or [dev-packages] entries` };
      const declaration = bound([path], declared);
      const lockPath = join(d, "Pipfile.lock");
      if (!ctx.present.has(lockPath)) return unlinked(declaration, "MISSING", null, `no Pipfile.lock beside ${path}`);
      const l = ctx.read(lockPath);
      if ("problem" in l) return unlinked(declaration, "MALFORMED", lockPath, l.problem);
      const lock = readPyLock(lockPath, l.text);
      if (!lock.ok) return unlinked(declaration, "MALFORMED", lockPath, lock.reason);
      return linked(declaration, lockPath, names.filter((n) => !lock.value.names.has(n)), lock.value.graph, `${lockPath} beside ${path}`);
    }
    // pyproject.toml
    const pc = pyprojectConstraints(t.value, path);
    const [main, extra] = [namesOf(pc.main), namesOf(pc.extra)];
    if (main.length + extra.length === 0) {
      // Dependencies a build backend computes (dynamic = ["dependencies"], setup.py) are not "none".
      const project = isRecord(t.value["project"]) ? t.value["project"] : {};
      const dyn = Array.isArray(project["dynamic"]) && project["dynamic"].some((x) => x === "dependencies" || x === "optional-dependencies");
      if (dyn) return unlinked(bound([path], null), "UNSUPPORTED", null, `${path} declares its dependencies as dynamic (computed by the build backend), which CDAS does not evaluate`);
      return { none: `${path} declares no dependencies in [project], [dependency-groups] or the poetry, uv and pdm tables (setup.py and setup.cfg are not assessed)` };
    }
    const declaration = bound([path], [...pc.main, ...pc.extra]);
    const groups = new Map<string, string[]>();
    for (const f of filesIn(ctx, d, /^(poetry\.lock|uv\.lock|pdm\.lock|pylock(\.[^/]+)?\.toml|requirements[^/]*\.txt)$/)) {
      let format = base(f).replace(/^pylock.*$/, "pylock");
      if (REQ_TXT.test(base(f))) {
        const r = ctx.read(f);
        if ("problem" in r) return unlinked(declaration, "MALFORMED", f, r.problem);
        if (!readHashedRequirements(r.text).ok) continue; // a declaration, assessed on its own
        format = "requirements";
      }
      groups.set(format, [...(groups.get(format) ?? []), f]);
    }
    if (groups.size > 1) return unlinked(declaration, "AMBIGUOUS", null, `several Python lock formats beside ${path}: ${[...groups.values()].flat().join(", ")}`, [...groups.values()].flat());
    if (groups.size === 0) {
      const anc = ancestors(d).flatMap((a) => filesIn(ctx, a, /^(poetry\.lock|uv\.lock|pdm\.lock|pylock(\.[^/]+)?\.toml)$/))[0];
      return anc !== undefined
        ? unlinked(declaration, "UNSUPPORTED", anc, `only an ancestor lockfile exists; CDAS does not verify pypi workspace membership, so coverage is unproven`)
        : unlinked(declaration, "MISSING", null, "no lockfile (poetry.lock, uv.lock, pdm.lock, pylock.toml or a requirements file pinned with hashes)");
    }
    const [format, lockFiles] = [...groups.entries()][0]!;
    if (format === "pylock" && lockFiles.length > 1) return unlinked(declaration, "AMBIGUOUS", null, `several pylock files beside ${path} (${lockFiles.join(", ")}); which one applies is not declared`, lockFiles);
    const primary = lockFiles.find((f) => base(f) === "requirements.txt") ?? lockFiles[0]!;
    const names = new Set<string>();
    let graph: GraphEvidence | null = null;
    for (const f of lockFiles) {
      const r = ctx.read(f);
      if ("problem" in r) return unlinked(declaration, "MALFORMED", f, r.problem);
      const lock = readPyLock(f, r.text);
      if (!lock.ok) return unlinked(declaration, "MALFORMED", f, lock.reason);
      lock.value.names.forEach((n) => names.add(n));
      graph = lock.value.graph;
    }
    if (lockFiles.length > 1) graph = edgeless(lockFiles.join(" + "), names.size);
    // poetry and uv lock every group and extra of the project; the other formats are compared on runtime dependencies only.
    const full = format === "poetry.lock" || format === "uv.lock";
    const compared = full ? [...main, ...extra] : main;
    return linked(declaration, primary, compared.filter((n) => !names.has(n)), graph!,
      `${lockFiles.join(", ")} beside ${path}${full || extra.length === 0 ? "" : " (optional and dev groups not compared for this format)"}`, lockFiles);
  },
};

// ---------------------------------------------------------------------------------------------------------------------------------
// Cargo, Composer, RubyGems
// ---------------------------------------------------------------------------------------------------------------------------------

const CARGO_TABLES = ["dependencies", "dev-dependencies", "build-dependencies"];

function cargoConstraints(doc: Record<string, unknown>, file: string): DeclaredConstraint[] {
  const entries = (t: unknown, field: string): DeclaredConstraint[] => (isRecord(t) ? Object.entries(t).map(([k, v]) => {
    const c = cargoClass(v);
    return constraint(isRecord(v) && typeof v["package"] === "string" ? v["package"] : k, c.written, c.cls, file, field);
  }) : []);
  const target = isRecord(doc["target"]) ? Object.entries(doc["target"]).filter(([, tg]) => isRecord(tg)) as [string, Record<string, unknown>][] : [];
  return [...CARGO_TABLES.flatMap((t) => entries(doc[t], t)), ...target.flatMap(([k, tg]) => CARGO_TABLES.flatMap((t) => entries(tg[t], `target.${k}.${t}`)))];
}

export const cargoAssessor: Assessor = {
  ecosystem: "cargo",
  isManifest: (p) => base(p) === "Cargo.toml",
  assess(path, text, ctx) {
    const t = toml(text, path);
    if (!t.ok) return malformedDeclaration([path], t.reason);
    const ws = isRecord(t.value["workspace"]) ? t.value["workspace"] : {};
    const ownC = cargoConstraints(t.value, path);
    const wsC = isRecord(ws["dependencies"]) ? Object.entries(ws["dependencies"]).map(([k, v]) => { const c = cargoClass(v); return constraint(k, c.written, c.cls, path, "workspace.dependencies"); }) : [];
    const own = namesOf(ownC);
    if (own.length + wsC.length === 0) return { none: `${path} has no dependencies, dev-dependencies, build-dependencies, target or workspace.dependencies entries` };
    const declaration = bound([path], [...ownC, ...wsC]);
    const d = dirOf(path);
    const lock = join(d, "Cargo.lock");
    if (!ctx.present.has(lock)) {
      const anc = ancestors(d).map((a) => join(a, "Cargo.lock")).find((l) => ctx.present.has(l));
      return anc !== undefined
        ? unlinked(declaration, "UNSUPPORTED", anc, "only an ancestor lockfile exists; CDAS does not verify cargo workspace membership, so coverage is unproven")
        : unlinked(declaration, "MISSING", null, "no lockfile");
    }
    const l = ctx.read(lock);
    if ("problem" in l) return unlinked(declaration, "MALFORMED", lock, l.problem);
    const pkgs = readCargoLock(lock, l.text);
    if (!pkgs.ok) return unlinked(declaration, "MALFORMED", lock, pkgs.reason);
    const pkg = isRecord(t.value["package"]) && typeof t.value["package"]["name"] === "string" ? t.value["package"]["name"] : null;
    if (pkg === null) return linked(declaration, lock, [], cargoGraph(lock, pkgs.value), `${lock} beside ${path} (virtual workspace root: no package of its own to compare)`);
    const roots = pkgs.value.filter((p) => p.name === pkg && p.source === null);
    if (roots.length !== 1) return unlinked(declaration, "MISSING", lock, `${lock} has ${roots.length} local package(s) named ${pkg} (lockfile out of date or shared)`);
    const lockedDeps = new Set(roots[0]!.deps.flatMap((r) => cargoResolve(pkgs.value, r).map((p) => p.name)));
    return linked(declaration, lock, own.filter((n) => !lockedDeps.has(n)), cargoGraph(lock, pkgs.value), `${lock} beside ${path}`);
  },
};

export const composerAssessor: Assessor = {
  ecosystem: "composer",
  isManifest: (p) => base(p) === "composer.json",
  assess(path, text, ctx) {
    const j = parseJson(text);
    if (j === null) return malformedDeclaration([path], `${path} is not a JSON object`);
    const declared = ["require", "require-dev"].flatMap((field) => (isRecord(j[field]) ? Object.entries(j[field]) : [])
      .map(([n, v]) => constraint(n.toLowerCase(), typeof v === "string" ? v : JSON.stringify(v), composerClass(v), path, field)))
      .filter((c) => !isComposerPlatform(c.name));
    const names = namesOf(declared);
    if (names.length === 0) return { none: `${path} requires only platform packages (php, ext-*, lib-*) or nothing` };
    const declaration = bound([path], declared);
    const lock = join(dirOf(path), "composer.lock");
    if (!ctx.present.has(lock)) return unlinked(declaration, "MISSING", null, "no lockfile");
    const l = readOr(ctx, lock);
    if ("problem" in l) return unlinked(declaration, "MALFORMED", lock, l.problem);
    const parsed = readComposerLock(lock, l.text);
    if (!parsed.ok) return unlinked(declaration, "MALFORMED", lock, parsed.reason);
    return linked(declaration, lock, names.filter((n) => !parsed.value.names.has(n)), composerGraph(lock, parsed.value), `${lock} beside ${path}`);
  },
};

export const gemAssessor: Assessor = {
  ecosystem: "rubygems",
  isManifest: (p) => base(p) === "Gemfile",
  assess(path, text, ctx) {
    const declared = [...text.matchAll(/^\s*gem\s+(['"])([^'"]+)\1([^\r\n]*)/gm)].map((m) => { const c = gemClass(m[3]!); return constraint(m[2]!, c.written, c.cls, path, "gem"); });
    const names = namesOf(declared);
    const gemspec = /^\s*gemspec\b/m.test(text);
    if (names.length === 0 && !gemspec) return { none: `${path} has no literal gem or gemspec line; the Gemfile is code, and CDAS reads only those lines` };
    const declaration = bound([path], declared, gemspec
      ? `declarations bound; \`gemspec\` takes further dependencies from a .gemspec (code), which are not extracted`
      : "declarations bound; the Gemfile is code, so only literal `gem` names are extracted");
    const lock = join(dirOf(path), "Gemfile.lock");
    if (!ctx.present.has(lock)) return unlinked(declaration, "MISSING", null, "no lockfile");
    const l = readOr(ctx, lock);
    if ("problem" in l) return unlinked(declaration, "MALFORMED", lock, l.problem);
    const parsed = readGemLock(lock, l.text);
    if (!parsed.ok) return unlinked(declaration, "MALFORMED", lock, parsed.reason);
    return linked(declaration, lock, names.filter((n) => !parsed.value.direct.includes(n)), gemGraph(lock, parsed.value), `${lock} beside ${path}`);
  },
};
