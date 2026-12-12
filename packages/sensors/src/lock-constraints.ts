/**
 * Declared version constraints (user decision 2026-10-22). Each declared dependency keeps its constraint exactly as written, with
 * its source location, and a classification by its own ecosystem's rules:
 *
 * - EXACT: the declaration admits exactly one version under that format's rules;
 * - RANGE_OR_MINIMUM: it admits several versions, or names a minimum;
 * - UNSPECIFIED_OR_DYNAMIC: the version cannot be determined statically (none given, a floating or tag selector, an unresolved
 *   property, or a non-registry source such as git, a URL or a path).
 *
 * A pin is a declaration. It is never a lockfile and never evidence that the dependency graph is resolved; lock coverage, lock
 * parsing and graph resolution are separate facts (lock-evidence.ts).
 */

import { isRecord } from "./lock-evidence.js";
import { pyName } from "./lock-graph.js";

export type ConstraintClass = "EXACT" | "RANGE_OR_MINIMUM" | "UNSPECIFIED_OR_DYNAMIC";

export interface DeclaredConstraint {
  name: string;
  /** The constraint as written; null when none is written. */
  constraint: string | null;
  class: ConstraintClass;
  /** Why it has this class, in the format's own terms. */
  note: string;
  /** Where it is declared: the bound file and the field, table or element in it. */
  source: { file: string; field: string };
}

type Cls = { class: ConstraintClass; note: string };
const EXACT = (note: string): Cls => ({ class: "EXACT", note });
const RANGE = (note: string): Cls => ({ class: "RANGE_OR_MINIMUM", note });
const DYN = (note: string): Cls => ({ class: "UNSPECIFIED_OR_DYNAMIC", note });

export function constraint(name: string, written: string | null, cls: Cls, file: string, field: string): DeclaredConstraint {
  return { name, constraint: written, class: cls.class, note: cls.note, source: { file, field } };
}

/** Sorted by name, then file, field and constraint, so the record does not depend on declaration order. */
export function sortConstraints(cs: DeclaredConstraint[]): DeclaredConstraint[] {
  const key = (c: DeclaredConstraint): string => [c.name, c.source.file, c.source.field, c.constraint ?? ""].join("\u0000");
  return [...cs].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}

// npm --------------------------------------------------------------------------------------------------------------------------------

const SEMVER = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** An npm dependency spec (package.json). */
export function npmClass(spec: unknown): Cls {
  if (typeof spec !== "string") return DYN("the spec is not a string");
  const s = spec.trim();
  const alias = /^npm:(?:@[^/@\s]+\/)?[^@\s]+@(.+)$/.exec(s);
  if (alias !== null) { const inner = npmClass(alias[1]); return { class: inner.class, note: `npm alias; ${inner.note}` }; }
  if (/^npm:/.test(s)) return DYN("npm alias with no version");
  if (s === "" || s === "*" || /^[xX]$/.test(s)) return DYN("any version");
  if (/^(workspace|file|link|portal|patch):/.test(s)) return DYN("local or workspace source, not a registry version");
  if (/^(git(\+[a-z]+)?|https?|ssh|github|gitlab|bitbucket|gist):/.test(s) || /^[^\s@/]+\/[^\s]+$/.test(s))
    return DYN("git or URL source, not a registry version");
  if (SEMVER.test(s.replace(/^=\s*/, ""))) return EXACT("one semver version");
  if (/^[\dvxX*^~<>=|.\s-]+$/.test(s.replace(/[-+][0-9A-Za-z.-]+/g, ""))) return RANGE("semver range or partial version");
  return DYN("dist-tag, resolved at install time");
}

// Python -----------------------------------------------------------------------------------------------------------------------------

/** One PEP 508 requirement string: its name and the constraint as written (null when none). */
export function pep508(req: string): { name: string; written: string | null; cls: Cls } | null {
  const m = /^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*?)\s*$/.exec(req);
  if (m === null) return null;
  const rest = m[3]!;
  const name = pyName(m[1]!);
  if (rest.startsWith("@")) return { name, written: rest, cls: DYN("direct URL reference, not a registry version") };
  const spec = rest.replace(/;.*$/, "").trim().replace(/^\((.*)\)$/, "$1").trim();
  return { name, written: rest === "" ? null : rest, cls: pep440Class(spec) };
}

/** PEP 440 specifier set: `===` or `==` without a wildcard admits one version; anything else is a range. */
export function pep440Class(spec: string): Cls {
  if (spec === "" || spec === "*") return DYN("no version constraint");
  const clauses = spec.split(",").map((c) => c.trim());
  if (clauses.some((c) => /^===\s*\S+$/.test(c) || /^==\s*[^*\s]+$/.test(c))) return EXACT("== or === admits one version");
  return RANGE("PEP 440 range");
}

/** Poetry: a bare version is exact (`1.2.3` means `==1.2.3`); tables may name git / path / url sources. */
export function poetryClass(v: unknown): { written: string | null; cls: Cls } {
  if (typeof v === "string") {
    const s = v.trim();
    if (s === "" || s === "*") return { written: v, cls: DYN("any version") };
    if (/^\d[0-9A-Za-z.+!-]*$/.test(s)) return { written: v, cls: EXACT("a bare Poetry version is an exact pin") };
    return { written: v, cls: /^==?\s*[^*\s,]+$/.test(s) ? EXACT("== admits one version") : RANGE("Poetry range") };
  }
  if (Array.isArray(v)) return { written: JSON.stringify(v), cls: RANGE("several constraints selected by environment marker") };
  if (isRecord(v)) {
    for (const k of ["git", "path", "url", "file"]) if (typeof v[k] === "string") return { written: `${k}=${v[k] as string}`, cls: DYN(`${k} source, not a registry version`) };
    if (typeof v["version"] === "string") return poetryClass(v["version"]);
    return { written: JSON.stringify(v), cls: DYN("no version in the table") };
  }
  return { written: null, cls: DYN("the value is neither a string nor a table") };
}

/** Pipfile: PEP 440 strings or tables (version / git / path / file). */
export function pipfileClass(v: unknown): { written: string | null; cls: Cls } {
  if (typeof v === "string") return { written: v, cls: pep440Class(v.trim()) };
  if (isRecord(v)) {
    for (const k of ["git", "path", "file", "editable"]) if (typeof v[k] === "string") return { written: `${k}=${v[k] as string}`, cls: DYN(`${k} source, not a registry version`) };
    if (typeof v["version"] === "string") return pipfileClass(v["version"]);
    return { written: JSON.stringify(v), cls: DYN("no version in the table") };
  }
  return { written: null, cls: DYN("the value is neither a string nor a table") };
}

// NuGet ------------------------------------------------------------------------------------------------------------------------------

/** NuGet: `[1.2.3]` is exact; a bare `1.2.3` is a minimum (NuGet picks the lowest applicable version); `*` floats. */
export function nugetClass(v: string | null): Cls {
  if (v === null || v.trim() === "") return DYN("no version given (NuGet resolves the lowest available version, NU1604)");
  const s = v.trim();
  if (s.includes("$(")) return DYN("an MSBuild property that CDAS does not evaluate");
  if (s.includes("*")) return DYN("floating version");
  if (/^\[\s*[^,\]\s]+\s*\]$/.test(s)) return EXACT("[x] admits one version");
  if (/^[^[(,]+$/.test(s)) return RANGE("a bare version is a minimum (>= x)");
  return RANGE("NuGet version range");
}

// Go ---------------------------------------------------------------------------------------------------------------------------------

export function goClass(version: string, replacedBy: string | null): Cls {
  return RANGE(`minimum version: Minimal Version Selection takes the highest version any requirement names${replacedBy !== null ? `; replaced by ${replacedBy}` : ""} (${version})`);
}

// Cargo ------------------------------------------------------------------------------------------------------------------------------

function cargoSpecClass(s: string): Cls {
  const t = s.trim();
  if (t === "" || t === "*") return DYN("any version");
  if (t.split(",").some((c) => /^=\s*\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(c.trim()))) return EXACT("=x.y.z admits one version");
  return RANGE("a bare version is a caret range in Cargo");
}

export function cargoClass(v: unknown): { written: string | null; cls: Cls } {
  if (typeof v === "string") return { written: v, cls: cargoSpecClass(v) };
  if (isRecord(v)) {
    if (v["workspace"] === true) return { written: "workspace = true", cls: DYN("inherited from [workspace.dependencies]") };
    for (const k of ["git", "path"]) if (typeof v[k] === "string") return { written: `${k}=${v[k] as string}`, cls: DYN(`${k} source, not a registry version`) };
    if (typeof v["version"] === "string") return { written: v["version"], cls: cargoSpecClass(v["version"]) };
    return { written: JSON.stringify(v), cls: DYN("no version in the table") };
  }
  return { written: null, cls: DYN("the value is neither a string nor a table") };
}

// Composer ---------------------------------------------------------------------------------------------------------------------------

/** Composer: a bare version (`1.2.3`, `v1.2`) is exact; `dev-*` names a branch. */
export function composerClass(v: unknown): Cls {
  if (typeof v !== "string") return DYN("the constraint is not a string");
  const s = v.trim().replace(/@(dev|alpha|beta|RC|stable)$/i, "");
  if (s === "" || s === "*") return DYN("any version");
  if (/\bas\b/.test(s)) return DYN("inline alias");
  if (/^dev-|\.x-dev$|-dev$/.test(s)) return DYN("branch, not a release");
  if (/^=?=?\s*v?\d+(\.\d+){0,3}(-[A-Za-z0-9.]+)?$/.test(s)) return EXACT("a bare Composer version admits one version");
  return RANGE("Composer range");
}

// RubyGems ---------------------------------------------------------------------------------------------------------------------------

/** One Gemfile `gem` line's arguments after the name. */
export function gemClass(args: string): { written: string | null; cls: Cls } {
  if (/(^|[\s,])(:?(git|github|gitlab|bitbucket|path|source)\s*(:|=>))/.test(args)) return { written: args.trim().replace(/^,\s*/, ""), cls: DYN("git, path or source option, not a registry version") };
  // The quoted requirement strings that follow the name, up to the first option.
  const reqs: string[] = [];
  const next = /^\s*,\s*(['"])([^'"]*)\1/;
  for (let rest = args, m = next.exec(rest); m !== null; rest = rest.slice(m[0].length), m = next.exec(rest)) reqs.push(m[2]!.trim());
  if (reqs.length === 0) return { written: null, cls: DYN("no version constraint") };
  const written = reqs.join(", ");
  if (reqs.some((r) => /^=?\s*\d[0-9A-Za-z.]*$/.test(r))) return { written, cls: EXACT("= x (or a bare version) admits one version") };
  return { written, cls: RANGE("RubyGems requirement range") };
}
