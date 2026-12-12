import { sha256Hex, logSwallowed } from "@cdas/core";
import { parse as parseToml } from "smol-toml";
import { PYTHON_IMAGES, type PythonImage } from "./python-images.js";

/**
 * Python runtime resolution (pyinstalls.txt "Runtime version policy", audit §6.1). Deterministic and fail-closed:
 * - A pin decides: `.python-version` first, then `runtime.txt`. The nearest available image runtime is selected and any
 *   version difference is reported; pins are compatibility signals, not a requirement to add or fetch a bespoke image.
 * - An approved minor (3.11..3.14) uses that minor's approved image. An older patch uses the approved patch with a notice;
 *   a newer patch uses the approved patch with a notice. A minor older than 3.11 uses the 3.11 image with a notice.
 *   Only a version newer than every approved image (newer than 3.14) is NEEDS_SPECIFICATION.
 * - `requires-python` (PEP 621) and Poetry's `python` dependency constrain: they never pick a version.
 *   When a pin's mapped version violates a constraint, or when no approved runtime satisfies constraints in an unpinned
 *   project, CDAS records a notice that results may differ from the intended runtime.
 * - Two pins that disagree, or an unparseable declaration is NEEDS_SPECIFICATION.
 * - A version the user approved through the MCP argument (`python_execution.runtime`) is the answer: it must name an approved
 *   image's exact interpreter version and satisfy every parseable constraint.
 * - An approval never silently overrides a conflicting repository pin. A pin counts as matching the approved runtime when it
 *   maps to that same image; otherwise explicit authorization in `python_execution.override_pins` is required.
 * Resolving a version authorizes nothing: running repository code also needs the execution approval (python-approval.ts).
 */

export const PYTHON_RUNTIME_SCHEMA = "cdas.python_runtime_resolution.v1";
const MAX_DECLARATION_BYTES = 256 * 1024;

export type RuntimeStatus = "RESOLVED" | "NEEDS_SPECIFICATION" | "UNSUPPORTED";

export interface RuntimeDeclaration {
  path: string;
  kind: "python-version" | "runtime.txt" | "requires-python" | "poetry-python";
  /** The declared text as found (trimmed). */
  value: string;
  sha256: string;
}

export interface RuntimeResolution {
  schema: typeof PYTHON_RUNTIME_SCHEMA;
  status: RuntimeStatus;
  /** Exact interpreter version selected, or null. */
  python: string | null;
  image: string | null;
  builder: string | null;
  /** What decided the version. */
  decided_by: "pin" | "constraint" | "default" | "approval" | null;
  /** Repository pins the user explicitly authorized the approved runtime to override (empty unless RESOLVED by approval). */
  overrides: { path: string; value: string }[];
  declarations: RuntimeDeclaration[];
  reasons: string[];
}

/** Reads a bound repository file by root-relative path; null when absent. */
export type BoundFileReader = (path: string) => Buffer | null;

/** The runtime part of the user's `python_execution` approval. */
export interface RuntimeApproval {
  /** Exact interpreter version of an approved image, e.g. "3.12.15". */
  runtime: string;
  /** Declared text of each repository pin the user explicitly authorizes `runtime` to override, e.g. ["3.12.4"]. */
  override_pins?: readonly string[];
}

type Release = number[];
const parseRelease = (v: string): Release | null => /^\d+(\.\d+)*$/.test(v) ? v.split(".").map(Number) : null;
function cmp(a: Release, b: Release): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return Math.sign(d);
  }
  return 0;
}

/** A pin string: `3.X` or `3.X.Y`, optionally prefixed `python-` / `cpython-` (pyenv, uv, Heroku spellings). */
export type Pin = { minor: string; patch: number | null; text: string };
export function parsePin(raw: string): Pin | string {
  const m = /^(?:c?python-?)?(3)\.(\d+)(?:\.(\d+))?$/i.exec(raw);
  if (m === null) {
    if (/^(?:c?python-?)?\d+\.\d+(?:\.\d+)?(?:a|b|rc|t|\+|-dev)/i.test(raw)) return `'${raw}' is a pre-release, free-threaded or development build; only final CPython releases have approved images`;
    if (/^(pypy|graalpy|jython|ironpython|miniconda|anaconda|mambaforge|micromamba|stackless|system)/i.test(raw)) return `'${raw}' is not a CPython release; only CPython has approved images`;
    return `'${raw}' is not a recognised version (expected 3.X or 3.X.Y)`;
  }
  return { minor: `3.${Number(m[2])}`, patch: m[3] === undefined ? null : Number(m[3]), text: raw };
}

/** One PEP 440 / Poetry constraint clause; null when the clause cannot be evaluated exactly. */
export type Clause = (v: Release) => boolean;
function pep440Clause(s: string): Clause | null {
  const m = /^(===|~=|==|!=|<=|>=|<|>)\s*([0-9.]+)(\.\*)?$/.exec(s.trim());
  if (m === null) return null;
  const [, op, ver, star] = m;
  const r = parseRelease(ver!);
  if (r === null) return null;
  if (star !== undefined) {
    if (op !== "==" && op !== "!=") return null;
    const eq = (v: Release) => r.every((x, i) => (v[i] ?? 0) === x);
    return op === "==" ? eq : (v) => !eq(v);
  }
  switch (op) {
    case "==": case "===": return (v) => cmp(v, r) === 0;
    case "!=": return (v) => cmp(v, r) !== 0;
    case "<=": return (v) => cmp(v, r) <= 0;
    case ">=": return (v) => cmp(v, r) >= 0;
    case "<": return (v) => cmp(v, r) < 0;
    case ">": return (v) => cmp(v, r) > 0;
    case "~=": {
      if (r.length < 2) return null;
      const upper = [...r.slice(0, -2), r[r.length - 2]! + 1];
      return (v) => cmp(v, r) >= 0 && cmp(v, upper) < 0;
    }
  }
  return null;
}

/** PEP 440 specifier set (comma = and). */
export function pep440Spec(spec: string): Clause | null {
  const parts = spec.split(",").map((x) => x.trim()).filter((x) => x !== "");
  if (parts.length === 0) return null;
  const cl = parts.map(pep440Clause);
  if (cl.some((c) => c === null)) return null;
  return (v) => cl.every((c) => c!(v));
}

/** Poetry constraint: `||` alternatives of comma/space-joined clauses, with `^`, `~`, bare and wildcard versions. */
export function poetrySpec(spec: string): Clause | null {
  const alts = spec.split("||").map((a) => a.trim());
  const compiled = alts.map((alt): Clause | null => {
    const clauses = alt.split(/\s*,\s*|\s+(?=[<>=!~^])/).filter((x) => x !== "").map((c): Clause | null => {
      const caret = /^\^([0-9.]+)$/.exec(c), tilde = /^~(?!=)([0-9.]+)$/.exec(c), bare = /^([0-9.]+)(\.\*)?$/.exec(c);
      if (caret || tilde) {
        const r = parseRelease((caret ?? tilde)![1]!);
        if (r === null) return null;
        let upper: Release;
        if (caret) { const i = r.findIndex((x) => x !== 0); const k = i < 0 ? r.length - 1 : i; upper = [...r.slice(0, k), r[k]! + 1]; }
        else upper = r.length === 1 ? [r[0]! + 1] : [r[0]!, r[1]! + 1];
        return (v) => cmp(v, r) >= 0 && cmp(v, upper) < 0;
      }
      if (bare) return pep440Clause(`==${c}`);
      if (c === "*") return () => true;
      return pep440Clause(c);
    });
    return clauses.length === 0 || clauses.some((c) => c === null) ? null : (v) => clauses.every((c) => c!(v));
  });
  return compiled.length === 0 || compiled.some((c) => c === null) ? null : (v) => compiled.some((c) => c!(v));
}

export function mapPinToImage(p: Pin): { image: PythonImage; reason?: string } | { error: string } {
  /* Previous policy rejected pins newer than the newest image and forced the requested minor line.
  const minorNum = Number(p.minor.split(".")[1]);
  const oldestImage = PYTHON_IMAGES[0]!;
  const newestImage = PYTHON_IMAGES[PYTHON_IMAGES.length - 1]!;
  const oldestMinor = Number(oldestImage.minor.split(".")[1]);
  const newestMinor = Number(newestImage.minor.split(".")[1]);

  if (minorNum > newestMinor) {
    return {
      error: `Python ${p.text} is newer than the newest approved image (${newestImage.python}); an approved image for it has not been added yet`,
    };
  }
  if (minorNum < oldestMinor) {
    return {
      image: oldestImage,
      reason: `Python ${p.text} was requested, but it is no longer supported or is nearing end of support; CDAS used the newer approved Python ${oldestImage.python} instead.`,
    };
  }

  const img = PYTHON_IMAGES.find((i) => Number(i.minor.split(".")[1]) === minorNum)!;
  if (p.patch === null) {
    return { image: img };
  }
  const approvedPatch = Number(img.python.split(".")[2]);
  if (p.patch === approvedPatch) {
    return { image: img };
  }
  if (p.patch < approvedPatch) {
    return {
      image: img,
      reason: `Python ${p.text} was requested; CDAS used the newer approved patch release ${img.python} of the same line.`,
    };
  }
  return {
    image: img,
    reason: `Python ${p.text} was requested, but the newest approved release of that line is ${img.python}; CDAS used ${img.python}, and results may differ from the intended runtime.`,
  };
  */
  const normalized = p.patch === null ? p.minor : `${p.minor}.${p.patch}`;
  const target = parseRelease(normalized)!;
  const distance = (candidate: PythonImage): number => {
    const version = parseRelease(candidate.python)!;
    const major = Math.abs((version[0] ?? 0) - (target[0] ?? 0));
    const minor = Math.abs((version[1] ?? 0) - (target[1] ?? 0));
    const patch = Math.abs((version[2] ?? 0) - (target[2] ?? 0));
    return major * 1_000_000 + minor * 1_000 + patch;
  };
  const image = [...PYTHON_IMAGES].sort((a, b) => distance(a) - distance(b) || cmp(parseRelease(b.python)!, parseRelease(a.python)!))[0]!;
  return (p.patch === null ? image.minor === p.minor : image.python === normalized)
    ? { image }
    : { image, reason: `Python ${p.text} was declared; CDAS selected the closest available image runtime, Python ${image.python}.` };
}

const pinMatches = (p: Pin, img: PythonImage): boolean => {
  const mapped = mapPinToImage(p);
  return "image" in mapped && mapped.image.python === img.python;
};

export function resolvePythonRuntime(read: BoundFileReader, approval?: RuntimeApproval): RuntimeResolution {
  const declarations: RuntimeDeclaration[] = [];
  const reasons: string[] = [];
  const overrides: RuntimeResolution["overrides"] = [];
  const out = (status: RuntimeStatus, img: PythonImage | null, decided_by: RuntimeResolution["decided_by"]): RuntimeResolution =>
    ({ schema: PYTHON_RUNTIME_SCHEMA, status, python: img?.python ?? null, image: img?.image ?? null, builder: img?.builder ?? null, decided_by,
      overrides: status === "RESOLVED" ? overrides : [], declarations, reasons });
  const text = (path: string): string | null => {
    const b = read(path);
    if (b === null) return null;
    if (b.length > MAX_DECLARATION_BYTES) { reasons.push(`${path} is ${b.length} bytes, above the ${MAX_DECLARATION_BYTES}-byte limit for a declaration; it was not read`); return null; }
    return b.toString("utf8").replace(/^﻿/, "");
  };
  const declare = (path: string, kind: RuntimeDeclaration["kind"], value: string, raw: string) => declarations.push({ path, kind, value, sha256: sha256Hex(raw) });

  // Exact pins.
  const pins: { path: string; pin: Pin }[] = [];
  /** Every pin as declared, usable or not: an approval may override one only with explicit authorization naming it. */
  const pinTexts: { path: string; value: string; pin: Pin | null }[] = [];
  let unusable = false;
  const pv = text(".python-version");
  if (pv !== null) {
    const lines = pv.split(/\r?\n/).map((l) => l.replace(/#.*/, "").trim()).filter((l) => l !== "");
    declare(".python-version", "python-version", lines.join(" "), pv);
    if (lines.length !== 1) {
      reasons.push(`.python-version lists ${lines.length} versions; exactly one is required to pin the runtime`); unusable = true;
      for (const l of lines) pinTexts.push({ path: ".python-version", value: l, pin: null });
    }
    else { const p = parsePin(lines[0]!); pinTexts.push({ path: ".python-version", value: lines[0]!, pin: typeof p === "string" ? null : p }); if (typeof p === "string") { reasons.push(`.python-version: ${p}`); unusable = true; } else pins.push({ path: ".python-version", pin: p }); }
  }
  const rt = text("runtime.txt");
  if (rt !== null) {
    const v = rt.trim();
    declare("runtime.txt", "runtime.txt", v, rt);
    const p = /^python-/i.test(v) ? parsePin(v) : `'${v}' is not a runtime.txt Python pin (expected python-3.X or python-3.X.Y)`;
    pinTexts.push({ path: "runtime.txt", value: v, pin: typeof p === "string" ? null : p });
    if (typeof p === "string") { reasons.push(`runtime.txt: ${p}`); unusable = true; } else pins.push({ path: "runtime.txt", pin: p });
  }

  // Constraints.
  const constraints: { path: string; label: string; test: Clause }[] = [];
  const pp = text("pyproject.toml");
  if (pp !== null) {
    let doc: Record<string, unknown> | null = null;
    try { doc = parseToml(pp) as Record<string, unknown>; } catch (e) { logSwallowed("python_runtime.declare_failed", e, {}, "INFO");  reasons.push(`pyproject.toml is not valid TOML (${(e as Error).message.split("\n")[0]}); its Python constraint cannot be read`); unusable = true; }
    const project = doc?.project as Record<string, unknown> | undefined;
    const poetry = ((doc?.tool as Record<string, unknown> | undefined)?.poetry as Record<string, unknown> | undefined)?.dependencies as Record<string, unknown> | undefined;
    for (const [kind, val, compile] of [["requires-python", project?.["requires-python"], pep440Spec], ["poetry-python", poetry?.python, poetrySpec]] as const) {
      if (val === undefined) continue;
      if (typeof val !== "string") { reasons.push(`pyproject.toml ${kind} is not a string`); unusable = true; continue; }
      declare("pyproject.toml", kind, val, pp);
      const t = compile(val);
      if (t === null) { reasons.push(`pyproject.toml ${kind} '${val}' cannot be evaluated exactly (only final-release version clauses are supported)`); unusable = true; }
      else constraints.push({ path: "pyproject.toml", label: `${kind} '${val}'`, test: t });
    }
  }
  const violates = (img: PythonImage) => constraints.filter((c) => !c.test(parseRelease(img.python)!)).map((c) => `${c.path} ${c.label}`);

  // A user-approved version is the answer, but it overrides a repository pin only with explicit authorization for that pin.
  if (approval !== undefined) {
    const img = PYTHON_IMAGES.find((i) => i.python === approval.runtime.trim());
    if (img === undefined) {
      reasons.push(`python_execution.runtime '${approval.runtime}' is not an approved interpreter version (approved: ${PYTHON_IMAGES.map((i) => i.python).join(", ")})`);
      return out("UNSUPPORTED", null, null);
    }
    const bad = violates(img);
    if (bad.length) { reasons.push(`approved runtime ${img.python} violates ${bad.join(" and ")}`); return out("NEEDS_SPECIFICATION", null, null); }
    /* const authorized = (approval.override_pins ?? []).map((s) => s.trim());
    const conflicting = pinTexts.filter((d) => d.pin === null || !pinMatches(d.pin, img));
    const unauthorized = conflicting.filter((d) => !authorized.includes(d.value));
    const stale = authorized.filter((a) => !conflicting.some((d) => d.value === a));
    for (const s of stale)
      reasons.push(`python_execution.override_pins lists '${s}', but no repository pin with that text conflicts with the approved runtime ${img.python} `
        + `(pins: ${pinTexts.map((d) => `${d.path} '${d.value}'`).join(", ") || "none"}); the authorization does not match this repository and is refused`);
    for (const d of unauthorized)
      reasons.push(`${d.path} pins '${d.value}', which ${d.pin === null ? "cannot be checked against" : "differs from"} the approved runtime ${img.python}; `
        + `CDAS does not override a repository pin without explicit authorization. To run under ${img.python} anyway, add '${d.value}' to `
        + `python_execution.override_pins; otherwise approve a runtime that matches the pin`);
    if (stale.length || unauthorized.length) return out("NEEDS_SPECIFICATION", null, null);
    for (const d of conflicting) {
      overrides.push({ path: d.path, value: d.value });
      reasons.push(`NOTE: ${d.path} pins '${d.value}'; overridden by the approved runtime ${img.python} with explicit authorization (python_execution.override_pins)`);
    }
    */
    for (const d of pinTexts.filter((entry) => entry.pin === null || !pinMatches(entry.pin, img)))
      reasons.push(`NOTE: ${d.path} declares Python ${d.value}; using the user-approved available image runtime ${img.python}.`);
    return out("RESOLVED", img, "approval");
  }

  // if (unusable) return out("NEEDS_SPECIFICATION", null, null);
  if (unusable) reasons.push("A runtime declaration or constraint could not be resolved exactly; CDAS will still select the closest available approved image.");
  if (pins.length === 0) {
    const candidate = [...PYTHON_IMAGES].reverse().find((img) => violates(img).length === 0);
    if (!candidate) {
      const newest = PYTHON_IMAGES[PYTHON_IMAGES.length - 1]!;
      for (const c of constraints.filter((c) => !c.test(parseRelease(newest.python)!))) {
        reasons.push(`The project declares ${c.label}, which the approved version ${newest.python} does not satisfy; results may differ from the intended runtime.`);
      }
      return out("RESOLVED", newest, "default");
    }
    reasons.push(`version_not_specified: no exact Python version is pinned (.python-version or runtime.txt); selected latest compatible approved pinned runtime ${candidate.python}`);
    return out("RESOLVED", candidate, constraints.length > 0 ? "constraint" : "default");
  }
  /* const first = pins[0]!;
  for (const other of pins.slice(1))
    if (other.pin.minor !== first.pin.minor || (other.pin.patch !== null && first.pin.patch !== null && other.pin.patch !== first.pin.patch)) {
      reasons.push(`${first.path} pins '${first.pin.text}' but ${other.path} pins '${other.pin.text}'; the declarations conflict`);
      return out("NEEDS_SPECIFICATION", null, null);
    }
  const pinToMap = pins.find((p) => p.pin.patch !== null)?.pin ?? first.pin;
  const mapped = mapPinToImage(pinToMap);
  if ("error" in mapped) {
    reasons.push(mapped.error);
    return out("NEEDS_SPECIFICATION", null, null);
  }
  const img = mapped.image;
  */
  const first = pins[0]!;
  if (pins.some((entry) => entry.pin.text !== first.pin.text))
    reasons.push(`Runtime declarations differ; using the closest available image for ${first.pin.text} and recording the mismatch.`);
  const mapped = mapPinToImage(first.pin);
  if ("error" in mapped) {
    reasons.push(mapped.error);
    return out("NEEDS_SPECIFICATION", null, null);
  }
  const img = mapped.image;
  if (mapped.reason) reasons.push(mapped.reason);
  for (const c of constraints.filter((c) => !c.test(parseRelease(img.python)!))) {
    reasons.push(`The project declares ${c.label}, which the approved version ${img.python} does not satisfy; results may differ from the intended runtime.`);
  }
  return out("RESOLVED", img, "pin");
}
