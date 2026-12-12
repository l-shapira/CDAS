import { PYTHON_ARCH, type PythonImage } from "./python-images.js";

/**
 * PEP 508 environment markers and wheel compatibility tags, evaluated for one approved image (Linux, CPython, x86_64, the
 * image's exact interpreter and glibc). Anything that cannot be evaluated exactly is an error the caller reports, never a guess.
 */

export type MarkerEnv = Readonly<Record<string, string>>;

export function imageMarkerEnv(img: PythonImage): MarkerEnv {
  return {
    python_version: img.minor, python_full_version: img.python, implementation_version: img.python,
    implementation_name: "cpython", platform_python_implementation: "CPython", sys_platform: "linux",
    platform_system: "Linux", os_name: "posix", platform_machine: PYTHON_ARCH,
  };
}

/** Variables CDAS cannot know for a container (kernel release/version): a marker using one is unevaluable. */
const UNKNOWABLE = new Set(["platform_release", "platform_version"]);
const VERSION_VARS = new Set(["python_version", "python_full_version", "implementation_version"]);

type Tok = { t: "str" | "var" | "op" | "(" | ")" | "and" | "or"; v: string };

function lex(s: string): Tok[] | string {
  const out: Tok[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i]!;
    if (/\s/.test(c)) { i++; continue; }
    if (c === "(" || c === ")") { out.push({ t: c, v: c }); i++; continue; }
    if (c === "'" || c === '"') {
      const j = s.indexOf(c, i + 1);
      if (j < 0) return "unterminated string";
      out.push({ t: "str", v: s.slice(i + 1, j) }); i = j + 1; continue;
    }
    const op = /^(===|==|!=|<=|>=|~=|<|>)/.exec(s.slice(i));
    if (op) { out.push({ t: "op", v: op[1]! }); i += op[1]!.length; continue; }
    const w = /^[A-Za-z_][A-Za-z0-9_.]*/.exec(s.slice(i));
    if (!w) return `unexpected '${c}'`;
    const word = w[0];
    i += word.length;
    if (word === "and" || word === "or") out.push({ t: word, v: word });
    else if (word === "in") out.push({ t: "op", v: "in" });
    else if (word === "not") {
      const m = /^\s+in\b/.exec(s.slice(i));
      if (!m) return "'not' must be followed by 'in'";
      i += m[0].length; out.push({ t: "op", v: "not in" });
    } else out.push({ t: "var", v: word });
  }
  return out;
}

const relOf = (v: string): number[] | null => /^\d+(\.\d+)*$/.test(v) ? v.split(".").map(Number) : null;
function vcmp(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) { const d = (a[i] ?? 0) - (b[i] ?? 0); if (d) return Math.sign(d); }
  return 0;
}

function compare(l: string, op: string, r: string, versioned: boolean): boolean | string {
  if (op === "in") return r.includes(l);
  if (op === "not in") return !r.includes(l);
  if (versioned) {
    const star = /^(.*)\.\*$/.exec(r);
    if (star && (op === "==" || op === "!=")) {
      const p = relOf(star[1]!), v = relOf(l);
      if (!p || !v) return `cannot compare '${l}' ${op} '${r}'`;
      const eq = p.every((x, i) => (v[i] ?? 0) === x);
      return op === "==" ? eq : !eq;
    }
    const a = relOf(l), b = relOf(r);
    if (a && b) {
      const c = vcmp(a, b);
      switch (op) {
        case "==": case "===": return c === 0;
        case "!=": return c !== 0;
        case "<": return c < 0; case "<=": return c <= 0; case ">": return c > 0; case ">=": return c >= 0;
        case "~=": { if (b.length < 2) return `'~=${r}' needs two release segments`; const up = [...b.slice(0, -2), b[b.length - 2]! + 1]; return c >= 0 && vcmp(a, up) < 0; }
      }
    }
    return `cannot compare versions '${l}' ${op} '${r}'`;
  }
  if (op === "==" || op === "===") return l === r;
  if (op === "!=") return l !== r;
  return `operator ${op} is not defined for non-version values ('${l}', '${r}')`;
}

/**
 * Evaluate a marker. `extras` are the requested extras (`extra == "x"` is true only for these); `groups` the requested
 * dependency groups (PEP 751 `'g' in dependency_groups`). Returns a boolean, or a reason
 * the marker cannot be evaluated exactly.
 */
export function evaluateMarker(marker: string, env: MarkerEnv, extras: readonly string[] = [], groups: readonly string[] = []): boolean | string {
  const toks = lex(marker);
  if (typeof toks === "string") return `marker '${marker}': ${toks}`;
  let pos = 0;
  const norm = (e: string) => e.toLowerCase().replace(/[-_.]+/g, "-");
  const atom = (): boolean | string => {
    const t = toks[pos];
    if (t === undefined) return "unexpected end";
    if (t.t === "(") { pos++; const v = orExpr(); if (toks[pos]?.t !== ")") return "missing ')'"; pos++; return v; }
    const l = toks[pos++], o = toks[pos++], r = toks[pos++];
    if (!l || !o || !r || o.t !== "op" || (l.t !== "str" && l.t !== "var") || (r.t !== "str" && r.t !== "var")) return "expected <value> <op> <value>";
    const val = (x: Tok): string | { err: string } => {
      if (x.t === "str") return x.v;
      if (x.v === "extra") return { err: "extra" };
      if (UNKNOWABLE.has(x.v)) return { err: `'${x.v}' depends on the host kernel and cannot be known for the sandbox` };
      const v = env[x.v];
      return v === undefined ? { err: `unknown marker variable '${x.v}'` } : v;
    };
    if (l.t === "var" && l.v === "extra" || r.t === "var" && r.v === "extra") {
      const other = l.t === "var" && l.v === "extra" ? r : l;
      if (other.t !== "str" || (o.v !== "==" && o.v !== "!=")) return "'extra' compares only with == or != against a string";
      const has = extras.map(norm).includes(norm(other.v));
      return o.v === "==" ? has : !has;
    }
    // PEP 751: 'x' in extras / 'g' in dependency_groups are set membership.
    if (r.t === "var" && (r.v === "extras" || r.v === "dependency_groups") && l.t === "str" && (o.v === "in" || o.v === "not in")) {
      const has = (r.v === "extras" ? extras : groups).map(norm).includes(norm(l.v));
      return o.v === "in" ? has : !has;
    }
    const lv = val(l), rv = val(r);
    if (typeof lv !== "string") return lv.err;
    if (typeof rv !== "string") return rv.err;
    const versioned = (l.t === "var" && VERSION_VARS.has(l.v)) || (r.t === "var" && VERSION_VARS.has(r.v));
    return compare(lv, o.v, rv, versioned);
  };
  const andExpr = (): boolean | string => {
    let v = atom();
    while (toks[pos]?.t === "and") { pos++; const r = atom(); if (typeof v === "string") return v; if (typeof r === "string") return r; v = v && r; }
    return v;
  };
  const orExpr = (): boolean | string => {
    let v = andExpr();
    while (toks[pos]?.t === "or") { pos++; const r = andExpr(); if (typeof v === "string") return v; if (typeof r === "string") return r; v = v || r; }
    return v;
  };
  const v = orExpr();
  if (typeof v === "string") return `marker '${marker}': ${v}`;
  if (pos !== toks.length) return `marker '${marker}': unexpected trailing input`;
  return v;
}

/** Parsed wheel filename (PEP 427 / binary distribution format). */
export interface WheelName { name: string; version: string; tags: string[] }
export function parseWheelName(filename: string): WheelName | null {
  const m = /^([^-]+)-([^-]+)(?:-(\d[^-]*))?-([^-]+)-([^-]+)-([^-]+)\.whl$/.exec(filename);
  if (!m) return null;
  const tags: string[] = [];
  for (const py of m[4]!.split(".")) for (const abi of m[5]!.split(".")) for (const plat of m[6]!.split(".")) tags.push(`${py}-${abi}-${plat}`);
  return { name: m[1]!, version: m[2]!, tags };
}

/**
 * Supported tags for an image, most preferred first (the order pip uses): CPython-specific ABI, then stable ABI 3 from older
 * minors, then ABI-less; platform tags from the newest compatible manylinux down, then `any`. `linux_*` (non-portable) and
 * musllinux wheels are never compatible.
 */
export function supportedTags(img: PythonImage): string[] {
  const minor = Number(img.minor.split(".")[1]);
  const [gMaj, gMin] = img.glibc;
  const plats: string[] = [];
  for (let g = gMin; g >= 5; g--) {
    plats.push(`manylinux_${gMaj}_${g}_${PYTHON_ARCH}`);
    if (g === 17) plats.push(`manylinux2014_${PYTHON_ARCH}`);
    if (g === 12) plats.push(`manylinux2010_${PYTHON_ARCH}`);
    if (g === 5) plats.push(`manylinux1_${PYTHON_ARCH}`);
  }
  const cp = `cp3${minor}`;
  const tags: string[] = [];
  for (const p of plats) tags.push(`${cp}-${cp}-${p}`);
  for (let m = minor; m >= 2; m--) for (const p of plats) tags.push(`cp3${m}-abi3-${p}`);
  for (const p of plats) tags.push(`${cp}-none-${p}`);
  for (const py of [`py3${minor}`, "py3", ...Array.from({ length: minor }, (_, i) => `py3${minor - 1 - i}`)]) for (const p of plats) tags.push(`${py}-none-${p}`);
  tags.push(`${cp}-none-any`);
  for (const py of [`py3${minor}`, "py3", ...Array.from({ length: minor }, (_, i) => `py3${minor - 1 - i}`)]) tags.push(`${py}-none-any`);
  return tags;
}

/** Rank of the best compatible tag of a wheel (lower is better), or null when no tag is compatible. */
export function wheelRank(filename: string, supported: readonly string[]): number | null {
  const w = parseWheelName(filename);
  if (!w) return null;
  let best: number | null = null;
  for (const t of w.tags) { const i = supported.indexOf(t); if (i >= 0 && (best === null || i < best)) best = i; }
  return best;
}

/** PEP 503 normalized project name. */
export const normalizeName = (n: string): string => n.toLowerCase().replace(/[-_.]+/g, "-");
