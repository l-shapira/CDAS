/** Canonical JSON (sorted keys, no whitespace). Rejects values with no stable JSON form. */
export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value, "$"));
}

function canonicalize(v: unknown, path: string): Json {
  if (v === null || typeof v === "boolean" || typeof v === "string") return v;
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new TypeError(`canonicalJson: non-finite number at ${path}`);
    return Object.is(v, -0) ? 0 : v;
  }
  if (Array.isArray(v)) return v.map((x, i) => canonicalize(x, `${path}[${i}]`));
  if (typeof v === "object") {
    const proto = Object.getPrototypeOf(v) as unknown;
    if (proto !== Object.prototype && proto !== null)
      throw new TypeError(`canonicalJson: non-plain object at ${path}`);
    const out: { [k: string]: Json } = {};
    for (const k of Object.keys(v).sort()) {
      const x = (v as Record<string, unknown>)[k];
      if (x === undefined) throw new TypeError(`canonicalJson: undefined at ${path}.${k}`);
      out[k] = canonicalize(x, `${path}.${k}`);
    }
    return out;
  }
  throw new TypeError(`canonicalJson: unsupported ${typeof v} at ${path}`);
}
