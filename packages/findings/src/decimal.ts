/**
 * Exact decimal strings for money/quantities (no floats anywhere near a plausibility bound).
 * Format: optional '-', digits, optional '.' digits. Comparison is exact via BigInt scaling.
 */

export const DECIMAL_RE = /^-?(0|[1-9]\d*)(\.\d+)?$/;

export function isDecimal(s: string): boolean {
  return DECIMAL_RE.test(s);
}

function parts(s: string): { int: bigint; scale: number } {
  if (!isDecimal(s)) throw new TypeError(`not an exact decimal string: '${s}'`);
  const neg = s.startsWith("-");
  const [i, f = ""] = (neg ? s.slice(1) : s).split(".") as [string, string?];
  const v = BigInt(i + f);
  return { int: neg ? -v : v, scale: f.length };
}

/** -1, 0, 1 like a comparator. Exact for any length. */
export function compareDecimal(a: string, b: string): number {
  const pa = parts(a), pb = parts(b);
  const scale = Math.max(pa.scale, pb.scale);
  const x = pa.int * 10n ** BigInt(scale - pa.scale);
  const y = pb.int * 10n ** BigInt(scale - pb.scale);
  return x < y ? -1 : x > y ? 1 : 0;
}

/** a / b as an exact decimal string truncated to `digits` fractional digits (for displayed ratios). */
export function ratioDecimal(a: string, b: string, digits = 6): string {
  const pa = parts(a), pb = parts(b);
  if (pb.int === 0n) throw new RangeError("ratioDecimal: division by zero");
  // a/b = (pa.int / 10^sa) / (pb.int / 10^sb) = pa.int * 10^sb / (pb.int * 10^sa)
  const num = pa.int * 10n ** BigInt(pb.scale + digits);
  const den = pb.int * 10n ** BigInt(pa.scale);
  const q = num / den;
  const neg = q < 0n;
  const abs = (neg ? -q : q).toString().padStart(digits + 1, "0");
  const out = digits === 0 ? abs : `${abs.slice(0, -digits)}.${abs.slice(-digits)}`;
  return neg ? `-${out}` : out;
}
