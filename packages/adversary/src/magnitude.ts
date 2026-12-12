import { compareDecimal, isDecimal } from "@cdas/findings";

/**
 * Stage 8c section 34.9 MAGNITUDE helpers. Everything here is exact decimal-string arithmetic (BigInt scaling): no
 * floats, no rounding, no randomness. A value is only ever judged against a DECLARED value envelope; CDAS never
 * invents a range.
 */

/** Minimal shape of a declared envelope this module needs (a subset of `cdas.value_envelope.v1` + its declaration). */
export interface EnvelopeView {
  declaration_id: string;
  hard: { min: string; max: string };
  minor_per_major: number | null;
  /** Largest value the declared logical type can hold (exact decimal string), or null when not derivable. */
  type_max: string | null;
}

interface Parts { neg: boolean; digits: string; scale: number }

function parts(d: string): Parts {
  const neg = d.startsWith("-");
  const [i, f = ""] = (neg ? d.slice(1) : d).split(".") as [string, string?];
  return { neg, digits: i + f, scale: f.length };
}

function build(neg: boolean, int: string, frac: string): string {
  const i = int.replace(/^0+(?=\d)/, "") || "0";
  const f = frac.replace(/0+$/, "");
  const body = f.length > 0 ? `${i}.${f}` : i;
  return neg && body !== "0" ? `-${body}` : body;
}

/** d x 10^k, exactly (negative k divides). The result is a normalized decimal string. */
export function shiftDecimal(d: string, k: number): string {
  const p = parts(d);
  const intLen = p.digits.length - p.scale;
  const point = intLen + k;
  if (point <= 0) return build(p.neg, "0", "0".repeat(-point) + p.digits);
  if (point >= p.digits.length) return build(p.neg, p.digits + "0".repeat(point - p.digits.length), "");
  return build(p.neg, p.digits.slice(0, point), p.digits.slice(point));
}

/** d plus one unit in its last place at the declared scale (`delta` = 1n or -1n), keeping the scale digits. */
export function addUlp(d: string, delta: 1n | -1n, minScale = 0): string {
  const p = parts(d);
  const scale = Math.max(p.scale, minScale);
  const v = BigInt(p.digits) * 10n ** BigInt(scale - p.scale);
  const t = (p.neg ? -v : v) + delta;
  const neg = t < 0n;
  const s = (neg ? -t : t).toString().padStart(scale + 1, "0");
  const out = scale === 0 ? s : `${s.slice(0, -scale)}.${s.slice(-scale)}`;
  return neg ? `-${out}` : out;
}

/** Swaps the first pair of adjacent DIFFERENT digits in the integer part that does not create a leading zero; null when none. */
export function transposeDigits(d: string): string | null {
  const neg = d.startsWith("-");
  const abs = neg ? d.slice(1) : d;
  const dot = abs.indexOf(".");
  const int = dot < 0 ? abs : abs.slice(0, dot);
  const rest = dot < 0 ? "" : abs.slice(dot);
  for (let i = 0; i + 1 < int.length; i++) {
    if (int[i] === int[i + 1]) continue;
    const swapped = int.slice(0, i) + int[i + 1] + int[i] + int.slice(i + 2);
    if (swapped.length > 1 && swapped.startsWith("0")) continue;
    return (neg ? "-" : "") + swapped + rest;
  }
  return null;
}

/** `10^p - 1` scaled by `s`, the largest decimal(p, s). */
export function decimalTypeMax(precision: number, scale: number): string {
  const v = (10n ** BigInt(precision) - 1n).toString().padStart(scale + 1, "0");
  return scale === 0 ? v : `${v.slice(0, -scale)}.${v.slice(-scale)}`;
}

export function integerTypeMax(bits: number, signed: boolean): string {
  return ((signed ? 2n ** BigInt(bits - 1) : 2n ** BigInt(bits)) - 1n).toString();
}

export const outsideHard = (v: string, e: Pick<EnvelopeView, "hard">): boolean =>
  !isDecimal(v) || compareDecimal(v, e.hard.min) < 0 || compareDecimal(v, e.hard.max) > 0;

export interface MagnitudeVariant { variant: string; value: string; why: string }

const UP = [1, 2, 3, 6, 9, 12] as const;
const DOWN = [1, 2, 3] as const;

/**
 * Deterministic variants of `original` (an exact decimal string) for one envelope. Variant names are part of case
 * ids and never change. Values equal to the original or to an earlier variant are dropped.
 */
export function magnitudeVariants(original: string, e: EnvelopeView): MagnitudeVariant[] {
  const out: MagnitudeVariant[] = [];
  const seen = new Set<string>([original]);
  const add = (variant: string, value: string | null, why: string): void => {
    if (value === null || seen.has(value)) return;
    seen.add(value);
    out.push({ variant, value, why });
  };
  const mpm = e.minor_per_major ?? 100;
  const nonZero = compareDecimal(original, "0") !== 0;
  add("above_hard_max", addUlp(e.hard.max, 1n), `one unit above the declared hard maximum ${e.hard.max}`);
  add("below_hard_min", addUlp(e.hard.min, -1n), `one unit below the declared hard minimum ${e.hard.min}`);
  add("at_hard_max", e.hard.max, `exactly the declared hard maximum ${e.hard.max}`);
  add("at_hard_min", e.hard.min, `exactly the declared hard minimum ${e.hard.min}`);
  if (nonZero) {
    add(`unit_x${mpm}`, multiplyDecimal(original, mpm), `minor/major unit confusion: the value multiplied by ${mpm}`);
    add(`unit_div${mpm}`, divideExact(original, mpm), `minor/major unit confusion: the value divided by ${mpm}`);
    for (const k of UP) add(`shift_up_${k}`, shiftDecimal(original, k), `decimal point shifted right by ${k} (x10^${k})`);
    for (const k of DOWN) add(`shift_down_${k}`, shiftDecimal(original, -k), `decimal point shifted left by ${k} (x10^-${k})`);
    add("transposition", transposeDigits(original), "two adjacent digits transposed");
  }
  if (e.type_max !== null) add("type_max", e.type_max, `the largest value of the declared type (${e.type_max})`);
  add("default_empty", "", "field left empty (a default left in the field)");
  add("default_zero", "0", "field left at zero (a default left in the field)");
  return out;
}

/** Exact value x n for a positive integer n. */
export function multiplyDecimal(d: string, n: number): string {
  const p = parts(d);
  const v = BigInt(p.digits) * BigInt(n);
  const s = v.toString().padStart(p.scale + 1, "0");
  return build(p.neg, p.scale === 0 ? s : s.slice(0, -p.scale), p.scale === 0 ? "" : s.slice(-p.scale));
}

/** Exact value / n when it terminates within 30 fractional digits; null otherwise (never rounded). */
export function divideExact(d: string, n: number): string | null {
  const p = parts(d);
  let num = BigInt(p.digits);
  const den = BigInt(n);
  let scale = p.scale;
  for (let extra = 0; extra <= 30; extra++) {
    if (num % den === 0n) {
      const q = (num / den).toString().padStart(scale + 1, "0");
      return build(p.neg, scale === 0 ? q : q.slice(0, -scale), scale === 0 ? "" : q.slice(-scale));
    }
    num *= 10n;
    scale += 1;
  }
  return null;
}
