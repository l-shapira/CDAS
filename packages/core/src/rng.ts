import { sha256Hex } from "./hash.js";

export interface Rng {
  readonly seed: string;
  /** Float in [0, 1). */
  next(): number;
  /** Integer in [min, max] inclusive. */
  int(min: number, max: number): number;
}

/** Deterministic mulberry32 PRNG seeded from SHA-256 of the seed string. The seed must be recorded as evidence. */
export function createRng(seed: string): Rng {
  let s = parseInt(sha256Hex(seed).slice(0, 8), 16) >>> 0;
  const next = (): number => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    seed,
    next,
    int(min, max) {
      if (!Number.isInteger(min) || !Number.isInteger(max) || max < min) throw new RangeError("Rng.int: bad range");
      return min + Math.floor(next() * (max - min + 1));
    },
  };
}
