import { canonicalJson } from "./canonical.js";

/** Run an operation twice; throw unless normalized outputs are byte-identical. Returns the output. */
export async function assertDeterministic<T>(
  op: () => T | Promise<T>,
  normalize: (v: T) => unknown = (v) => v,
): Promise<T> {
  const a = await op();
  const b = await op();
  const ja = canonicalJson(normalize(a));
  const jb = canonicalJson(normalize(b));
  if (ja !== jb) throw new Error(`Non-deterministic output:\n--- run1\n${ja}\n--- run2\n${jb}`);
  return a;
}
