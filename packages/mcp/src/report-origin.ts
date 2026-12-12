/**
 * Where a reviewed file sits, judged from its path alone (pure and deterministic; no file is read).
 *  - compiled-output: under a dist/ folder. It is a build product; the path rule does not check whether the folder is tracked or ignored.
 *  - fixture: under fixtures/ (test inputs).
 *  - test: under test/, tests/ or __tests__/, or a *.test.* / *.spec.* file.
 *  - production: any other path.
 *  - other: no path was given.
 * The first matching rule wins, in the order compiled-output, fixture, test.
 */
export type PathOrigin = "production" | "test" | "fixture" | "compiled-output" | "other";

export function pathOrigin(p: unknown): PathOrigin {
  if (typeof p !== "string" || p.trim() === "") return "other";
  const s = p.replace(/\\/g, "/");
  if (/(^|\/)dist\//.test(s)) return "compiled-output";
  if (/(^|\/)fixtures?\//.test(s)) return "fixture";
  if (/(^|\/)(tests?|__tests__)\//.test(s) || /\.(test|spec)\.[A-Za-z0-9]+$/.test(s)) return "test";
  return "production";
}

/** The path without its extension, for matching a compiled file to its source file: packages/x/dist/a.js and packages/x/src/a.ts share the stem packages/x/src/a. */
export function sourceStem(p: string): string {
  return p.replace(/\\/g, "/").replace(/(^|\/)dist\//, "$1src/").replace(/\.[A-Za-z0-9]+$/, "");
}
