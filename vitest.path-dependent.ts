// import { readdirSync, readFileSync } from "node:fs";

/** Legacy path-filter API retained for reporter compatibility. Tests now use portable scratch paths and are never filtered by source text. */
export const PATH_EXCLUDED_ENV = "CDAS_PATH_EXCLUDED";

export function pathDependentTestFiles(opts: { platform?: string; root?: string } = {}): string[] {
  void opts;
  return [];
  /* Previous content-based exclusion retained per user instruction:
  if ((opts.platform ?? process.platform) !== "linux") return [];
  const base = (opts.root ?? ".").replace(/\\/g, "/").replace(/\/$/, "");
  const found: string[] = [];
  const unreadable: string[] = [];
  let packages: string[] = [];
  try { packages = readdirSync(`${base}/packages`); } catch (e) { console.warn(`PATH-DEPENDENT scan: ${base}/packages could not be read (${(e as Error).message}); no file is left out`); return []; }
  for (const pkg of packages) {
    let names: string[] = [];
    try { names = readdirSync(`${base}/packages/${pkg}/test`, { recursive: true, encoding: "utf8" }); } catch { continue; } // a package without a test folder
    for (const n of names) {
      const rel = `packages/${pkg}/test/${n.replace(/\\/g, "/")}`;
      if (!rel.endsWith(".test.ts")) continue;
      try { if (/E:(\\{1,2}|\/)code-review/i.test(readFileSync(`${base}/${rel}`, "utf8"))) found.push(rel); } catch { unreadable.push(rel); // unreadable: keep it in the run
      }
    }
  }
  if (unreadable.length > 0) console.warn(`PATH-DEPENDENT scan: ${unreadable.length} test file(s) could not be read and stay in the run: ${unreadable.join(" | ")}`);
  return found.sort();
  */
}
