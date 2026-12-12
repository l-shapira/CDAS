import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { fixtureRepo } from "../../store/test/helpers.js";

export { fixtureRepo, git, tempDir, write } from "../../store/test/helpers.js";

const FIXTURE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "fixtures");
export const FIXTURES = join(FIXTURE_ROOT, "stage4");
/** Stage 5 fixtures (C#/ASP.NET). */
export const FIXTURES5 = join(FIXTURE_ROOT, "stage5");

/** Read a fixture tree as data (LF line endings preserved as stored). */
export function fixtureFiles(name: string, dir: string = FIXTURES): Record<string, string> {
  const root = join(dir, name);
  const out: Record<string, string> = {};
  const walk = (d: string): void => {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else out[relative(root, p).split(sep).join("/")] = readFileSync(p, "utf8");
    }
  };
  walk(root);
  return out;
}

/** A committed git repo (under E:\code-review\temp\vitest) holding the fixture plus overrides. */
export const repoOf = (name: string, extra: Record<string, string> = {}): string => fixtureRepo({ ...fixtureFiles(name), ...extra });

/** Same as `repoOf`, for a Stage 5 fixture. */
export const repoOf5 = (name: string, extra: Record<string, string> = {}): string => fixtureRepo({ ...fixtureFiles(name, FIXTURES5), ...extra });

/** Stage 6 fixtures (dataflow). */
export const FIXTURES6 = join(FIXTURE_ROOT, "stage6");
export const repoOf6 = (name: string, extra: Record<string, string> = {}): string => fixtureRepo({ ...fixtureFiles(name, FIXTURES6), ...extra });

/** Stage 5B fixtures (C++ source-level analysis). */
export const FIXTURES5B = join(FIXTURE_ROOT, "stage5b");
export const repoOf5b = (name: string, extra: Record<string, string> = {}): string => fixtureRepo({ ...fixtureFiles(name, FIXTURES5B), ...extra });
