/**
 * Earlier C and C++ build output. A folder such as build/, out/, Debug/ or x64/ is only treated as build output when it sits at or
 * directly inside a folder holding a C/C++ project file (a Node package can have a build/ folder that is real source, and so can a
 * src/build/ folder of a C++ project, so a fixed name alone is not enough). Paths use "/" and are relative to the reviewed root. The result keeps the order of the input and is deterministic.
 */

const MAX_PATHS = 5_000_000;

/** Folder names a C/C++ build writes. cmake-build-* (CLion) is matched by prefix. */
const OUTPUT_FOLDERS: ReadonlySet<string> = new Set(["build", "out", "Debug", "Release", "x64", "x86", "Win32", "CMakeFiles", "_deps", "vcpkg_installed", ".cache"]);
const isOutputFolder = (seg: string): boolean => OUTPUT_FOLDERS.has(seg) || seg.startsWith("cmake-build-");

/** Files whose presence alone marks a C/C++ project. A Makefile counts only with a C/C++ source file below it (it also builds other languages). */
const PROJECT_FILE = /(^|\/)(CMakeLists\.txt|CMakeCache\.txt|meson\.build|[^/]+\.vcxproj|[^/]+\.vcproj)$/i;
const MAKEFILE = /(^|\/)(GNUmakefile|Makefile|makefile)$/;
const C_SOURCE = /\.(c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx)$/i;

const dirOf = (p: string): string => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");

export function nativeBuildOutput(paths: readonly string[]): string[] {
  if (!Array.isArray(paths)) throw new TypeError("nativeBuildOutput needs a list of relative file paths.");
  if (paths.length > MAX_PATHS) throw new RangeError(`nativeBuildOutput was given ${paths.length} paths; the limit is ${MAX_PATHS}. Narrow the reviewed scope.`);

  const projectDirs = new Set<string>();
  const makeDirs: string[] = [];
  const sourceDirs = new Set<string>();
  for (const p of paths) {
    if (typeof p !== "string") throw new TypeError("nativeBuildOutput needs every path to be a string.");
    if (PROJECT_FILE.test(p)) projectDirs.add(dirOf(p));
    else if (MAKEFILE.test(p)) makeDirs.push(dirOf(p));
    if (C_SOURCE.test(p)) sourceDirs.add(dirOf(p));
  }
  // A Makefile marks a C/C++ project only when some C/C++ source sits in its folder or below it.
  for (const d of makeDirs) {
    for (const s of sourceDirs) {
      if (d === "" || s === d || s.startsWith(`${d}/`)) { projectDirs.add(d); break; }
    }
  }
  if (!projectDirs.size) return [];

  return paths.filter((p) => {
    const segs = p.split("/");
    for (let i = 0; i < segs.length - 1; i++) {
      if (!isOutputFolder(segs[i]!)) continue;
      // the first output folder on the path must sit directly inside a project folder; everything below it is output
      return projectDirs.has(segs.slice(0, i).join("/"));
    }
    return false;
  });
}
