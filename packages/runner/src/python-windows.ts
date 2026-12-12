import { PYTHON_IMAGES } from "./python-images.js";

/**
 * The Windows Python builds CDAS runs in a Windows container (task 9). They mirror the approved Linux set in python-images.ts:
 * the same minor series at the same exact patch version where available. If the Linux resolver selected a Python version
 * without a Windows build, the Windows planner selects the numerically closest available Windows runtime and reports it.
 *
 * Only 3.13 and 3.14 are listed, on the user's direction (2026-11-04): 3.12 and 3.11 are older, python.org stopped
 * publishing Windows binaries for them (last 3.12.10 and 3.11.9, not the Linux pins 3.12.15 and 3.11.17), so they stay
 * Linux-only. Python has no long-term-support line; "equivalent" here means the same series and the same patch version.
 *
 * Each entry is python.org's official embeddable package for amd64 (docs.python.org/3/using/windows.html: no pip,
 * almost fully isolated, meant for bundling). Digests were checked on 2026-11-04 twice: as listed on the python.org
 * release page, and by downloading the file and hashing it (3.14.8: 12601679 bytes, 3.13.16: 11439094 bytes).
 * Adding a version is a reviewed CDAS code change.
 */
export interface PythonWindowsBuild {
  minor: "3.13" | "3.14";
  /** Exact interpreter version; equals the PYTHON_IMAGES entry of the same minor. */
  python: string;
  url: string;
  algorithm: "sha256";
  digest: string;
}

export const PYTHON_WINDOWS_BUILDS: readonly PythonWindowsBuild[] = [
  {
    minor: "3.13", python: "3.13.16", algorithm: "sha256",
    url: "https://www.python.org/ftp/python/3.13.16/python-3.13.16-embed-amd64.zip",
    digest: "97dae5274cc54867065e8d5a3226e48c35017ed332a0fdb0e27d5b5821961297",
  },
  {
    minor: "3.14", python: "3.14.8", algorithm: "sha256",
    url: "https://www.python.org/ftp/python/3.14.8/python-3.14.8-embed-amd64.zip",
    digest: "a93abe456ab01bd96d7a085b3cdb6566b3063f4241360d114142fbdb07f0a310",
  },
];

/** Where the Dockerfile unpacks the interpreter inside the Windows image. */
export const PYTHON_WINDOWS_DIR = "C:/opt/python";
export const PYTHON_WINDOWS_EXE = `${PYTHON_WINDOWS_DIR}/python.exe`;

/** The Windows build for the exact Python version a unit resolved to (a Linux pin), or undefined when it has none. */
export const pythonWindowsBuildFor = (version: string | null | undefined): PythonWindowsBuild | undefined =>
  version ? PYTHON_WINDOWS_BUILDS.find((b) => b.python === version) : undefined;

function versionParts(value: string): number[] | null {
  if (!/^\d+(?:\.\d+){1,2}$/.test(value)) return null;
  return value.split(".").map(Number);
}

/** Use an exact Windows runtime when present; otherwise return the closest shipped runtime (ties choose the newer version). */
export function closestPythonWindowsBuild(version: string | null | undefined): { build: PythonWindowsBuild; substituted: boolean } | undefined {
  if (!version) return undefined;
  const exact = pythonWindowsBuildFor(version);
  if (exact) return { build: exact, substituted: false };
  const wanted = versionParts(version);
  if (!wanted) return undefined;
  const distance = (candidate: PythonWindowsBuild): number => {
    const got = versionParts(candidate.python)!;
    return Math.abs((got[0] ?? 0) - (wanted[0] ?? 0)) * 1_000_000
      + Math.abs((got[1] ?? 0) - (wanted[1] ?? 0)) * 1_000
      + Math.abs((got[2] ?? 0) - (wanted[2] ?? 0));
  };
  const build = [...PYTHON_WINDOWS_BUILDS].sort((a, b) => distance(a) - distance(b)
    || (versionParts(b.python)![2] ?? 0) - (versionParts(a.python)![2] ?? 0))[0];
  return build ? { build, substituted: true } : undefined;
}

/** Every Windows build must keep the same exact version as its Linux entry; the planner relies on it. */
export const pythonWindowsMatchesLinux = (): boolean =>
  PYTHON_WINDOWS_BUILDS.every((b) => PYTHON_IMAGES.some((p) => p.minor === b.minor && p.python === b.python));
