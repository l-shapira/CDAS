import { createHash, randomUUID } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { isAllowedD6RegistryUrl } from "./env-d6-lock.js";
import { computeNugetContentHashHex } from "./env-nuget-lock.js";
import type { RecipePackageArtifact } from "./env-recipe.js";
import { fetchWithRetry, guardedCopyFile, guardedMkdir, guardedRename, guardedWriteFile, logSwallowed } from "@cdas/core";

/**
 * NuGet packages for a Windows-targeted project. The Windows environment image holds only the SDK, so the locked packages are fetched on
 * the host (api.nuget.org only, no redirects, each file checked against the lock's SHA-512) and copied into an offline feed that the
 * container restores from with no network. This mirrors what the Linux path does with stageOfflineNugetPackages.
 */

export interface NugetFetchResponse { ok: boolean; status: number; arrayBuffer(): Promise<ArrayBuffer> }
export type NugetFetcher = (url: string) => Promise<NugetFetchResponse>;
export interface WindowsNugetFetchResult { status: "FETCHED" | "FETCH_FAILED"; fetched: number; reused: number; reasons: string[]; /** Bytes actually downloaded this time (reused packages are not counted). */ bytes?: number }

export const WINDOWS_NUGET_MAX_BYTES = 512 * 1024 * 1024;
const cachePath = (cacheDir: string, sha512: string): string => join(cacheDir, "packages", "nuget", `${sha512}.nupkg`);
const matches = (bytes: Uint8Array, sha512: string): boolean =>
  createHash("sha512").update(bytes).digest("hex") === sha512 || computeNugetContentHashHex(bytes) === sha512;

export async function fetchWindowsNugetPackages(
  packages: readonly RecipePackageArtifact[],
  cacheDir: string,
  fetcher: NugetFetcher = (url) => fetchWithRetry("env_windows_nuget.fetch", url, { redirect: "error" }, { timeoutMs: 300_000 }),
): Promise<WindowsNugetFetchResult> {
  const fail = (reason: string, fetched: number, reused: number): WindowsNugetFetchResult => ({ status: "FETCH_FAILED", fetched, reused, reasons: [reason] });
  if (!isAbsolute(cacheDir)) return fail("the NuGet cache folder must be an absolute path", 0, 0);
  let fetched = 0, reused = 0, downloaded = 0;
  const seen = new Set<string>();
  for (const pkg of packages) {
    if (seen.has(pkg.sha512)) continue;
    seen.add(pkg.sha512);
    const id = `${pkg.name} ${pkg.version}`;
    if (!/^[0-9a-f]{128}$/.test(pkg.sha512)) return fail(`${id} has no valid SHA-512 in the lock file`, fetched, reused);
    const dest = cachePath(cacheDir, pkg.sha512);
    try {
      const st = lstatSync(dest);
      if (st.isFile() && !st.isSymbolicLink() && matches(readFileSync(dest), pkg.sha512)) { reused += 1; continue; }
    } catch (e) { logSwallowed("env_windows_nuget.fail_failed", e, {}, "INFO"); /* not cached yet */ }
    if (!isAllowedD6RegistryUrl("dotnet", pkg.url)) return fail(`${id} points outside api.nuget.org, so it was not downloaded`, fetched, reused);
    // CORRECTION: a download that is empty, oversize or fails its hash is most often cut short, so it is downloaded once more
    // before the package is rejected. A package that fails twice is a real mismatch and is discarded.
    let bytes: Uint8Array | null = null;
    let problem = "";
    for (let attempt = 0; attempt < 2 && bytes === null; attempt++) {
      try {
        const res = await fetcher(pkg.url);
        if (!res.ok) return fail(`${id} could not be downloaded (HTTP ${res.status}). Check the package name and version in the lock file, or try again later.`, fetched, reused);
        const got = new Uint8Array(await res.arrayBuffer());
        if (got.byteLength === 0 || got.byteLength > WINDOWS_NUGET_MAX_BYTES) problem = `${id} has an unexpected size (${got.byteLength} bytes)`;
        else if (!matches(got, pkg.sha512)) problem = `${id} does not match the hash in the lock file, so it was discarded`;
        else { bytes = got; problem = ""; }
        if (bytes === null) logSwallowed("env_windows_nuget.download_bad", new Error(`${problem}${attempt === 0 ? "; downloading it once more" : ""}`), {}, attempt === 0 ? "WARN" : "ERROR");
      } catch (e) { logSwallowed("env_windows_nuget.fail_failed", e, {}, "ERROR"); return fail(`${id} could not be downloaded: ${(e as Error).message}`, fetched, reused); }
    }
    if (bytes === null) return fail(problem, fetched, reused);
    try {
      mkdirSync(dirname(dest), { recursive: true });
      const temp = `${dest}.${randomUUID()}.part`;
      guardedWriteFile("env_windows_nuget.write", temp, bytes, { flag: "wx" });
      guardedRename("env_windows_nuget.rename", temp, dest);
    } catch (e) { return fail(`${id} could not be saved to the cache: ${(e as Error).message}`, fetched, reused); }
    fetched += 1;
    downloaded += bytes.byteLength;
  }
  return { status: "FETCHED", fetched, reused, reasons: [], bytes: downloaded };
}

/** Copies the cached packages into `<workspace>/.nuget/feed`, the folder the container restores from (C:\work\.nuget\feed). Returns how many were staged. */
export function stageWindowsNugetFeed(workspaceDir: string, cacheDir: string, packages: readonly RecipePackageArtifact[]): number {
  const feed = join(workspaceDir, ".nuget", "feed");
  let staged = 0;
  for (const pkg of packages) {
    const src = cachePath(cacheDir, pkg.sha512);
    if (!existsSync(src)) continue;
    guardedMkdir("env_windows_nuget.feed_mkdir", feed);
    guardedCopyFile("env_windows_nuget.stage", src, join(feed, `${pkg.name.toLowerCase()}.${pkg.version.toLowerCase()}.nupkg`));
    staged += 1;
  }
  return staged;
}
