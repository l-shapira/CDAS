import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, join } from "node:path";

// Check first, fetch only if something is missing. A restore that already happened (by this script earlier, or by whoever prepared this
// machine, for example the offline restore CDAS does inside its sandbox) leaves obj/project.assets.json. If that file is newer than the
// project and lock files, lists exactly the packages packages.lock.json pins, and every one of those packages is on disk in a package
// folder the file names, the build runs with --no-restore: no NuGet source is contacted and nothing is downloaded.
export const restoreStatus = (proj, intermediate = join(proj, "obj")) => {
  const assetsPath = join(intermediate, "project.assets.json");
  const lockPath = join(proj, "packages.lock.json");
  const csprojPath = join(proj, "CdasRoslyn.csproj");
  if (!existsSync(assetsPath)) return { complete: false, why: "project.assets.json does not exist in the configured intermediate directory (no restore has been done here)" };
  if (!existsSync(lockPath)) return { complete: false, why: "packages.lock.json does not exist, so the pinned package set cannot be checked" };
  const assetsTime = statSync(assetsPath).mtimeMs;
  if (existsSync(csprojPath) && statSync(csprojPath).mtimeMs > assetsTime) return { complete: false, why: "CdasRoslyn.csproj is newer than the last restore" };
  if (statSync(lockPath).mtimeMs > assetsTime) return { complete: false, why: "packages.lock.json is newer than the last restore" };
  let assets;
  let lock;
  try {
    assets = JSON.parse(readFileSync(assetsPath, "utf8"));
    lock = JSON.parse(readFileSync(lockPath, "utf8"));
  } catch (e) {
    return { complete: false, why: `a restore file could not be read (${e instanceof Error ? e.message : String(e)})` };
  }
  const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
  if (!isObj(assets) || !isObj(assets.libraries) || !isObj(assets.packageFolders)) return { complete: false, why: "obj/project.assets.json is not in the expected format" };
  if (!isObj(lock) || !isObj(lock.dependencies)) return { complete: false, why: "packages.lock.json is not in the expected format" };
  const folders = Object.keys(assets.packageFolders).filter((f) => isAbsolute(f));
  const onDisk = new Map(); // "name/version" (lower case) -> true when the package folder exists
  for (const [key, lib] of Object.entries(assets.libraries)) {
    if (!isObj(lib) || lib.type !== "package" || typeof lib.path !== "string") continue;
    onDisk.set(key.toLowerCase(), folders.some((f) => { try { return statSync(join(f, lib.path)).isDirectory(); } catch { return false; } }));
  }
  const missing = [];
  let pinned = 0;
  for (const packages of Object.values(lock.dependencies)) {
    if (!isObj(packages)) return { complete: false, why: "packages.lock.json has an unexpected dependency list" };
    for (const [name, info] of Object.entries(packages)) {
      if (!isObj(info) || typeof info.resolved !== "string") continue;
      pinned += 1;
      const id = `${name}/${info.resolved}`;
      if (onDisk.get(id.toLowerCase()) !== true) missing.push(id);
    }
  }
  if (pinned === 0) return { complete: false, why: "packages.lock.json pins no packages" };
  if (missing.length > 0) return { complete: false, why: `${missing.length} pinned package(s) are not on disk: ${missing.slice(0, 5).join(", ")}${missing.length > 5 ? ", ..." : ""}` };
  return { complete: true, pinned };
};
