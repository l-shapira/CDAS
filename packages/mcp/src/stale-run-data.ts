import { existsSync, lstatSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { basename, isAbsolute, join, resolve } from "node:path";
import { dockerExec, type DockerCli } from "@cdas/runner";
import { logEvent } from "./run-log.js";

const MARKER = ".cdas-owner.json";
const MAX_DIRECTORIES = 500;
const MAX_CONTAINERS = 2000;
interface OwnerRecord { schema: "cdas.db_run_owner.v1"; run_id: string; owner_pid: number; created_at: string; recipe_hash: string; }
interface OwnedDirectory { owner: OwnerRecord; dev: number; ino: number; }
const isAlive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch (error) { return (error as NodeJS.ErrnoException).code === "EPERM"; } };

function ownedDirectory(path: string): OwnedDirectory | null {
  try {
    const st = lstatSync(path);
    if (!st.isDirectory() || st.isSymbolicLink()) return null;
    const markerPath = join(path, MARKER);
    const markerStat = lstatSync(markerPath);
    if (!markerStat.isFile() || markerStat.isSymbolicLink() || markerStat.size > 4096) return null;
    const value: unknown = JSON.parse(readFileSync(markerPath, "utf8"));
    if (typeof value !== "object" || value === null) return null;
    const o = value as Partial<OwnerRecord>;
    if (o.schema !== "cdas.db_run_owner.v1" || typeof o.run_id !== "string" || !/^[0-9a-f-]{16,64}$/i.test(o.run_id) || !Number.isSafeInteger(o.owner_pid) || (o.owner_pid ?? 0) < 1 || typeof o.recipe_hash !== "string" || !/^[0-9a-f]{64}$/i.test(o.recipe_hash)) return null;
    const name = /^db-data-([0-9a-f]{16})-([0-9a-f-]{16,64})$/i.exec(basename(path));
    if (!name || !o.recipe_hash.toLowerCase().startsWith(name[1]!.toLowerCase()) || o.run_id.toLowerCase() !== name[2]!.toLowerCase() || typeof o.created_at !== "string" || !Number.isFinite(Date.parse(o.created_at))) return null;
    return { owner: o as OwnerRecord, dev: st.dev, ino: st.ino };
  } catch { return null; }
}

/** Reclaims only marked CDAS DB run directories whose owner is dead and which Docker confirms are not mounted. */
export async function cleanupStaleDatabaseDirectories(root: string, cli: DockerCli, alive = isAlive, execute: typeof dockerExec = dockerExec): Promise<string[]> {
  const removed: string[] = [];
  if (!isAbsolute(root)) { logEvent("db_run_data.recovery", { status: "not_run", reason: "scratch parent is not absolute" }, "WARN"); return removed; }
  let entries: string[];
  try {
    const st = lstatSync(root);
    if (!st.isDirectory() || st.isSymbolicLink()) return removed;
    entries = readdirSync(root).filter((name) => /^db-data-[0-9a-f]{16}-[0-9a-f-]{16,64}$/i.test(name)).slice(0, MAX_DIRECTORIES);
  } catch { return removed; }
  const candidates = entries.map((name) => ({ path: join(root, name), identity: ownedDirectory(join(root, name)) })).filter((x): x is { path: string; identity: OwnedDirectory } => x.identity !== null && !alive(x.identity.owner.owner_pid));
  if (candidates.length === 0) return removed;

  const listed = await execute(cli, ["ps", "-a", "-q", "--filter", "label=cdas.run=db-companion"], 30_000);
  if (!listed.ok) {
    logEvent("db_run_data.recovery", { status: "CLEANUP_UNVERIFIED", reason: "Docker could not enumerate dependent database containers", candidates: candidates.length }, "ERROR");
    return removed;
  }
  const rawIds = listed.stdout.split(/\s+/).filter(Boolean);
  const validIds = rawIds.filter((id) => /^[0-9a-f]{12,64}$/i.test(id));
  if (rawIds.length !== validIds.length || validIds.length > MAX_CONTAINERS) {
    logEvent("db_run_data.recovery", { status: "CLEANUP_UNVERIFIED", reason: "Docker container listing was malformed or exceeded the inspection limit", listed: rawIds.length, inspection_limit: MAX_CONTAINERS }, "ERROR");
    return removed;
  }
  const ids = validIds;
  const mountSources: string[] = [];
  for (const id of ids) {
    const inspected = await execute(cli, ["inspect", "--format", "{{json .Mounts}}", id], 20_000);
    if (!inspected.ok) {
      logEvent("db_run_data.recovery", { status: "CLEANUP_UNVERIFIED", container_id: id, reason: "Docker could not verify container bind mounts" }, "ERROR");
      return removed;
    }
    try {
      const mounts: unknown = JSON.parse(inspected.stdout);
      if (Array.isArray(mounts)) for (const mount of mounts) {
        if (typeof mount === "object" && mount !== null && (mount as { Type?: unknown }).Type === "bind" && typeof (mount as { Source?: unknown }).Source === "string") mountSources.push(resolve((mount as { Source: string }).Source));
      }
    } catch { logEvent("db_run_data.recovery", { status: "CLEANUP_UNVERIFIED", container_id: id, reason: "Docker returned invalid mount metadata" }, "ERROR"); return removed; }
  }
  for (const candidate of candidates) {
    const current = ownedDirectory(candidate.path);
    if (current === null || current.dev !== candidate.identity.dev || current.ino !== candidate.identity.ino || current.owner.run_id !== candidate.identity.owner.run_id || current.owner.recipe_hash !== candidate.identity.owner.recipe_hash) {
      logEvent("db_run_data.recovery", { status: "CLEANUP_UNVERIFIED", path: candidate.path, run_id: candidate.identity.owner.run_id, reason: "directory identity or owner marker changed during recovery; preserved" }, "ERROR");
      continue;
    }
    if (mountSources.some((source) => source === resolve(candidate.path))) {
      logEvent("db_run_data.recovery", { status: "preserved", path: candidate.path, run_id: candidate.identity.owner.run_id, reason: "a Docker container still references this directory" }, "INFO");
      continue;
    }
    try {
      rmSync(candidate.path, { recursive: true, force: true });
      if (existsSync(candidate.path)) throw new Error("directory remains after removal");
      removed.push(candidate.path);
      logEvent("db_run_data.recovery", { status: "removed", path: candidate.path, run_id: candidate.identity.owner.run_id, owner_pid: candidate.identity.owner.owner_pid, reason: "owner process is inactive and Docker reports no dependent bind mount" });
    } catch (error) { logEvent("db_run_data.recovery", { status: "CLEANUP_UNVERIFIED", path: candidate.path, run_id: candidate.identity.owner.run_id, error: error instanceof Error ? error.message : String(error) }, "ERROR"); }
  }
  return removed;
}

