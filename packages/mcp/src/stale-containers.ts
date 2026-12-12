import { dockerExec, type DockerCli } from "@cdas/runner";
import { errorText } from "@cdas/core";
import { logEvent } from "./run-log.js";

/**
 * Start-up sweep for CDAS-labeled containers left by interrupted processes. Name prefix alone is not ownership proof:
 * only containers bearing a recognized `cdas.run` label are candidates. Live owner pids are always preserved.
 */
export interface ContainerRow { id: string; name: string; state: string; runLabel?: string; ownerPid?: string }

const PID_NAMED = /^cdas-(?:db-)?companion-(\d{1,10})-[0-9a-z]+(?:-.+)?$/;
const PID_PREFIXED = /^cdas-(\d{1,10})-/;
const MAX_ROWS = 2000;
const OWNED_RUN_LABELS = new Set(["sandbox", "build", "test", "db-companion", "companion", "fetch-phase", "scanner-db-update", "windows-sandbox"]);

export function parseContainerList(stdout: string): ContainerRow[] {
  const rows: ContainerRow[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    if (rows.length >= MAX_ROWS) break;
    const [id, name, state, runLabel, ownerPid] = line.trim().split("\t");
    if (typeof id !== "string" || !/^[0-9a-f]{12,64}$/i.test(id) || typeof name !== "string" || typeof state !== "string" || !/^cdas-[A-Za-z0-9_.-]{1,200}$/.test(name)) continue;
    rows.push({ id: id.toLowerCase(), name, state: state.toLowerCase(), ...(runLabel && runLabel !== "-" ? { runLabel } : {}), ...(ownerPid && ownerPid !== "-" ? { ownerPid } : {}) });
  }
  return rows;
}

/** Pure decision: which of these containers are stale. `alive` tells whether a process id is still running. */
export function selectStaleContainers(rows: readonly ContainerRow[], alive: (pid: number) => boolean): { id: string; name: string; why: string }[] {
  const out: { id: string; name: string; why: string }[] = [];
  for (const r of rows) {
    const namedOwner = PID_NAMED.exec(r.name) ?? PID_PREFIXED.exec(r.name);
    const managed = (r.runLabel !== undefined && OWNED_RUN_LABELS.has(r.runLabel)) || (r.runLabel !== undefined && namedOwner !== null);
    if (!managed) continue;
    const ownerValue = r.ownerPid ?? namedOwner?.[1];
    if (ownerValue !== undefined) {
      const pid = Number(ownerValue);
      if (!Number.isSafeInteger(pid) || pid <= 0) continue;
      if (!alive(pid)) out.push({ id: r.id, name: r.name, why: `its owning process ${pid} is not running (state ${r.state})` });
      continue;
    }
    if (r.state === "exited" || r.state === "dead") out.push({ id: r.id, name: r.name, why: `it has already ${r.state}` });
  }
  return out;
}

const processAlive = (pid: number): boolean => {
  try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === "EPERM"; }
};

/** Runs the sweep. Never throws: a failure is logged and CDAS carries on. Returns the names removed. */
export async function sweepStaleContainers(cli: DockerCli, alive: (pid: number) => boolean = processAlive, execute: typeof dockerExec = dockerExec): Promise<string[]> {
  const removed: string[] = [];
  try {
    const list = await execute(cli, ["ps", "-a", "--filter", "label=cdas.run", "--filter", "name=^cdas-", "--format", "{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Label \"cdas.run\"}}\t{{.Label \"cdas.owner_pid\"}}"], 30_000);
    if (!list.ok) { logEvent("containers.sweep", { status: "not_run", reason: `docker ps failed: ${list.stderr.slice(0, 300) || (list.timedOut ? "timed out" : "no output")}` }, "INFO"); return removed; }
    const stale = selectStaleContainers(parseContainerList(list.stdout), alive);
    for (const s of stale) {
      // Remove by the immutable ID captured in the same listing. If the name is reused after selection,
      // cleanup must never remove the replacement container.
      const rm = await execute(cli, ["rm", "-f", s.id], 60_000);
      if (rm.ok) { removed.push(s.name); logEvent("containers.sweep", { status: "removed", container: s.name, container_id: s.id, reason: s.why }); }
      else logEvent("containers.sweep", { status: "remove_failed", container: s.name, container_id: s.id, reason: rm.stderr.slice(0, 300) }, "WARN");
    }
    logEvent("containers.sweep", { status: "done", checked: parseContainerList(list.stdout).length, removed: removed.length });
  } catch (e) {
    logEvent("containers.sweep", { status: "error", reason: errorText(e) }, "WARN");
  }
  return removed;
}

/** A server begins accepting work only after startup cleanup has finished. */
export async function afterStaleContainerSweep<T>(cli: DockerCli, start: () => Promise<T>, alive: (pid: number) => boolean = processAlive, execute: typeof dockerExec = dockerExec): Promise<T> {
  await sweepStaleContainers(cli, alive, execute);
  return start();
}
