import { checkedSpawnSync, logSwallowed } from "@cdas/core";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

/**
 * Process-tree cleanup with verification (hardening, 2026-10-09). Killing only the immediate child is not cleanup.
 *
 * Windows: snapshot every process (pid, parent pid, creation time) via CIM, collect the root's descendants by
 * parent pid (Windows keeps a dead parent's pid on orphans), `taskkill /T /F` the root, terminate each descendant
 * by pid, then poll until none is alive. POSIX: the child leads its own process group; the group is killed and
 * polled until empty.
 *
 * Known escapes this cannot see (so it is NOT containment of untrusted code, see runSensor): descendants of an
 * intermediate process that already exited (their parent pid is no longer in the snapshot), processes started
 * through WMI / services / the task scheduler / COM servers, and POSIX `setsid`. Only the Stage 8 sandbox closes those.
 */

export interface Containment {
  method: "win32-tree" | "posix-group";
  trigger: "EXIT" | "TIMEOUT" | "OUTPUT_LIMIT";
  /** Processes other than the root that were found and terminated. */
  descendants: number;
  /** Processes still alive after termination (0 when verified). */
  survivors: number;
  /** True only if the process listing succeeded and nothing survived. */
  verified: boolean;
  detail: string;
}

interface Proc { pid: number; ppid: number; created: bigint }

/**
 * The root's lifetime as Windows FILETIMEs (100 ns since 1601, UTC): `from` is taken before spawn, `to` when the exit
 * was observed (null while the root is alive). A direct child of the root must be created inside it; a process outside
 * it only carries the root's pid because Windows reused that pid (the parent pid of an orphan is never cleared).
 */
export interface Lifetime { from: bigint; to: bigint | null }
export const fileTimeOf = (ms: number): bigint => (BigInt(Math.floor(ms)) + 11644473600000n) * 10000n;

const SYSTEMROOT = process.env.SystemRoot ?? process.env.SYSTEMROOT ?? "C:\\Windows";
const POWERSHELL = join(SYSTEMROOT, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
const TASKKILL = join(SYSTEMROOT, "System32", "taskkill.exe");
const LIST = "Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId) $($_.ParentProcessId) $(if ($_.CreationDate) { $_.CreationDate.ToFileTimeUtc() } else { 0 })\" }";

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Linux only: a process that was killed but not yet reaped (state Z) still answers kill(pid, 0) but can no longer run code. */
function isZombie(pid: number): boolean {
  if (process.platform !== "linux") return false;
  try {
    const statText = readFileSync(`/proc/${pid}/stat`, "utf8");
    const lastParenIndex = statText.lastIndexOf(")");
    if (lastParenIndex === -1) return false;
    // The state token is the first whitespace-delimited field after the closing parenthesis (the name before it may contain spaces).
    const stateToken = statText.slice(lastParenIndex + 2).split(" ")[0];
    return stateToken === "Z";
  } catch (e) {
    // If the process vanished while reading, it is gone (not a zombie).
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return false;
    logSwallowed("containment.is_zombie_failed", e, { pid }, "INFO");
    return false;
  }
}

export function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return !isZombie(pid);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "EPERM") return true; // a process we may not signal still exists
    if (code !== "ESRCH") logSwallowed("containment.is_alive_failed", e, { pid }, "INFO");
    return false;
  }
}

function listWin32(): Proc[] {
  const result = checkedSpawnSync("containment.list_processes", "listing Windows processes for containment verification", POWERSHELL, ["-NoProfile", "-NonInteractive", "-Command", LIST],
    { windowsHide: true, timeout: 30_000, stdio: ["ignore", "pipe", "pipe"] });
  if (!result.ok) throw new Error(result.explanation || "Windows process listing failed");
  const out = result.stdout;
  const procs: Proc[] = [];
  for (const line of out.split(/\r?\n/)) {
    const m = /^(\d+) (\d+) (\d+)$/.exec(line.trim());
    if (m) procs.push({ pid: Number(m[1]), ppid: Number(m[2]), created: BigInt(m[3]!) });
  }
  if (procs.length === 0) throw new Error("process listing returned no processes");
  return procs;
}

/**
 * Descendants of `root` by parent pid. If the root has exited and its pid was reused, children created after
 * the impostor belong to the impostor and are excluded (never kill unrelated processes).
 */
export function descendantsOf(root: number, rootAlive: boolean, procs: readonly Proc[], life?: Lifetime, outside?: Proc[]): number[] {
  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const impostor = rootAlive ? undefined : byPid.get(root);
  const found = new Set<number>();
  const notOurs = (p: Proc): boolean => life !== undefined && (p.created < life.from || (life.to !== null && p.created > life.to));
  const queue = [root];
  while (queue.length) {
    const parent = queue.shift()!;
    for (const p of procs) {
      if (p.ppid !== parent || p.pid === root || found.has(p.pid)) continue;
      if (parent === root && impostor !== undefined && p.created >= impostor.created) continue;
      if (parent === root && notOurs(p)) { outside?.push(p); continue; } // the root's pid was reused: not ours
      const parentProc = parent === root ? undefined : byPid.get(parent);
      if (parentProc !== undefined && p.created < parentProc.created) continue; // parent pid reused after p was created
      found.add(p.pid);
      queue.push(p.pid);
    }
  }
  return [...found].sort((a, b) => a - b);
}

function waitGone(pids: readonly number[], ms = 5000): number[] {
  let alive = pids.filter(isAlive);
  for (let waited = 0; alive.length && waited < ms; waited += 100) {
    sleepSync(100);
    alive = alive.filter(isAlive);
  }
  return alive;
}

/** Terminate `root` and every descendant it can see; verify. Never throws. */
export function killTree(root: number, rootAlive: boolean, trigger: Containment["trigger"], life?: Lifetime): Containment {
  if (process.platform !== "win32") return killGroup(root, trigger);
  let procs: Proc[];
  try {
    procs = listWin32();
  } catch (e) {
    try { process.kill(root, "SIGKILL"); } catch (e) { logSwallowed("containment.kill_tree_failed", e); /* already gone */ }
    return { method: "win32-tree", trigger, descendants: 0, survivors: 0, verified: false, detail: `process listing failed: ${(e as Error).message.split(/\r?\n/)[0]}` };
  }
  const outside: Proc[] = [];
  const desc = descendantsOf(root, rootAlive, procs, life, outside);
  // Never silent: processes that carry the root's pid as parent but were created outside its lifetime are named, not killed.
  const ignored = outside.length === 0 ? "" : `; ignored ${outside.length} process(es) with parent pid ${root} created outside the root's lifetime (pid reuse): ${
    outside.map((p) => `pid ${p.pid} created ${p.created}`).join(", ")} [lifetime ${life!.from}..${life!.to ?? "alive"}]`;
  if (!rootAlive && desc.length === 0) return { method: "win32-tree", trigger, descendants: 0, survivors: 0, verified: true, detail: `no descendants${ignored}` };
  if (rootAlive) {
    try {
      const result = checkedSpawnSync("containment.kill_tree", `terminating Windows process tree rooted at ${root}`, TASKKILL, ["/T", "/F", "/PID", String(root)], { windowsHide: true, timeout: 30_000, stdio: "ignore" });
      if (!result.ok) throw new Error(result.explanation || "Windows process tree termination failed");
    } catch (e) { logSwallowed("containment.kill_tree_failed_2", e); /* tree may be partially gone already; every pid is killed and verified below */ }
  }
  for (const pid of [...(rootAlive ? [root] : []), ...desc]) {
    try { process.kill(pid, "SIGKILL"); } catch (e) { logSwallowed("containment.kill_tree_failed_3", e); /* already gone */ }
  }
  const survivors = waitGone([...(rootAlive ? [root] : []), ...desc]);
  return {
    method: "win32-tree", trigger, descendants: desc.length, survivors: survivors.length, verified: survivors.length === 0,
    detail: `${survivors.length ? `${survivors.length} process(es) survived termination` : `${desc.length} descendant(s) terminated`} (pids ${desc.join(", ")})${ignored}`,
  };
}

/** Linux only: true if some member of the process group is not a zombie. If /proc cannot be scanned, answers true (never claim a clean group without evidence). */
function hasLiveGroupMember(pgid: number): boolean {
  try {
    for (const p of readdirSync("/proc").filter((name) => /^[0-9]+$/.test(name))) {
      try {
        const statText = readFileSync(`/proc/${p}/stat`, "utf8");
        const lastParen = statText.lastIndexOf(")");
        if (lastParen === -1) continue;
        // After the closing parenthesis: state, parent pid, process group (fields 3, 4, 5 of /proc/<pid>/stat).
        const fields = statText.slice(lastParen + 2).split(" ");
        if (Number.parseInt(fields[2] ?? "0", 10) === pgid && fields[0] !== "Z") return true;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") logSwallowed("containment.group_member_read_failed", e, { pid: p }, "INFO");
        // the process vanished mid-scan: not a survivor
      }
    }
    return false;
  } catch (e) {
    logSwallowed("containment.group_scan_failed", e, { pgid }, "WARN");
    return true;
  }
}

function groupAlive(pgid: number): boolean {
  try {
    process.kill(-pgid, 0);
    return process.platform === "linux" ? hasLiveGroupMember(pgid) : true;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "EPERM") return true;
    if (code !== "ESRCH") logSwallowed("containment.group_alive_failed", e, { pgid }, "INFO");
    return false;
  }
}

function killGroup(pgid: number, trigger: Containment["trigger"]): Containment {
  const had = groupAlive(pgid);
  if (!had) return { method: "posix-group", trigger, descendants: 0, survivors: 0, verified: true, detail: "process group empty" };
  try { process.kill(-pgid, "SIGKILL"); } catch (e) { logSwallowed("containment.kill_group_failed", e); /* raced to exit */ }
  let alive = groupAlive(pgid);
  for (let waited = 0; alive && waited < 5000; waited += 100) {
    sleepSync(100);
    alive = groupAlive(pgid);
  }
  // On EXIT the leader is gone, so any member is a leftover descendant; on a kill the count is not observable.
  return {
    method: "posix-group", trigger, descendants: trigger === "EXIT" ? 1 : 0, survivors: alive ? 1 : 0, verified: !alive,
    detail: alive ? "process group survived SIGKILL" : trigger === "EXIT" ? "process group still had members after exit; killed" : "process group killed",
  };
}
