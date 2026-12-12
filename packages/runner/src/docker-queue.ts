import { closeSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { defaultLogger, systemClockNowMs, systemClock } from "@cdas/core";
import { AsyncLocalStorage } from "node:async_hooks";

const MAX_DOCKER_ACTION_WAIT_MS = 6 * 60 * 60_000;

export class DockerActionUnverified extends Error {}
export type DockerIdleVerifier = () => Promise<boolean>;

/** One lease per configured CDAS temp root, independent of checkout and Docker context.
 * A crashed owner is deliberately NOT replaced: its daemon-side build may still be running.
 * Verify Docker is idle before manually removing a stale lease.
 */
export class DockerActionGate {
  private blocked = false;
  private recovery: Promise<boolean> | null = null;

  constructor(private readonly path: string) {}

  async run<T>(action: () => Promise<T>, signal?: AbortSignal, verifyIdle?: DockerIdleVerifier, deadlineMs = systemClockNowMs() + MAX_DOCKER_ACTION_WAIT_MS): Promise<T> {
    mkdirSync(dirname(this.path), { recursive: true });
    let fd: number;
    let waiting = false;
    const started = systemClockNowMs();
    for (;;) {
      if (this.blocked) {
        if (!verifyIdle || !await this.recoverIfIdle(verifyIdle)) throw new DockerActionUnverified("Docker cleanup is unverified; daemon-idle verification failed and the retained lease remains held");
        continue;
      }
      signal?.throwIfAborted();
      const remainingMs = deadlineMs - systemClockNowMs();
      if (remainingMs <= 0) throw Object.assign(new Error("CDAS run time budget expired while waiting for the Docker action lease; no new Docker action was started."), { code: "RUN_BUDGET_EXHAUSTED" });
      try { fd = openSync(this.path, "wx", 0o600); break; }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        if (!waiting) {
          waiting = true;
          defaultLogger.event("docker.queue.wait", { lock: this.path });
        }
        let owner: number | undefined;
        try { owner = JSON.parse(readFileSync(this.path, "utf8")).pid; } catch { /* owner may still be writing */ }
        if (typeof owner === "number" && Number.isSafeInteger(owner) && owner > 0) {
          try { process.kill(owner, 0); }
          catch (e) {
            if ((e as NodeJS.ErrnoException).code === "ESRCH") {
              const snapshot = (() => { try { return readFileSync(this.path, "utf8"); } catch { return null; } })();
              let idle = false;
              try { idle = !!verifyIdle && await verifyIdle(); } catch { idle = false; }
              let recovered = false;
              if (idle && snapshot !== null) {
                try {
                  if (readFileSync(this.path, "utf8") === snapshot && JSON.parse(snapshot).pid === owner) {
                    unlinkSync(this.path);
                    recovered = true;
                    defaultLogger.event("docker.queue.recovered", { lock: this.path, owner_pid: owner, verification: "daemon-idle" }, "WARN");
                  }
                } catch { recovered = false; }
              }
              if (recovered) continue;
              throw new Error(`Docker action owner ${owner} exited. CDAS could not verify the Docker daemon idle, so it retained ${this.path} and started no new Docker action.`);
            }
          }
        }
        const left = deadlineMs - systemClockNowMs();
        if (left <= 0) throw Object.assign(new Error("CDAS run time budget expired while waiting for the Docker action lease; no new Docker action was started."), { code: "RUN_BUDGET_EXHAUSTED" });
        await delay(Math.min(250, left), undefined, signal ? { signal } : undefined);
      }
    }
    let release = true;
    try {
      writeFileSync(fd, JSON.stringify({ pid: process.pid, started: systemClock.nowIso() }));
      signal?.throwIfAborted();
      defaultLogger.event("docker.queue.acquired", { waited_ms: systemClockNowMs() - started });
      return await action();
    } catch (error) {
      if (error instanceof DockerActionUnverified) {
        release = false;
        this.blocked = true;
      }
      throw error;
    } finally {
      closeSync(fd);
      if (release) unlinkSync(this.path);
      defaultLogger.event(release ? "docker.queue.released" : "docker.queue.blocked", { lock: this.path });
    }
  }

  private async recoverIfIdle(verifyIdle: DockerIdleVerifier): Promise<boolean> {
    if (this.recovery) return this.recovery;
    this.recovery = (async () => {
      let idle = false;
      try { idle = await verifyIdle(); } catch { idle = false; }
      if (!idle) return false;
      try {
        const owner = JSON.parse(readFileSync(this.path, "utf8")) as { pid?: unknown };
        if (owner.pid !== process.pid) return false;
        unlinkSync(this.path);
      } catch { return false; }
      this.blocked = false;
      defaultLogger.event("docker.queue.recovered", { lock: this.path, verification: "daemon-idle" }, "WARN");
      return true;
    })();
    try { return await this.recovery; } finally { this.recovery = null; }
  }
}

const actionRoot = new AsyncLocalStorage<string>();
const gates = new Map<string, DockerActionGate>();

/** Bind Docker lease files to the temp directory selected for this MCP request. */
export function withDockerActionRoot<T>(tempRoot: string, action: () => T): T {
  if (!isAbsolute(tempRoot) || tempRoot.includes("\0")) throw new TypeError("Docker action temp root must be an absolute path without NUL bytes");
  return actionRoot.run(resolve(tempRoot), action);
}

function currentGate(): DockerActionGate {
  const root = actionRoot.getStore() ?? (process.env.CDAS_TEMP_DIR || process.env.TEMP || tmpdir());
  if (!isAbsolute(root) || root.includes("\0")) throw new TypeError("Docker action temp root must be an absolute path without NUL bytes");
  const path = join(resolve(root), "locks", "docker-action.lock");
  let gate = gates.get(path);
  if (!gate) { gate = new DockerActionGate(path); gates.set(path, gate); }
  return gate;
}

// Timeout cleanup runs after the original CLI closes, while retaining its global
// lease. Its Docker commands are serialized locally so cleanup cannot deadlock.
const cleanup = new AsyncLocalStorage<{ tail: Promise<unknown> }>();
export function withDockerCleanup<T>(action: () => Promise<T>): Promise<T> {
  return cleanup.run({ tail: Promise.resolve() }, action);
}

// Co-scheduled companion containers (e.g. OWASP ZAP/Nuclei running in a target
// container's network namespace via whileRunning) share the target's held lease
// so they can start and finish concurrently without deadlocking on docker-action.lock.
const companionLease = new AsyncLocalStorage<boolean>();
export function withCompanionDockerLease<T>(action: () => Promise<T>): Promise<T> {
  return companionLease.run(true, action);
}

export function withDockerAction<T>(action: () => Promise<T>, signal?: AbortSignal, verifyIdle?: DockerIdleVerifier, deadlineMs?: number): Promise<T> {
  const context = cleanup.getStore();
  if (context) {
    const result = context.tail.then(() => { signal?.throwIfAborted(); return action(); });
    context.tail = result.catch(() => undefined);
    return result;
  }
  if (companionLease.getStore()) {
    signal?.throwIfAborted();
    return action();
  }
  return currentGate().run(action, signal, verifyIdle, deadlineMs);
}
