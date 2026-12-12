import { logSwallowed, type Clock } from "@cdas/core";
import { dockerExec, dockerStream, type DockerCli } from "./docker.js";
import { removeVerified } from "./sandbox.js";
import { resolve } from "node:path";
import { randomUUID } from "node:crypto";

/**
 * Stage 16c: throwaway DB companion. Same network-join model as `companion.ts` (ZAP/Nuclei): the DB container joins
 * the target's network namespace (`--network container:<target>`), so it reaches the target's loopback and nothing
 * else — the target's own network stays `none`. Unlike ZAP/Nuclei, the DB image is NOT a fixed digest from a
 * pre-approved table (user decision D-Q2, 2026-11-01): it tracks whichever version the repo names in its own code
 * (docker-compose tag, etc.), or the vendor's current `latest` tag when the repo names none. The resolved digest is
 * still recorded for this run's audit trail, even though it is not hardcoded in source.
 */

export interface DbEngineImage {
  /** Official Docker Hub repository name (e.g. "postgres", "mongo", "mcr.microsoft.com/mssql/server"). */
  officialImage: string;
  /** The version the repo itself names (a docker-compose tag), or null to use the vendor's current `latest`. */
  versionHint: string | null;
}

export interface ResolvedDbImage {
  /** The tag actually requested: the repo's own version, or "latest". */
  requestedRef: string;
  /** "repo-named" when `versionHint` was used, "vendor-latest" when it fell back. */
  resolution: "repo-named" | "vendor-latest";
  /** `repo@sha256:...` once pulled, for the run's audit record; null if the pull/inspect failed. */
  digestRef: string | null;
}

/** Resolves (and pulls) the DB image for this run. Pulling a public vendor image is a host-level Docker Desktop
 * operation on the control plane, not a connection made from inside the no-network target sandbox — the same
 * category of step `env-fetch.ts` already performs for language runtime base images. */
export async function resolveDbImage(cli: DockerCli, eng: DbEngineImage): Promise<ResolvedDbImage> {
  const tag = eng.versionHint ?? "latest";
  const requestedRef = `${eng.officialImage}:${tag}`;
  const resolution: ResolvedDbImage["resolution"] = eng.versionHint ? "repo-named" : "vendor-latest";
  let pull = await dockerExec(cli, ["pull", requestedRef], 300_000);
  if (!pull.ok && eng.versionHint) {
    // The repo's named tag could not be pulled (retired or mistyped tag): fall back to the vendor's latest and say so in the reference.
    const latest = `${eng.officialImage}:latest`;
    const second = await dockerExec(cli, ["pull", latest], 300_000);
    if (second.ok) {
      const insp = await dockerExec(cli, ["image", "inspect", "--format", "{{index .RepoDigests 0}}", latest], 20_000);
      return { requestedRef: latest, resolution: "vendor-latest", digestRef: insp.ok ? insp.stdout.trim() || null : null };
    }
    pull = second;
  }
  if (!pull.ok) return { requestedRef, resolution, digestRef: null };
  const inspect = await dockerExec(cli, ["image", "inspect", "--format", "{{index .RepoDigests 0}}", requestedRef], 20_000);
  return { requestedRef, resolution, digestRef: inspect.ok ? inspect.stdout.trim() || null : null };
}

export interface DbCompanionSpec {
  /** The resolved image to run (prefer `digestRef`; falls back to `requestedRef` if the digest lookup failed). */
  image: ResolvedDbImage;
  env: Readonly<Record<string, string>>;
  /** Writable tmpfs paths for the DB's own data directory and temp files; the root filesystem is read-only. */
  tmpfs: readonly string[];
  /** Numeric uid:gid the image's own database user has (default 999; mssql is 10001). The tmpfs is owned by it and the container runs as it. */
  uid?: number;
  /** When set, binds `tmpfs[0]` (the engine's data directory) to this host path instead of a fresh tmpfs, so a
   * fresh companion container started later (joined to a new target, per `startDbCompanion`'s per-command model —
   * `target`'s own `--network none` sandbox invariant is never touched) picks up the state the previous one left
   * behind. The caller owns creating and removing this directory; it is never invented from a tmpfs default. */
  dataHostPath?: string;
  memory_mb: number;
  cpus: number;
  pids: number;
  readyProbe: readonly string[];
  readyTimeoutMs: number;
}

export interface DbCompanionHandle {
  name: string;
  image: string;
  ready: boolean;
  reasons: string[];
  /** Available to cleanup owners immediately after Docker returns a created ID. */
  container_id?: string;
  ownership_token?: string;
}

let seq = 0;

function dbRunArgs(target: string | null, name: string, s: DbCompanionSpec, ownershipToken?: string): string[] {
  const img = s.image.digestRef ?? s.image.requestedRef;
  const dataPath = s.tmpfs[0];
  const uid = s.uid ?? 999;
  if (!Number.isInteger(uid) || uid < 1 || uid > 65534) throw new Error(`db companion uid must be an integer 1..65534, got ${String(s.uid)}`);
  const bound = s.dataHostPath && dataPath ? [`--volume`, `${s.dataHostPath}:${dataPath}`] : [];
  const tmpfsPaths = s.dataHostPath ? s.tmpfs.slice(1) : s.tmpfs;
  return ["run", "-d", "--name", name, "--label", "cdas.run=db-companion", "--label", `cdas.owner_pid=${process.pid}`, "--network", target === null ? "none" : `container:${target}`,
    ...(ownershipToken ? ["--label", `cdas.session_owner=${ownershipToken}`] : []),
    "--read-only", ...bound, ...tmpfsPaths.flatMap((p) => ["--tmpfs", `${p}:rw,nosuid,size=512m,uid=${uid},gid=${uid}`]),
    // Run as the image's database uid from the start: with every capability dropped, the image entrypoint cannot switch from
    // root to the database user ("failed switching to 'mysql': operation not permitted"). The tmpfs above is owned by that uid.
    "--user", `${uid}:${uid}`,
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", String(s.pids),
    "--memory", `${s.memory_mb}m`, "--memory-swap", `${s.memory_mb}m`, "--cpus", String(s.cpus),
    ...Object.keys(s.env).sort().flatMap((k) => ["--env", `${k}=${s.env[k]!}`]), img];
}

/** Docker's successful `run` is not by itself evidence that a requested persistent DB directory is the one mounted.
 * Compare the daemon-reported bind before accepting readiness; anonymous image volumes remain allowed. */
export function verifyDbDataMount(mountsJson: string, expectedSource: string, expectedTarget: string): boolean {
  try {
    const parsed: unknown = JSON.parse(mountsJson);
    if (!Array.isArray(parsed)) return false;
    const binds = parsed.filter((m): m is Record<string, unknown> => typeof m === "object" && m !== null && m.Type === "bind");
    if (binds.length !== 1) return false;
    const actual = binds[0]!;
    if (actual.Destination !== expectedTarget || actual.RW !== true || typeof actual.Source !== "string") return false;
    const a = resolve(actual.Source).replace(/\\/g, "/");
    const b = resolve(expectedSource).replace(/\\/g, "/");
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    return false;
  }
}

async function waitDbReady(cli: DockerCli, name: string, image: string, s: DbCompanionSpec, clock: Clock, instance = name): Promise<DbCompanionHandle> {
  const deadline = Date.parse(clock.nowIso()) + s.readyTimeoutMs;
  for (;;) {
    const probe = await dockerExec(cli, ["exec", instance, ...s.readyProbe], 10_000);
    if (probe.ok) return { name, image, ready: true, reasons: [] };
    const alive = await dockerExec(cli, ["inspect", "--format", "{{.State.Running}}", instance], 10_000);
    if (!alive.ok || alive.stdout.trim() !== "true") return { name, image, ready: false, reasons: ["db companion stopped before becoming ready"] };
    if (Date.parse(clock.nowIso()) > deadline) return { name, image, ready: false, reasons: [`db companion did not become ready within ${s.readyTimeoutMs}ms`] };
    // Increased from 500ms to 1500ms to reduce host CPU contention during multi-stage initialization
    await new Promise((res) => setTimeout(res, 1500));
  }
}

/** Starts the throwaway DB as a detached companion joined to `target`'s netns and waits for its own readiness
 * probe before returning. The target's own `SandboxConfig.network` stays `"none"` always (Stage 8a invariant,
 * `sandbox.ts`'s `validate()`) — only the companion's own `--network` flag ever names the target, never the other
 * way around. When the build/test path needs DB state to survive past one command (its target container is
 * recreated fresh per command), it passes the same `dataHostPath` to each call instead: a fresh companion still
 * joins each command's fresh target, but reads/writes the same host-backed data directory, so a migration applied
 * by an earlier command's companion is still there for a later command's companion.
 *
 * `target === null` (build/test path): the companion runs on `--network none` with its own loopback and is started BEFORE the
 * build container, which then joins the companion's namespace (`sandbox.ts` `beforeCreate`). Docker cannot join the namespace of
 * a container that is only created, so the join direction is reversed there; neither side has any external network. */
export async function startDbCompanion(cli: DockerCli, target: string | null, s: DbCompanionSpec, clock: Clock, onOwned?: (handle: DbCompanionHandle) => void): Promise<DbCompanionHandle> {
  const image = s.image.digestRef ?? s.image.requestedRef;
  const name = `cdas-db-companion-${process.pid}-${(seq++).toString(36)}`;
  const ownership = onOwned ? { ownership_token: randomUUID() } : {};
  let containerId: string | undefined;
  const ownedHandle = (handle: DbCompanionHandle): DbCompanionHandle => ({ ...handle, ...ownership, ...(containerId ? { container_id: containerId } : {}) });
  // Register cleanup ownership before Docker may create a container. A thrown
  // transport/readiness error must not lose the name of a partial start.
  onOwned?.(ownedHandle({ name, image, ready: false, reasons: ["startup not yet verified"] }));
  const started = await dockerExec(cli, dbRunArgs(target, name, s, ownership.ownership_token), 60_000);
  if (!started.ok) return ownedHandle({ name, image, ready: false, reasons: [`db companion could not be started: ${started.stderr.split(/\r?\n/)[0] ?? ""}`] });
  const createdId = started.stdout.trim();
  if (/^[a-f0-9]{64}$/.test(createdId)) { containerId = createdId; onOwned?.(ownedHandle({ name, image, ready: false, reasons: ["readiness not yet verified"] })); }
  if (s.dataHostPath) {
    const mounts = await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .Mounts}}", containerId ?? name], 20_000);
    const expectedTarget = s.tmpfs[0];
    if (!mounts.ok || !expectedTarget || !verifyDbDataMount(mounts.stdout.trim(), s.dataHostPath, expectedTarget)) {
      return ownedHandle({ name, image, ready: false, reasons: [`requested DB data bind could not be verified: expected ${s.dataHostPath}:${expectedTarget ?? "<missing>"}:rw`] });
    }
  }
  return ownedHandle(await waitDbReady(cli, name, image, s, clock, containerId));
}

/** Stops and verifiably removes the DB companion (mirrors `companion.ts`'s cleanup discipline). */
export async function stopDbCompanion(cli: DockerCli, name: string): Promise<boolean> {
  await dockerExec(cli, ["kill", name], 15_000);
  try {
    await dockerStream(cli, ["logs", name], 15_000, 64 * 1024 * 1024, async () => {});
  } catch (error) {
    logSwallowed("runner.db_companion.log_collection_failed", error, { container: name });
  }
  return removeVerified(cli, name);
}

/** Runs a one-shot migration/seed command inside the already-running DB companion or the target itself, capturing output. */
export async function runDbSetupCommand(cli: DockerCli, container: string, argv: readonly string[], timeoutMs: number, maxOutputBytes: number): Promise<{ outcome: "EXITED" | "TIMEOUT" | "OUTPUT_LIMIT" | "SPAWN_ERROR"; exit_code: number | null; stdout: string; stderr: string }> {
  const stop = async () => { await dockerExec(cli, ["exec", container, "kill", "1"], 10_000); };
  return dockerStream(cli, ["exec", container, ...argv], timeoutMs, maxOutputBytes, stop);
}
