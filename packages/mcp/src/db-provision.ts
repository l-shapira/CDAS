import { captureInventoryBinding, createReader, DEFAULT_INVENTORY_SCOPE, detectDbEngines, detectMigrationPlan, dbCandidatesFromSignals, REPO_INTEL_TOOL, type DbCandidate, type DbEngineId, type MigrationPlan } from "@cdas/repo-intel";
import { dockerExec, resolveDbImage, startDbCompanion, stopDbCompanion, type DbCompanionHandle, type DockerCli, type SandboxSessionCompanions } from "@cdas/runner";
import { noopLogger, type Clock, type Logger, logSwallowed } from "@cdas/core";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { cdasPolicy } from "./inventory.js";
import { runLogLogger } from "./run-log.js";

/**
 * Stage 16c: the build/test sandbox (`runInSandbox`) has no intermediary driver script like the adversary path does,
 * so there is no "hold before first app code runs" point inside the container. The one gap that exists for every
 * `runInSandbox` call regardless of path is the one between `docker create` (the container's network namespace is
 * allocated) and `docker start` (its entrypoint actually runs) — `SandboxRunSpec.beforeCreate` starts the companion first instead (see below).
 * The companion joins the target's netns the same way `provisionDbCompanion` already does for the adversary path, so
 * the target reaches it on `127.0.0.1:<port>` with no network model change and no bridge network. Because that
 * address is static per engine, the connection env can be computed and merged into the target's `spec.env` before
 * `create` ever runs — before the companion (or the target) exists.
 */

/**
 * Stage 16c: wires the repo-intel DB-engine detector to the runner DB-companion module, at the one point allowed to
 * depend on both (`runner` does not depend on `repo-intel` by design). `detectDbCandidates` is the read-only, no-Docker
 * half: it can run during case preview with no sandbox. `provisionDbCompanion` is the half that touches Docker: it
 * resolves the image (D-Q2: repo-named or vendor-latest, never a fixed digest table) and starts it joined to the
 * target's network namespace, exactly like the ZAP/Nuclei companions in `packages/runner/src/companion.ts`.
 */

/** Per-engine defaults for running a throwaway companion: readiness probe, data directory, minimal required env,
 * and the default port the target reaches it on once joined to its netns (`127.0.0.1:port`). */
const ENGINE_DEFAULTS: Record<DbEngineId, { tmpfs: string[]; uid?: number; env: Record<string, string>; readyProbe: string[]; port: number; targetEnv: Record<string, string> } | null> = {
  // Read-only root: postgres also writes its unix socket to /var/run/postgresql and temp files to /tmp (image user postgres = uid 999).
  postgres: { tmpfs: ["/var/lib/postgresql/data", "/var/run/postgresql", "/tmp"], env: { POSTGRES_PASSWORD: "cdas-synthesized", POSTGRES_HOST_AUTH_METHOD: "trust" }, readyProbe: ["pg_isready", "-U", "postgres"], port: 5432,
    targetEnv: { PGHOST: "127.0.0.1", PGPORT: "5432", PGUSER: "postgres", PGPASSWORD: "cdas-synthesized", DATABASE_URL: "postgres://postgres:cdas-synthesized@127.0.0.1:5432/postgres" } },
  // The root filesystem is read-only, and MariaDB/MySQL also write to /run/mysqld (socket, pid) and /tmp, so both get a tmpfs.
  // The data directory must stay first: `dataHostPath` replaces tmpfs[0].
  // readyProbe: use direct TCP connection query via mysql client to verify schema readiness (not just daemon liveness).
  mysql: { tmpfs: ["/var/lib/mysql", "/run/mysqld", "/tmp"], env: { MYSQL_ALLOW_EMPTY_PASSWORD: "yes" }, readyProbe: ["mysql", "-h", "127.0.0.1", "-u", "root", "-e", "SELECT 1"], port: 3306,
    targetEnv: { MYSQL_HOST: "127.0.0.1", MYSQL_PORT: "3306", MYSQL_USER: "root", MYSQL_PASSWORD: "", DATABASE_URL: "mysql://root@127.0.0.1:3306/mysql" } },
  // mongod writes its socket file to /tmp (image user mongodb = uid 999).
  mongodb: { tmpfs: ["/data/db", "/tmp"], env: {}, readyProbe: ["mongosh", "--eval", "db.adminCommand('ping')"], port: 27017,
    targetEnv: { MONGO_URI: "mongodb://127.0.0.1:27017", MONGODB_URI: "mongodb://127.0.0.1:27017", DATABASE_URL: "mongodb://127.0.0.1:27017" } },
  redis: { tmpfs: ["/data"], env: {}, readyProbe: ["redis-cli", "ping"], port: 6379,
    targetEnv: { REDIS_HOST: "127.0.0.1", REDIS_PORT: "6379", REDIS_URL: "redis://127.0.0.1:6379" } },
  // The SQL Server image runs as user mssql = uid 10001, not 999. Newer images ship sqlcmd under mssql-tools18 (needs -C to trust the self-signed cert).
  mssql: { tmpfs: ["/var/opt/mssql", "/tmp"], uid: 10001, env: { ACCEPT_EULA: "Y", MSSQL_SA_PASSWORD: "cdas-Synthesized1!" },
    readyProbe: ["sh", "-c", "if [ -x /opt/mssql-tools18/bin/sqlcmd ]; then /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P 'cdas-Synthesized1!' -Q 'SELECT 1'; else /opt/mssql-tools/bin/sqlcmd -S localhost -U sa -P 'cdas-Synthesized1!' -Q 'SELECT 1'; fi"], port: 1433,
    targetEnv: { MSSQL_HOST: "127.0.0.1", SQLSERVER_HOST: "127.0.0.1", DATABASE_URL: "sqlserver://sa:cdas-Synthesized1!@127.0.0.1:1433" } },
  // sqlite is a file embedded in the app's own container, never a companion.
  sqlite: null,
};

export interface DbDetectionResult {
  candidates: readonly DbCandidate[];
  /** Candidates with no companion path (sqlite: file-based, no companion to start) or no official image to resolve. */
  not_tested: string[];
  /** The migration command to run against the companion before any build/test command, or null when the repo
   * uses no migration runner CDAS recognizes (D-Q1 follow-up). */
  migration: MigrationPlan | null;
}

/** Read-only: static DB-engine and migration-runner signals from the repo's own code. Needs no Docker and no running target. */
export function detectDbCandidates(root: string, deny?: string[]): DbDetectionResult {
  const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...(deny ?? [])], tools: [REPO_INTEL_TOOL] };
  const binding = captureInventoryBinding(root, { scope, policy: cdasPolicy() });
  const reader = createReader(root, binding);
  const signals = detectDbEngines(reader);
  const candidates = dbCandidatesFromSignals(signals);
  const not_tested = candidates.filter((c) => ENGINE_DEFAULTS[c.engine] === null)
    .map((c) => `${c.engine}: file-based engine, no companion container to provision; the app's own container already has what it needs`);
  const migration = detectMigrationPlan(reader);
  return { candidates, not_tested, migration };
}

export interface DbProvisionOutcome {
  engine: DbEngineId;
  handle: DbCompanionHandle;
  env: Readonly<Record<string, string>>;
  readyProbe?: readonly string[];
  readiness?: { startedAt: string; endedAt: string; requestedImage: string; resolvedImage: string };
}

/** A failed Docker run may have collided with an unrelated name. Resolve our
 * private ownership label to an ID before cleanup when creation returned no ID. */
async function stopOwnedDbCompanion(cli: DockerCli, handle: import("@cdas/runner").DbCompanionHandle): Promise<boolean> {
  let target = handle.container_id;
  if (!target && handle.ownership_token) {
    const result = await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .}}", handle.name], 20_000);
    if (!result.ok) return result.code === 1 && /No such (?:object|container):/i.test(result.stderr);
    let value: { Id?: string; Config?: { Labels?: Record<string, string> } };
    try { value = JSON.parse(result.stdout); } catch { return false; }
    if (!value || !value.Id || value.Config?.Labels?.["cdas.session_owner"] !== handle.ownership_token) return false;
    target = value.Id;
  }
  return stopDbCompanion(cli, target ?? handle.name);
}

/**
 * Resolves and starts a throwaway DB companion joined to `target`'s network namespace for one candidate. Returns null
 * (with a reason appended to `notTested`) when the engine has no companion path (sqlite) or the companion never
 * became ready after retrying with isolated storage and the detected engine's vendor image.
 *
 * `dataHostPath` (D-Q1 migration follow-up, 2026-11-02): when the build/test path needs this engine's data to
 * survive past the one `runInSandbox` call this companion is scoped to — each command there gets a fresh target
 * container, so a fresh companion is started per command too, joined to that command's own target — the caller
 * passes the SAME host directory on every call; the companion binds its data directory to it instead of a fresh
 * tmpfs, so a migration applied by an earlier command's companion is still there for a later command's. The
 * target's own `SandboxConfig.network` is never touched (stays `"none"`, the Stage 8a invariant); only the
 * companion's own `--network` flag ever names the target.
 */
export async function provisionDbCompanion(
  cli: DockerCli, target: string | null, candidate: DbCandidate, clock: Clock, notTested: string[], logger: Logger = noopLogger, dataHostPath?: string,
  onOwned?: (handle: DbCompanionHandle) => void,
): Promise<DbProvisionOutcome | null> {
  const skip = (reason: string): null => { notTested.push(reason); logger.event("mcp.db_provision.not_tested", { engine: candidate.engine, reason }, "WARN"); return null; };
  const base = ENGINE_DEFAULTS[candidate.engine];
  if (base === null) return skip(`${candidate.engine}: file-based engine, no companion container to provision`);
  // The image the repo itself names wins over the engine's official image: `mariadb:11` is a MariaDB tag, there is no `mysql:11`.
  const declaredImage = candidate.imageRepo ?? officialImageFor(candidate.engine);
  const isMaria = /(^|\/)mariadb$/i.test(declaredImage);
  const vendorImage = isMaria ? "mariadb" : officialImageFor(candidate.engine);
  // MariaDB readyProbe: test actual database readiness with a real query, not just daemon liveness.
  // This ensures the server is fully initialized and can accept connections, not just responding to ping.
  const defaults = isMaria
    ? { ...base, env: { ...base.env, MARIADB_ALLOW_EMPTY_ROOT_PASSWORD: "1" }, readyProbe: ["sh", "-c", "healthcheck.sh --connect --innodb_initialized && mariadb --protocol=TCP -h 127.0.0.1 -u root -e 'SELECT 1'"] }
    : base;
  let image = await resolveDbImage(cli, { officialImage: declaredImage, versionHint: candidate.versionHint });
  if (image.digestRef === null && declaredImage !== vendorImage) {
    logger.event("mcp.db_provision.synthetic_fallback", { engine: candidate.engine, failed_image: image.requestedRef, vendor_image: vendorImage, source_paths: candidate.signals.map((signal) => signal.path) }, "WARN");
    image = await resolveDbImage(cli, { officialImage: vendorImage, versionHint: candidate.versionHint });
  }
  if (image.digestRef === null) return skip(`${candidate.engine}: could not resolve ${image.requestedRef}; no compatible disposable server was available`);
  // CHECK -> CORRECT -> LOG. The first attempt uses the shared host data folder when the caller asked for one (state survives between commands).
  // A database that stops while initializing its data folder is usually the host folder (a Windows folder cannot be given to the database user,
  // or it is not empty). CORRECTION: remove the failed container, then try once more on a fresh in-memory data folder. State then does not
  // survive between commands, and the result says so.
  const spec = (dataPath: string | undefined) => ({
    image, env: defaults.env, tmpfs: defaults.tmpfs, ...(defaults.uid !== undefined ? { uid: defaults.uid } : {}), memory_mb: 512, cpus: 1, pids: 128, readyProbe: defaults.readyProbe, readyTimeoutMs: isMaria ? 300_000 : 90_000,
    ...(dataPath ? { dataHostPath: dataPath } : {}),
  });
  /** The END of the database's own log: that is where the reason is (the start is only the banner). */
  const failureTail = async (name: string): Promise<string> => {
    const log = await dockerExec(cli, ["logs", "--tail", "40", name], 10_000).catch((e: unknown) => { logSwallowed("db_provision.logs_failed", e, {}, "INFO"); return null; });
    const text = log === null ? "" : `${log.stdout}
${log.stderr}`.trim().replace(/\s+/g, " ");
    return text === "" ? "" : text.slice(-500);
  };
  const readinessStarted = clock.nowIso();
  let handle = await startDbCompanion(cli, target, spec(dataHostPath), clock, onOwned);
  onOwned?.(handle);
  const reasons: string[] = [];
  if (!handle.ready) {
    const firstTail = await failureTail(handle.name);
    reasons.push(`first attempt${dataHostPath ? " (host data folder)" : ""}: ${handle.reasons.join("; ")}${firstTail ? `; log end: ${firstTail}` : ""}`);
    const removedFirst = await stopOwnedDbCompanion(cli, handle).catch((e: unknown) => { logSwallowed("db_provision.stop_failed", e, {}); return false; });
    if (!removedFirst) logger.event("mcp.db_provision.cleanup_unverified", { engine: candidate.engine, container: handle.name }, "ERROR");
    if (dataHostPath && removedFirst) {
      logger.event("mcp.db_provision.corrected", { engine: candidate.engine, fix: "retry on a fresh in-memory data folder instead of the host folder", first_failure: reasons[0] }, "INFO");
      handle = await startDbCompanion(cli, target, spec(undefined), clock, onOwned);
      onOwned?.(handle);
      if (!handle.ready) {
        const secondTail = await failureTail(handle.name);
        reasons.push(`second attempt (in-memory data folder): ${handle.reasons.join("; ")}${secondTail ? `; log end: ${secondTail}` : ""}`);
        const removed = await stopOwnedDbCompanion(cli, handle).catch((e: unknown) => { logSwallowed("db_provision.stop_failed", e, {}); return false; });
        if (!removed) logger.event("mcp.db_provision.cleanup_unverified", { engine: candidate.engine, container: handle.name }, "ERROR");
      } else {
        logger.event("mcp.db_provision.corrected", { engine: candidate.engine, result: "ready on in-memory data; data does not persist between commands" }, "INFO");
      }
    }
  }
  if (!handle.ready) return skip(`${candidate.engine}: companion did not become ready. ${reasons.join(" | ")}. What to do: read the log end above; the data folder or the image's start-up user is the usual cause. Checks needing this database are NOT TESTED (static review still applies).`);
  return { engine: candidate.engine, handle, env: defaults.env, readyProbe: [...defaults.readyProbe], readiness: { startedAt: readinessStarted, endedAt: clock.nowIso(), requestedImage: image.requestedRef, resolvedImage: handle.image } };
}

export async function teardownDbCompanion(cli: DockerCli, outcome: DbProvisionOutcome): Promise<boolean> {
  return stopOwnedDbCompanion(cli, outcome.handle);
}

/**
 * Read-only: the env vars to merge into the build/test sandbox's `spec.env` BEFORE `runInSandbox` creates the target
 * container. Always `127.0.0.1:<engine's default port>` (D-Q1/D-Q3: no invented secrets-manager lookup) because the
 * companion joins the target's netns once it exists — the address never depends on the companion's own container
 * name. Also carries forward any exact env-var name the repo's own code already uses for this engine (from
 * `candidate.signals`, source `env-var-name`), pointed at the same loopback address, so the app's existing config
 * reads the right value instead of a name CDAS invented.
 */
export function buildDbTargetEnv(candidate: DbCandidate): Record<string, string> {
  const defaults = ENGINE_DEFAULTS[candidate.engine];
  if (defaults === null) return {};
  const env: Record<string, string> = { ...defaults.targetEnv };
  for (const s of candidate.signals) if (s.source === "env-var-name" && !(s.evidence in env)) env[s.evidence] = "127.0.0.1";
  return env;
}

/**
 * The Docker-touching half for the build/test sandbox path: returns a `SandboxRunSpec.beforeCreate`-compatible hook
 * that starts the DB companion joined to the (just-created, not-yet-started) target's netns and waits for it to be
 * ready — all strictly before `runInSandbox` calls `docker start`. Never throws: a failure to provision is recorded
 * in `notTested` and the hook returns, so the build/test run proceeds without a DB rather than hanging or crashing.
 * The caller is responsible for tearing the returned handle down (via `teardownDbCompanion`) after the run finishes.
 */
export function createDbBeforeCreateHook(
  cli: DockerCli, candidate: DbCandidate, clock: Clock, notTested: string[], outcomeOut: { value: DbProvisionOutcome | null }, dataHostPath?: string,
): (dockerCli: DockerCli) => Promise<string | null> {
  return async () => {
    // `null` target: the companion runs on `--network none` and the build container joins ITS namespace (Docker cannot join a
    // container that is only created). Returns the companion's name for `runInSandbox`, or null to run without a DB.
    const outcome = await provisionDbCompanion(cli, null, candidate, clock, notTested, runLogLogger, dataHostPath);
    outcomeOut.value = outcome;
    return outcome === null ? null : outcome.handle.name;
  };
}

/**
 * Several engines (for example mysql and redis): same rules as the single-engine hook, applied in candidate order.
 * The first companion that becomes ready starts on `--network none` and is the anchor; each later companion is started
 * with `--network container:<anchor>`, so all of them share the anchor's loopback (the engines use different ports) and
 * none has any external network. The build container joins the anchor. A companion that fails is recorded in
 * `notTested` and removed, and the next one becomes the anchor if none is up yet. Never throws. Each engine gets its own
 * data directory under `dataHostPath` so two engines never share one directory.
 */
export function createMultiDbBeforeCreateHook(
  cli: DockerCli, candidates: readonly DbCandidate[], clock: Clock, notTested: string[], outcomesOut: { value: DbProvisionOutcome[] }, dataHostPath?: string,
  onOwned?: (handle: DbCompanionHandle) => void,
): (dockerCli: DockerCli) => Promise<string | null> {
  return async () => {
    outcomesOut.value = [];
    let anchor: string | null = null;
    for (const candidate of candidates) {
      let dir: string | undefined;
      if (dataHostPath) {
        dir = join(dataHostPath, candidate.engine);
        try { mkdirSync(dir, { recursive: true }); }
        catch (e) { logSwallowed("db_provision.create_multi_db_before_create_hook_failed", e);  notTested.push(`${candidate.engine}: could not create its data directory (${(e as Error).message}); the companion was not started`); continue; }
      }
      const outcome = await provisionDbCompanion(cli, anchor, candidate, clock, notTested, runLogLogger, dir, onOwned);
      if (outcome === null) continue;
      outcomesOut.value.push(outcome);
      if (anchor === null) anchor = outcome.handle.name;
    }
    return anchor;
  };
}

/** Removes every companion, last started first (the later ones joined the anchor's namespace). True only if all were verified removed. */
export async function teardownDbCompanions(cli: DockerCli, outcomes: readonly DbProvisionOutcome[]): Promise<boolean> {
  let all = true;
  for (const o of [...outcomes].reverse()) {
    const ok = await teardownDbCompanion(cli, o).catch((e: unknown) => { logSwallowed("db_provision.teardown_failed", e, {}); return false; });
    if (!ok) { all = false; runLogLogger.event("mcp.db_provision.cleanup_unverified", { engine: o.engine, container: o.handle.name }, "ERROR"); }
  }
  return all;
}

/** One owned set for the entire worker. A restart loses readiness authority,
 * even when a container happens to return under the same Docker name. */
export function createDbSessionCompanions(candidates: readonly DbCandidate[], clock: Clock, notTested: string[], outcomes: { value: DbProvisionOutcome[] }, dataHostPath?: string): SandboxSessionCompanions {
  const identities = new Map<string, string>();
  const owned = new Map<string, DbCompanionHandle>();
  let started = false;
  const inspect = async (cli: DockerCli, outcome: DbProvisionOutcome, index: number) => {
    const result = await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .}}", outcome.handle.name], 20_000);
    if (!result.ok) throw new Error(`Required ${outcome.engine} companion is unavailable`);
    const value = JSON.parse(result.stdout) as { Id?: string; Config?: { Image?: string }; State?: { Running?: boolean; StartedAt?: string }; HostConfig?: { NetworkMode?: string }; NetworkSettings?: { Ports?: Record<string, unknown> } };
    const network = value.HostConfig?.NetworkMode;
    const anchor = outcomes.value[0]?.handle.name;
    if (!value.Id || outcome.handle.container_id && value.Id !== outcome.handle.container_id || !value.State?.Running || !value.State.StartedAt || value.Config?.Image !== outcome.handle.image || (index === 0 ? network !== "none" : network !== `container:${anchor}` && network !== `container:${identities.get(anchor!)?.split("|")[0]}`) || Object.values(value.NetworkSettings?.Ports ?? {}).some(binding => binding !== null)) throw new Error(`Required ${outcome.engine} companion identity or isolation changed`);
    return `${value.Id}|${value.State.StartedAt}`;
  };
  return {
    async start(cli) {
      if (started || !candidates.length) throw new Error("Companion session cannot be started again or empty");
      started = true;
      const anchor = await createMultiDbBeforeCreateHook(cli, candidates, clock, notTested, outcomes, dataHostPath, handle => owned.set(handle.name, { ...owned.get(handle.name), ...handle }))(cli);
      if (!anchor || outcomes.value.length !== candidates.length) throw new Error("Not all required worker companions became ready");
      for (const [index, outcome] of outcomes.value.entries()) identities.set(outcome.handle.name, await inspect(cli, outcome, index));
      return anchor;
    },
    async check(cli) {
      if (!started || outcomes.value.length !== candidates.length) throw new Error("Required companions have not been established");
      for (const [index, outcome] of outcomes.value.entries()) {
        if (await inspect(cli, outcome, index) !== identities.get(outcome.handle.name)) throw new Error(`Required ${outcome.engine} companion restarted or was replaced`);
        const probe = outcome.readyProbe;
        if (!probe) throw new Error("Companion readiness probe unavailable");
        const instance = identities.get(outcome.handle.name)!.split("|")[0]!;
        const result = await dockerExec(cli, ["exec", instance, ...probe], 15_000);
        outcome.handle.ready = result.ok;
        if (!result.ok) throw new Error(`Required ${outcome.engine} companion lost readiness`);
        if (outcome.readiness) outcome.readiness.endedAt = clock.nowIso();
      }
    },
    async close(cli) {
      let all = true;
      for (const handle of [...owned.values()].reverse()) {
        // Once measured, remove the owned instance by ID. A name replacement
        // must invalidate the session without granting authority over its replacement.
        const containerId = identities.get(handle.name)?.split("|")[0] ?? handle.container_id;
        const removed = await stopOwnedDbCompanion(cli, { ...handle, ...(containerId ? { container_id: containerId } : {}) }).catch((error: unknown) => { logSwallowed("db_provision.session_cleanup_failed", error, { container: handle.name }); return false; });
        if (removed) owned.delete(handle.name);
        else { all = false; runLogLogger.event("mcp.db_provision.cleanup_unverified", { container: handle.name, lifecycle: "worker-session" }, "ERROR"); }
      }
      return all;
    },
  };
}

/** Target env for all engines together. Engines use different variable names, so merging is safe; the first engine wins any shared name. */
export function buildDbTargetEnvAll(candidates: readonly DbCandidate[]): Record<string, string> {
  const env: Record<string, string> = {};
  for (const c of candidates) for (const [k, v] of Object.entries(buildDbTargetEnv(c))) if (!(k in env)) env[k] = v;
  return env;
}

function officialImageFor(engine: DbEngineId): string {
  const table: Record<Exclude<DbEngineId, "sqlite">, string> = {
    postgres: "postgres", mysql: "mysql", mongodb: "mongo", redis: "redis", mssql: "mcr.microsoft.com/mssql/server",
  };
  return table[engine as Exclude<DbEngineId, "sqlite">];
}
