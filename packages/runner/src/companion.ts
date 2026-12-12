import { isAbsolute, resolve } from "node:path";
import { logSwallowed, noopLogger, type Logger } from "@cdas/core";
import { dockerExec, dockerStream, type DockerCli } from "./docker.js";
import { removeVerified } from "./sandbox.js";

/**
 * Stage 16a: companion containers (OWASP ZAP, Nuclei). A companion joins a running sandbox container's network namespace
 * (`--network container:<target>`), so it reaches that container's loopback and nothing else: the target's network is `none`,
 * so the companion has no route out either. It runs a pinned image by digest, never pulls, drops every capability and is removed
 * (verified) afterwards. Its only writable host mount is a CDAS scratch output directory.
 */

/** Pinned companion images (verified against the registry 2026-11-01; pre-approved by the user 2026-11-01, Stage 16 plan D8). */
export const COMPANION_IMAGES = {
  zap: {
    name: "OWASP ZAP",
    version: "2.16.1",
    image: "zaproxy/zap-stable:2.16.1@sha256:7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab",
    license: "Apache-2.0",
    evidence: "registry OCI index digest equals the Docker Hub tag digest (linux/amd64 manifest sha256:65f8bee1...); released 2025-12",
  },
  nuclei: {
    name: "Nuclei",
    version: "v3.11.1",
    image: "projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb",
    license: "MIT",
    evidence: "registry manifest-list digest equals the Docker Hub tag digest (linux/amd64 manifest sha256:9fd70528...); released 2026-08-08",
  },
} as const;
export type CompanionId = keyof typeof COMPANION_IMAGES;

export interface CompanionMount { source: string; target: string; mode: "ro" | "rw" }
export interface CompanionSpec {
  id: CompanionId;
  argv: readonly string[];
  entrypoint?: string;
  mounts: readonly CompanionMount[];
  env?: Readonly<Record<string, string>>;
  /** Writable tmpfs paths inside the companion (its home and temp); the root filesystem is read-only. */
  tmpfs: readonly string[];
  memory_mb: number;
  cpus: number;
  pids: number;
  /** No time limit when absent: the tool runs until it finishes its own scan. */
  timeoutMs?: number | undefined;
  maxOutputBytes: number;
}
export interface CompanionResult {
  id: CompanionId;
  image: string;
  outcome: "EXITED" | "TIMEOUT" | "OUTPUT_LIMIT" | "SPAWN_ERROR" | "NOT_RUN";
  exit_code: number | null;
  stdout: string;
  stderr: string;
  cleanup_verified: boolean;
  reasons: string[];
}

let seq = 0;

export function companionArgs(target: string, name: string, s: CompanionSpec): string[] {
  const img = COMPANION_IMAGES[s.id].image;
  return ["create", "--name", name, "--label", "cdas.run=companion", "--label", `cdas.owner_pid=${process.pid}`, "--pull", "never", "--network", `container:${target}`,
    "--read-only", ...s.tmpfs.flatMap((p) => ["--tmpfs", `${p}:rw,nosuid,size=512m,uid=1000,gid=1000`]),
    "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", String(s.pids), "--memory", `${s.memory_mb}m`,
    "--memory-swap", `${s.memory_mb}m`, "--cpus", String(s.cpus), "--user", "1000:1000",
    ...s.mounts.flatMap((m) => ["-v", `${m.source}:${m.target}:${m.mode}`]),
    ...Object.keys(s.env ?? {}).sort().flatMap((k) => ["--env", `${k}=${s.env![k]!}`]),
    ...(s.entrypoint ? ["--entrypoint", s.entrypoint] : []), img, ...s.argv];
}

/** Compare every daemon-reported host bind with the companion's declared binds. Image-managed volumes are allowed. */
export function verifyCompanionMounts(mountsJson: string, expected: readonly CompanionMount[]): boolean {
  try {
    const parsed: unknown = JSON.parse(mountsJson);
    if (!Array.isArray(parsed)) return false;
    const binds = parsed.filter((m): m is Record<string, unknown> => typeof m === "object" && m !== null && m.Type === "bind");
    if (binds.length !== expected.length) return false;
    const norm = (p: string): string => {
      const value = resolve(p).replace(/\\/g, "/");
      return process.platform === "win32" ? value.toLowerCase() : value;
    };
    const seen = new Set<string>();
    for (const actual of binds) {
      if (typeof actual.Destination !== "string" || typeof actual.Source !== "string" || typeof actual.RW !== "boolean") return false;
      if (seen.has(actual.Destination)) return false;
      seen.add(actual.Destination);
      const wanted = expected.find((m) => m.target === actual.Destination);
      if (!wanted || norm(actual.Source) !== norm(wanted.source) || actual.RW !== (wanted.mode === "rw")) return false;
    }
    return expected.every((m) => seen.has(m.target));
  } catch {
    return false;
  }
}

export async function runCompanion(cli: DockerCli, target: string, s: CompanionSpec, logger: Logger = noopLogger): Promise<CompanionResult> {
  const image = COMPANION_IMAGES[s.id].image;
  const base = { id: s.id, image, exit_code: null, stdout: "", stderr: "" };
  const notRun = (reasons: string[]): CompanionResult => { logger.event("runner.companion.not_run", { companion: s.id, reasons: reasons.join("; ") }, "WARN"); return { ...base, outcome: "NOT_RUN", cleanup_verified: true, reasons }; };
  const bad = s.mounts.filter((m) => !isAbsolute(m.source)).map((m) => `mount source is not absolute: ${m.source}`);
  if (bad.length) return notRun(bad);
  const present = await dockerExec(cli, ["image", "inspect", "--format", "{{.Id}}", image], 20_000);
  if (!present.ok) return notRun([`${COMPANION_IMAGES[s.id].name} image ${image} is not present locally (pulls are disabled at run time)`]);
  const name = `cdas-companion-${process.pid}-${(seq++).toString(36)}-${s.id}`;
  const made = await dockerExec(cli, companionArgs(target, name, s), 180_000);
  const stop = async () => { await dockerExec(cli, ["kill", name], 15_000); };
  const inspected = made.ok ? await dockerExec(cli, ["inspect", "--type", "container", "--format", "{{json .Mounts}}", name], 20_000) : null;
  const mountsMatch = inspected?.ok === true && verifyCompanionMounts(inspected.stdout.trim(), s.mounts);
  if (made.ok) logger.event("runner.companion.mounts_verified", { companion: s.id, container: name, inspect_ok: inspected?.ok, inspect_error: inspected?.stderr.slice(-300) || undefined,
    expected: s.mounts.map((m) => ({ source: m.source, target: m.target, access: m.mode })), verified: mountsMatch, workload_start_authorized: mountsMatch }, mountsMatch ? "INFO" : "ERROR");
  const run = made.ok && mountsMatch
    ? await dockerStream(cli, ["start", "-a", name], s.timeoutMs ?? Number.POSITIVE_INFINITY, s.maxOutputBytes, stop)
    : { outcome: "SPAWN_ERROR" as const, exit_code: null, stdout: "", stderr: made.ok ? inspected?.stderr ?? "mount inspection failed" : made.stderr,
      error: !made.ok ? `companion could not be created: ${made.stderr.split(/\r?\n/)[0] ?? ""}` : "companion mount inspection did not match the declared host binds; workload was never started" };
  const cleanup = await removeVerified(cli, name);
  const reasons = [...("error" in run && run.error ? [run.error] : []), ...(cleanup ? [] : ["companion container cleanup could not be verified"])];
  if (reasons.length || run.outcome !== "EXITED") logger.event("runner.companion.result", { companion: s.id, outcome: run.outcome, reasons: reasons.join("; ") }, "WARN");
  return { ...base, outcome: run.outcome, exit_code: run.exit_code, stdout: run.stdout, stderr: run.stderr, cleanup_verified: cleanup, reasons };
}

/** Wait until the held target signals readiness (driver hold file). false: the container stopped running first. */
export async function waitHoldReady(cli: DockerCli, target: string, file: string): Promise<boolean> {
  let retries = 0;
  const MAX_RETRIES = 50;

  for (;;) {
    // Execute readiness query inside target container context
    const r = await dockerExec(cli, ["exec", target, "test", "-f", `/tmp/${file}`], 15_000);
    if (r.ok) return true; // Success path: File is verified present

    // --- 1. CIRCUIT BREAKER: Intercept Fatal System-Level Failures ---
    if (r.isFatal === true) {

      // --- 2. STRUCTURED ERROR LOGGING ---
      // Writes complete execution context, diagnostics, and stderr safely to the logging pipeline
      logSwallowed(
        "runner.companion.system_failure",
        new Error(`[CRITICAL] Circuit breaker tripped: ${r.errorType || "Docker Execution Panic"}`),
        {
          target,
          errorType: r.errorType,
          code: r.code,
          command: `docker exec ${target} test -f /tmp/${file}`,
          stderr_payload: r.stderr ? r.stderr.slice(0, 500) : "No stderr captured"
        },
        "ERROR"
      );

      // The sandbox that owns target performs verified cleanup after this callback returns. Do not
      // remove by name here: a readiness probe is not the container's lifecycle owner.
      return false;
    }

    // --- 4. TRANSIENT ERROR HANDLING (APPLICATION NOT READY YET) ---
    // If the error isn't structural/fatal, check if the instance environment is still running
    const alive = await dockerExec(cli, ["inspect", "--format", "{{.State.Running}}", target], 15_000);
    if (!alive.ok || alive.stdout.trim() !== "true") {
      logSwallowed("runner.companion.container_stopped", new Error(`Container ${target} stopped before readiness signal`), { target, alive_ok: alive.ok, running: alive.stdout.trim() }, "WARN");
      return false;
    }

    retries++;
    if (retries >= MAX_RETRIES) {
      logSwallowed("runner.companion.max_retries_exceeded", new Error(`Readiness check exceeded ${MAX_RETRIES} retries for ${target}`), { target, retries }, "ERROR");
      return false;
    }

    // Soft logging for typical waiting states with incremental backoff delay
    logSwallowed("runner.companion.not_ready_yet", new Error(`Container ${target} not ready (attempt ${retries}/${MAX_RETRIES})`), { target, retries }, "INFO");
    await new Promise((res) => setTimeout(res, 1000));
  }
}

/** Ends the driver hold (it then stops the target and reports). */
export async function releaseHold(cli: DockerCli, target: string, file: string): Promise<boolean> {
  return (await dockerExec(cli, ["exec", target, "touch", `/tmp/${file}`], 15_000)).ok;
}
