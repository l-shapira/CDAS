import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { discoverDocker, dockerExec } from "./packages/runner/src/docker.js";
import { requireDockerOs } from "./packages/runner/src/docker-platform.js";
import { dockerReadiness, dockerStateEnvValue, DOCKER_STATE_ENV } from "./packages/runner/src/docker-capability.js";
import { NOT_TESTED_FILE_ENV, recordNotTested } from "./packages/runner/src/not-tested.js";
import { loadConfig } from "./packages/mcp/src/config.js";

/** Test scratch follows the same external CDAS temp root as production; never fall back to the OS temp (often C:\\Users\\...\\AppData\\Local\\Temp). */
function configuredTempRoot(): string {
  for (const [name, explicit] of [["CDAS_TEST_TEMP_ROOT", process.env.CDAS_TEST_TEMP_ROOT], ["CDAS_TEST_TEMP", process.env.CDAS_TEST_TEMP]] as const) {
    if (!explicit) continue;
    if (!isAbsolute(explicit)) throw new Error(`${name} must be absolute; refusing to fall back to another temp directory`);
    return resolve(explicit);
  }
  const config = loadConfig([], process.env);
  if (!config.temp_dir) throw new Error("selected CDAS configuration did not resolve a temp directory");
  return resolve(config.temp_dir);
}
const ROOT = join(configuredTempRoot(), "vitest", `run-${process.pid}-${Date.now()}`);

/**
 * Decides ONCE per run whether Docker can be used (at most one 300 s wait for the whole run) and hands the answer to every worker through
 * CDAS_DOCKER_STATE, so the 25 test files that probe Docker do not each wait. A failure here never stops vitest: it is recorded as NOT_PERFORMED
 * and the tests that do not need Docker run normally.
 */
async function settleDocker(): Promise<void> {
  try {
    const cli = discoverDocker();
    const state = await dockerReadiness(cli);
    process.env[DOCKER_STATE_ENV] = dockerStateEnvValue(state, cli.bin);
    console.warn(`DOCKER STATE for this run: ${state.state}${state.ready === null ? "" : state.ready ? ", daemon ready" : ", daemon NOT ready"} (${state.reason}); waited ${state.waited_ms} ms`);
    if (state.state === "CHECK_ERROR") recordNotTested({ reason: "DOCKER_CHECK_ERROR", detail: state.reason, file: "(global setup)" });
  } catch (e) {
    console.warn(`DOCKER STATE for this run: CHECK_ERROR (${(e as Error).message}). The tests that need Docker are NOT_PERFORMED; the others run.`);
    recordNotTested({ reason: "DOCKER_CHECK_ERROR", detail: (e as Error).message, file: "(global setup)" });
  }
}

export default async function setup(): Promise<() => void> {
  mkdirSync(ROOT, { recursive: true });
  process.env.CDAS_TEST_TEMP_ROOT = ROOT;
  process.env.CDAS_TEST_RUN_ROOT = ROOT;
  process.env.CDAS_TEMP_DIR = ROOT;
  process.env.TEMP = ROOT;
  process.env.TMP = ROOT;
  process.env.TMPDIR = ROOT;
  process.env.CDAS_CACHE_ROOT = join(ROOT, "cache");
  mkdirSync(process.env.CDAS_CACHE_ROOT, { recursive: true });
  const notTestedFile = join(ROOT, "cdas-not-tested.jsonl");
  try { writeFileSync(notTestedFile, "", "utf8"); process.env[NOT_TESTED_FILE_ENV] = notTestedFile; }
  catch (e) { console.warn(`vitest.global-setup: the NOT TESTED record file could not be created (${(e as Error).message}); reasons will be printed but not summarised.`); }
  await settleDocker();
  const expectedOs = process.env.CDAS_TEST_DOCKER_OS ?? (process.env.CDAS_INTEGRATION === "1" ? "linux" : process.env.CDAS_WINDOWS_DEDE_INTEGRATION === "1" ? "windows" : undefined);
  if (expectedOs !== undefined) {
    try {
      if (expectedOs !== "linux" && expectedOs !== "windows") throw new Error("CDAS_TEST_DOCKER_OS must be linux or windows");
      const platform = await dockerExec(discoverDocker(), ["info", "--format", "{{.OSType}}"], 20_000);
      if (!platform.ok) throw new Error(`DOCKER_OS_CHECK_FAILED: ${platform.stderr}`);
      requireDockerOs(platform.stdout, expectedOs);
      console.warn(`DOCKER OS verified for acceptance: ${expectedOs}`);
    } catch (error) { console.warn("Docker integration platform could not be verified"); throw error; }
  }
  const cleanup = (): void => { try { rmSync(notTestedFile, { force: true }); } catch { /* a leftover record file is emptied by the next run */ } };
  // Reports the tools write during tests go here too, never into the real reports folder under CDAS_CACHE_ROOT (tofix A10).
  process.env.CDAS_REPORTS_DIR = join(ROOT, "reports");
  return () => {
    try {
      cleanup();
      rmSync(ROOT, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
    } catch (error) {
      console.warn(`vitest.global-setup: could not remove test run directory ${ROOT}: ${(error as Error).message}`);
    }
  };
}

