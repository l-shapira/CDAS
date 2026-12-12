#!/usr/bin/env node
import { join } from "node:path";
import { applyRuntimeTempEnvironment, createRuntimeStorageContext, ensureRuntimeStorage } from "./runtime-paths.js";

let config: import("./config.js").LoadedConfig;
let startupStorage: ReturnType<typeof createRuntimeStorageContext> | undefined;
try {
  // Resolve config and storage before loading services that may initialize filesystem or subprocess helpers.
  const { loadConfig } = await import("./config.js");
  const argv = process.argv.slice(2);
  config = loadConfig(argv, process.env);
  if (!process.env.NVD_ENV_FILE && config.setup?.nvd_env_file) process.env.NVD_ENV_FILE = config.setup.nvd_env_file;
  if (!config.temp_dir || !config.memory_dir) throw new Error("application defaults did not resolve temp_dir and memory_dir");
  const tempDir = config.temp_dir;
  const cacheDir = config.cache_dir ?? join(tempDir, "cache");
  const scratchDir = config.scratch_dir ?? join(tempDir, "workspaces");
  const reportsDir = config.reports_dir ?? join(tempDir, "reports");
  const paths = ensureRuntimeStorage({ temp: tempDir, cache: cacheDir, scratch: scratchDir, reports: reportsDir, memory: config.memory_dir });
  config.temp_dir = paths.temp;
  config.memory_dir = paths.memory;
  applyRuntimeTempEnvironment(process.env, paths.temp);
  process.env.CDAS_CACHE_ROOT = paths.cache;
  config.cache_dir = paths.cache;
  config.cache_root = paths.cache;
  config.scratch_dir = paths.scratch;
  config.reports_dir = paths.reports;
  startupStorage = createRuntimeStorageContext(paths, config.source ?? "application-defaults");
  config.runtime_storage = startupStorage;
} catch (e) {
  // An invalid selected config or storage path is a startup failure; no alternate path is tried.
  process.stderr.write(`cdas-codebase-deep-analysis-system: ${e instanceof Error ? e.message : String(e)}\n`);
  process.exit(2);
}

let StdioServerTransport: typeof import("@modelcontextprotocol/sdk/server/stdio.js").StdioServerTransport;
let discoverDocker: typeof import("@cdas/runner").discoverDocker;
let logEvent: typeof import("./run-log.js").logEvent;
let afterStaleContainerSweep: typeof import("./stale-containers.js").afterStaleContainerSweep;
let createServer: typeof import("./server.js").createServer;
try {
  [{ StdioServerTransport }, { discoverDocker }, { logEvent }, { afterStaleContainerSweep }, { createServer }] = await Promise.all([
    import("@modelcontextprotocol/sdk/server/stdio.js"),
    import("@cdas/runner"),
    import("./run-log.js"),
    import("./stale-containers.js"),
    import("./server.js"),
  ]);
} catch (e) {
  process.stderr.write(`cdas-codebase-deep-analysis-system: cannot initialize runtime services: ${e instanceof Error ? e.message : String(e)}\n`);
  process.exit(2);
}

logEvent("runtime.storage.verified", {
  config_source: config.source ?? "application-defaults",
  temp: startupStorage?.paths.temp,
  cache: startupStorage?.paths.cache,
  scratch: startupStorage?.paths.scratch,
  reports: startupStorage?.paths.reports,
  memory: startupStorage?.paths.memory,
  free_bytes: startupStorage?.free_bytes,
  host_temp_environment: startupStorage?.host_temp_environment,
  container_temp_policy: startupStorage?.container_temp_policy,
  container_temp_path: startupStorage?.container_temp_path,
}, "INFO");
logEvent("server.start", { node: process.version, platform: process.platform, cache_root: process.env.CDAS_CACHE_ROOT, config: config.source ?? "none", setup: JSON.stringify(config.setup ?? {}) });
// Finish the ownership-checked stale-container sweep before accepting work, so startup and new container creation are ordered.
await afterStaleContainerSweep(discoverDocker(), () => createServer(config).connect(new StdioServerTransport()));
