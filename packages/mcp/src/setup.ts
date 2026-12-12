import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";
import { z } from "zod";
import { logSwallowed, readJsonBounded } from "@cdas/core";

/**
 * Stage 10.9 first-run options. Option 1 (cache root) keeps its existing `cache_dir`/`cache_root` handling in config.ts;
 * options 2 to 5 live in the optional `setup` object of cdas-config.json. Every field is optional and a missing or partial
 * object never blocks a review: unset fields take the defaults below.
 */
export const DEPENDENCY_SOURCES = ["download_pinned", "ask_each_time", "none"] as const;
export const DOWNLOAD_MODES = ["registry_only", "ask_each_time", "never"] as const;
export const IMAGE_SETUPS = ["on_first_use", "now"] as const;
export const LOGGING_MODES = ["on", "off"] as const;
export const RUN_APPROVALS = ["ask_each_time", "once_per_project", "all_local_reviews"] as const;

/**
 * The use_installed option and the compare_with_previous switch were removed (2026-11): packages installed on the host were never usable
 * in the Linux containers. A saved config that still holds them must keep loading, so the old dependency_source value is read as
 * download_pinned and compare_with_previous is accepted and ignored.
 */
const LEGACY_USE_INSTALLED = "use_installed";
export const SetupSchema = z.strictObject({
  dependency_source: z.preprocess((v) => (v === LEGACY_USE_INSTALLED ? "download_pinned" : v), z.enum(DEPENDENCY_SOURCES)).optional(),
  downloads: z.enum(DOWNLOAD_MODES).optional(),
  image_setup: z.enum(IMAGE_SETUPS).optional(),
  run_approval: z.enum(RUN_APPROVALS).optional(),
  /** Legacy, ignored. */
  compare_with_previous: z.enum(["on", "off"]).optional(),
  logging: z.enum(LOGGING_MODES).optional(),
  toolchain_updates: z.enum(["off", "on"]).optional(),
  nvd_env_file: z.string().max(4096).refine((path) => isAbsolute(path) && !path.includes("\0"), "nvd_env_file must be an absolute path").optional(),
});
export type SetupInput = z.infer<typeof SetupSchema>;

export const SETUP_FORM_PROPERTIES = {
  temp_dir: { type: "string", title: "Where should CDAS keep review files?", description: "Choose an absolute folder outside every reviewed repository. CDAS creates cache, workspaces and reports beneath it; logs go under cache/logs when enabled. Effective default: saved temp_dir, otherwise CDAS_TEMP_DIR, otherwise per-user application data. Leaving blank keeps the effective current value. With a user config file, a supplied path is saved in cdas-config.json and persists; app-default mode applies it for this server session only." },
  nvd_env_file: { type: "string", title: "Where is your NVD API key file?", description: "Enter the absolute path to an external nvd.env file containing NVD_API_KEY. CDAS reads the key for NVD lookups and never saves the key itself. NVD_API_KEY in the process environment takes precedence over this file; NVD_ENV_FILE overrides a saved file path. Leaving blank keeps the current environment or saved file setting; with neither, CDAS uses unauthenticated NVD access when online. No file is the default. With a user config file, a supplied path persists; app-default mode applies it for this server session only." },
  dependency_source: { type: "string", title: "How should CDAS obtain project dependencies?", description: "download_pinned (default): obtain and verify the project’s declared packages when an execution route needs them; ask_each_time: ask before obtaining packages; none: review source without setting up project dependencies. Packages already installed in the project folder are not used. Blank uses download_pinned. With a user config file the choice persists; app-default mode applies it for this server session only. This does not decide whether source review runs." , enum: [...DEPENDENCY_SOURCES] },
  downloads: { type: "string", title: "When may CDAS download files?", description: "ask_each_time (default): show the items and wait for approval; registry_only: fetch only from official registries when CDAS can enforce that restriction; never: fetch nothing and continue applicable source review with affected execution omitted. Blank uses ask_each_time. With a user config file the choice persists; app-default mode applies it for this server session only. Download approval is separate from build/test approval." , enum: [...DOWNLOAD_MODES] },
  image_setup: { type: "string", title: "When should CDAS prepare container images?", description: "CDAS currently prepares a needed environment image when build/test first requires it. on_first_use (default) does that. now is accepted and saved for compatibility, but currently behaves the same and does not prebuild at setup time. Blank uses on_first_use. With a user config file the value persists; app-default mode applies it for this server session only. Image downloads follow the separate downloads setting." , enum: [...IMAGE_SETUPS] },
  run_approval: { type: "string", title: "When may CDAS run a build or test?", description: "ask_each_time (default): request approval for each build/test; once_per_project: ask once per project; all_local_reviews: approve builds/tests for every local review. Blank uses ask_each_time. With a user config file the choice persists; app-default mode applies it for this server session only. CDAS_LOCAL_REVIEW=1/true overrides it to all_local_reviews. Source review and download approval are separate." , enum: [...RUN_APPROVALS] },
  logging: { type: "string", title: "Should CDAS write run logs?", description: "on (default): write plain-text activity/reason logs beneath cache/logs, one per day and retained 30 days; off: write none. Logs exclude file contents and credentials and do not stop reviews. Blank uses on. With a user config file the choice persists; app-default mode applies it for this server session only. CDAS_RUN_LOG=on/off overrides the saved choice." , enum: [...LOGGING_MODES] },
  toolchain_updates: { type: "string", title: "Allow automatic scanner toolchain updates?", description: "off (default): do not automatically check/apply scanner toolchain updates; on: allow CDAS to check for automatic updates. Blank uses off. With a user config file the choice persists; app-default mode applies it for this server session only." , enum: ["off", "on"] },
} satisfies Record<string, { type: "string"; title: string; description?: string; enum?: string[] }>;

export const SETUP_DEFAULTS = {
  dependency_source: "download_pinned",
  downloads: "ask_each_time",
  image_setup: "on_first_use",
  run_approval: "ask_each_time",
  logging: "on",
  toolchain_updates: "off",
} as const satisfies Omit<Required<SetupInput>, "compare_with_previous" | "nvd_env_file">;

export type SetupKey = keyof typeof SETUP_DEFAULTS;
export interface SetupValue { value: string; from: "user" | "default" }
export interface SetupReport {
  temp_dir: SetupValue | { value: null; from: "default" };
  cache_root: SetupValue | { value: null; from: "default" };
  dependency_source: SetupValue;
  downloads: SetupValue;
  image_setup: SetupValue;
  run_approval: SetupValue;
  logging: SetupValue;
  toolchain_updates: SetupValue;
}

export interface EffectiveSetup {
  dependency_source: (typeof DEPENDENCY_SOURCES)[number];
  downloads: (typeof DOWNLOAD_MODES)[number];
  image_setup: (typeof IMAGE_SETUPS)[number];
  run_approval: (typeof RUN_APPROVALS)[number];
  logging: (typeof LOGGING_MODES)[number];
  toolchain_updates: "off" | "on";
}

/** The environment variable CDAS_LOCAL_REVIEW keeps working and wins over the saved run_approval. */
export function effectiveSetup(setup: SetupInput | null | undefined, env: NodeJS.ProcessEnv = process.env): EffectiveSetup {
  const s = setup ?? {};
  const local = env.CDAS_LOCAL_REVIEW === "1" || env.CDAS_LOCAL_REVIEW === "true";
  return {
    dependency_source: s.dependency_source ?? SETUP_DEFAULTS.dependency_source,
    downloads: s.downloads ?? SETUP_DEFAULTS.downloads,
    image_setup: s.image_setup ?? SETUP_DEFAULTS.image_setup,
    logging: s.logging ?? SETUP_DEFAULTS.logging,
    toolchain_updates: s.toolchain_updates ?? SETUP_DEFAULTS.toolchain_updates,
    run_approval: local ? "all_local_reviews" : (s.run_approval ?? SETUP_DEFAULTS.run_approval),
  };
}

export function setupReport(setup: SetupInput | null | undefined, cacheRoot: string | null | undefined, env: NodeJS.ProcessEnv = process.env, tempDir?: string | null): SetupReport {
  const s = setup ?? {};
  const eff = effectiveSetup(setup, env);
  const configuredTemp = tempDir ?? env.CDAS_TEMP_DIR;
  const envLocal = env.CDAS_LOCAL_REVIEW === "1" || env.CDAS_LOCAL_REVIEW === "true";
  const pick = (k: SetupKey): SetupValue => ({ value: eff[k], from: s[k] !== undefined || (k === "run_approval" && envLocal) ? "user" : "default" });
  return {
    temp_dir: configuredTemp ? { value: configuredTemp, from: "user" } : { value: null, from: "default" },
    cache_root: cacheRoot ? { value: cacheRoot, from: "user" } : { value: null, from: "default" },
    dependency_source: pick("dependency_source"),
    downloads: pick("downloads"),
    image_setup: pick("image_setup"),
    run_approval: pick("run_approval"),
    logging: pick("logging"),
    toolchain_updates: pick("toolchain_updates"),
  };
}

/** Validates `set` with the same schema as the config file, merges it into the file's `setup` object and writes it. */
export function saveSetup(configPath: string, set: unknown): { ok: true; setup: SetupInput } | { ok: false; reason: string } {
  const parsed = SetupSchema.safeParse(set);
  if (!parsed.success) return { ok: false, reason: `setup value not accepted: ${parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ")}` };
  let cfg: Record<string, unknown> = {};
  if (existsSync(configPath)) {
    try { cfg = readJsonBounded(configPath) as Record<string, unknown>; } catch (e) { logSwallowed("setup.save_setup_failed", e, {}, "INFO");  return { ok: false, reason: "the config file is not valid JSON, so the setup was not saved" }; }
  } else cfg = { schema: "cdas.config.v1", memory_dir: resolve(dirname(configPath), "memory") };
  const prev = (typeof cfg.setup === "object" && cfg.setup !== null ? cfg.setup : {}) as SetupInput;
  const merged = { ...prev, ...parsed.data };
  cfg.setup = merged;
  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(configPath, JSON.stringify(cfg, null, 2), "utf8");
  return { ok: true, setup: merged };
}

export const SETUP_INSTRUCTIONS = [
  "CDAS Codebase Deep Analysis System. At the start of every AI session, call cdas_get_status with interactive_setup=true before reviewing a repository. If the client cannot display the setup form, ask the user for the missing settings listed by status and save answers with cdas_get_status and its `set` argument. Users can decline setup and proceed with defaults.",
  ...Object.entries(SETUP_FORM_PROPERTIES).map(([key, value]) => `${value.title} (${key}): ${value.description ?? ""}`),
  "Blank setup answers are not saved; current effective defaults or environment overrides remain in effect. With a user config file, supplied choices are saved in cdas-config.json and persist across sessions; in app-default mode they apply only to this server session. Source review can proceed without dependency downloads, container images, or build/test approval. Image preparation happens only when a build/test first needs an image; the saved image_setup value 'now' currently behaves like on_first_use and does not prebuild during setup.",
].join("\n");
