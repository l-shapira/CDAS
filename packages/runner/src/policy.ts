import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { hashJson, sha256Hex, logSwallowed } from "@cdas/core";
import { PYTHON_IMAGES } from "./python-images.js";
import { NODE_IMAGES } from "./node-images.js";
import { DOTNET_SDK_IMAGES, DOTNET_WINDOWS_2019_SDK_IMAGES, DOTNET_WINDOWS_SDK_IMAGES } from "./dotnet-images.js";
import { DEFAULT_SANDBOX, SANDBOX_CEILINGS, validateConfig, type SandboxConfig } from "./sandbox.js";

export { SANDBOX_CEILINGS };

/**
 * Repository sandbox policy loader (Stage 8a, user decision 2026-10-12).
 *
 * `.cdas/sandbox.json` in the reviewed repository is a declarative REQUEST for sandbox resources. It is untrusted input:
 * it can only choose among CDAS-approved images and tighten or set resource limits at or below CDAS-owned ceilings. It
 * can never weaken isolation: the network, user, mounts, capabilities, privileges, environment and the docker binary
 * are not configurable at all (the file is a strict object; any other field is UNSUPPORTED). Missing, unreadable,
 * malformed, unsupported or over-ceiling files all fail closed: no sandbox configuration results, so nothing runs.
 *
 * A loaded configuration proves nothing about containment. Execution still probes the daemon, the image digest and
 * every limit from inside the container (probeSandbox) before anything runs, and records that probe in the evidence.
 */

export const SANDBOX_CONFIG_SCHEMA = "cdas.sandbox_config.v1";
export const SANDBOX_CONFIG_PATH = ".cdas/sandbox.json";
export const SANDBOX_POLICY_VERSION = 1;
export const MAX_SANDBOX_CONFIG_BYTES = 16 * 1024;

/**
 * The only images repositories may select. CDAS-owned: widening this list is a CDAS code and review decision. Indices 0 and 1
 * are stable; the Python runtime images follow (python-images.ts). A Python image is used only when it equals the image the
 * repository's runtime declaration resolves to (python-runtime.ts). For Python this is the closest available runtime and
 * any difference from the declaration is recorded in the environment resolution.
 */
export const APPROVED_IMAGES: readonly string[] = [
  "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a",
  "cdas-scanners@sha256:6fd7cb1a9aa71cd1b3c67debf351b7967fcf4770d20a0986ee87c9f6901ee59f",
  ...PYTHON_IMAGES.map((p) => p.image),
  NODE_IMAGES[0]!.image,
  ...Object.values(DOTNET_SDK_IMAGES).map((image) => image.reference),
  ...Object.values(DOTNET_WINDOWS_SDK_IMAGES).map((image) => image.reference),
  ...Object.values(DOTNET_WINDOWS_2019_SDK_IMAGES).map((image) => image.reference),
];
export const DEFAULT_APPROVED_IMAGE = APPROVED_IMAGES[0]!;
export const CDAS_SCANNER_APPROVED_IMAGE = APPROVED_IMAGES[1]!;

/** Ceilings a repository may not exceed (more resources than this is weaker containment). */
const FIELDS = ["schema", "image", "memory_mb", "cpus", "pids", "tmpfs_mb"] as const;

export type SandboxConfigStatus = "CONFIGURED" | "MISSING" | "UNREADABLE" | "INVALID" | "UNSUPPORTED" | "WEAKER_THAN_POLICY";

export interface SandboxConfigProblem { code: Exclude<SandboxConfigStatus, "CONFIGURED">; message: string }

export interface LoadedSandboxConfig {
  schema: "cdas.sandbox_config_load.v1";
  status: SandboxConfigStatus;
  path: string;
  /** SHA-256 of the file bytes, or null when no file was read. */
  file_sha256: string | null;
  /** The effective configuration handed to the execution layer; null unless CONFIGURED. */
  config: SandboxConfig | null;
  policy_version: number;
  problems: SandboxConfigProblem[];
  note: string;
}

const NOTE = "A loaded configuration is a request, not proof of containment: the execution layer independently probes the daemon, "
  + "image digest and every limit before anything runs. Repositories cannot configure network, user, mounts, capabilities, "
  + "environment or the docker binary.";

function result(status: SandboxConfigStatus, path: string, sha: string | null, config: SandboxConfig | null, problems: SandboxConfigProblem[]): LoadedSandboxConfig {
  return { schema: "cdas.sandbox_config_load.v1", status, path, file_sha256: sha, config, policy_version: SANDBOX_POLICY_VERSION, problems, note: NOTE };
}

/** Pure: validate parsed JSON against the versioned schema and CDAS policy. */
export function compileSandboxConfig(raw: unknown, path: string, sha: string | null): LoadedSandboxConfig {
  const bad = (code: SandboxConfigProblem["code"], message: string): LoadedSandboxConfig => result(code, path, sha, null, [{ code, message }]);
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return bad("INVALID", `${path} must be a JSON object`);
  const o = raw as Record<string, unknown>;
  if (o.schema !== SANDBOX_CONFIG_SCHEMA)
    return bad(typeof o.schema === "string" ? "UNSUPPORTED" : "INVALID", `schema must be '${SANDBOX_CONFIG_SCHEMA}', got ${JSON.stringify(o.schema)}`);
  const extra = Object.keys(o).filter((k) => !(FIELDS as readonly string[]).includes(k)).sort();
  if (extra.length)
    return bad("UNSUPPORTED", `unsupported field(s) ${extra.map((k) => `'${k}'`).join(", ")}: only ${FIELDS.slice(1).join(", ")} are configurable; isolation settings are fixed by CDAS`);

  const num = (k: "memory_mb" | "cpus" | "pids" | "tmpfs_mb"): number | string => {
    const v = o[k];
    if (v === undefined) return DEFAULT_SANDBOX[k];
    return typeof v === "number" && Number.isFinite(v) && v > 0 ? v : `${k} must be a positive number`;
  };
  const memory_mb = num("memory_mb"), cpus = num("cpus"), pids = num("pids"), tmpfs_mb = num("tmpfs_mb");
  const typeErrors = [memory_mb, cpus, pids, tmpfs_mb].filter((v): v is string => typeof v === "string");
  if (o.image !== undefined && typeof o.image !== "string") typeErrors.push("image must be a string");
  if (typeErrors.length) return bad("INVALID", typeErrors.join("; "));

  const image = (o.image as string | undefined) ?? DEFAULT_APPROVED_IMAGE;
  if (!APPROVED_IMAGES.includes(image)) return bad("UNSUPPORTED", `image ${JSON.stringify(image)} is not in the CDAS approved image list (${APPROVED_IMAGES.length} entr${APPROVED_IMAGES.length === 1 ? "y" : "ies"})`);

  const want = { memory_mb: memory_mb as number, cpus: cpus as number, pids: pids as number, tmpfs_mb: tmpfs_mb as number };
  const over = (Object.keys(SANDBOX_CEILINGS) as (keyof typeof SANDBOX_CEILINGS)[]).filter((k) => want[k] > SANDBOX_CEILINGS[k]);
  if (over.length)
    return bad("WEAKER_THAN_POLICY", over.map((k) => `${k}=${want[k]} exceeds the CDAS ceiling ${SANDBOX_CEILINGS[k]}`).join("; "));

  const config: SandboxConfig = { ...DEFAULT_SANDBOX, image, ...want };
  const invalid = validateConfig(config);
  if (invalid.length) return bad("INVALID", invalid.join("; "));
  return result("CONFIGURED", path, sha, config, []);
}

/** Reads `<root>/.cdas/sandbox.json` (never a symlink, size-capped) and compiles it. Never throws for file problems. */
export function loadSandboxConfig(root: string): LoadedSandboxConfig {
  const path = SANDBOX_CONFIG_PATH;
  const abs = join(root, ".cdas", "sandbox.json");
  let st;
  try { st = lstatSync(abs); } catch (e) { logSwallowed("policy.load_sandbox_config_failed", e, {}, "INFO");  return result("MISSING", path, null, null, [{ code: "MISSING", message: `${path} not declared in repository. Stage 15 build and test execution (cdas_build, cdas_test) discovers and resolves its container environment automatically.` }]); }
  if (st.isSymbolicLink() || !st.isFile()) return result("UNREADABLE", path, null, null, [{ code: "UNREADABLE", message: `${path} is not a regular file (symlinks are never followed)` }]);
  if (st.size > MAX_SANDBOX_CONFIG_BYTES) return result("INVALID", path, null, null, [{ code: "INVALID", message: `${path} is ${st.size} bytes; the limit is ${MAX_SANDBOX_CONFIG_BYTES}` }]);
  let bytes: Buffer;
  try { bytes = readFileSync(abs); } catch (e) { logSwallowed("policy.load_sandbox_config_failed_2", e);  return result("UNREADABLE", path, null, null, [{ code: "UNREADABLE", message: `${path} cannot be read: ${(e as Error).message}` }]); }
  const sha = sha256Hex(bytes);
  let raw: unknown;
  try { raw = JSON.parse(bytes.toString("utf8").replace(/^﻿/, "")); } catch (e) { logSwallowed("policy.load_sandbox_config_failed_3", e, {}, "INFO");  return result("INVALID", path, sha, null, [{ code: "INVALID", message: `${path} is not valid JSON: ${(e as Error).message}` }]); }
  return compileSandboxConfig(raw, path, sha);
}

/** Stable identity of an effective configuration (for evidence). */
export const sandboxConfigHash = (c: SandboxConfig): string => hashJson(c);
