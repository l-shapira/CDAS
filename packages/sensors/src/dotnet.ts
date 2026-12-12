import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { DEFAULT_LIMITS, hashJson, checkedSpawnSync, type Limits } from "@cdas/core";
import { computeBinding, type ScopeSpec } from "@cdas/store";
import { CONTAINMENT_UNAVAILABLE } from "./sensor.js";

/**
 * Stage 5 .NET execution interfaces (user decision 2026-10-10: syntax-only now; build/semantic work NOT_PERFORMED).
 *
 * `dotnet build` / `dotnet test` evaluate and run reviewed-repository MSBuild targets, analyzers, source generators and
 * test code. SecurityCodeScan, Meziantou.Analyzer and AsyncFixer run inside that compilation. Until the Stage 8 sandbox
 * provides verified containment none of it may execute, so:
 *  - the wrappers below exist as the contract (inputs, planned argv, result schema) and ALWAYS refuse with the stable
 *    prefix CONTAINMENT_UNAVAILABLE; there is no code path that spawns `dotnet build|test`;
 *  - the third-party analyzers are registered as deferred sensors: availability recorded, never acquired, never run.
 * The only .NET process CDAS starts in Stage 5 is its own syntax-only helper (repo-intel/csharp.ts) and the SDK probe
 * below, whose working directory is CDAS's own tree (never the reviewed repository).
 */

export const DEFERRED_SENSOR_SCHEMA = "cdas.deferred_sensor.v1";
export const DOTNET_COMMAND_RESULT_SCHEMA = "cdas.dotnet_command_result.v1";
export const DOTNET_TOOL_ID = "cdas.sensors.dotnet@stage-5";

const Id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/).max(200);

export const DeferredSensorSchema = z.strictObject({
  schema: z.literal(DEFERRED_SENSOR_SCHEMA),
  sensor_id: Id,
  kind: z.literal("deterministic"),
  description: z.string().min(1),
  rule_ids: z.array(Id).min(1),
  ecosystem: z.enum(["nuget", "npm", "pypi", "codeql"]),
  /** Package id of the analyzer in its ecosystem; `null` for commands that are not packages. */
  package: z.string().nullable(),
  /** Never pinned or downloaded in Stage 5. */
  version: z.null(),
  acquisition: z.literal("NOT_ACQUIRED"),
  applies_to: z.strictObject({ include: z.array(z.string()).min(1), exclude: z.array(z.string()) }),
  requires: z.literal("STAGE_8_SANDBOX"),
  /** Status of every run request until containment exists. */
  status: z.literal("NOT_PERFORMED"),
  required: z.boolean(),
});
export type DeferredSensor = z.infer<typeof DeferredSensorSchema>;

const csSources = { include: ["**/*.cs"], exclude: ["**/obj/**", "**/bin/**"] };
const def = (sensor_id: string, description: string, rule_ids: string[], pkg: string | null, applies_to: DeferredSensor["applies_to"], required: boolean): DeferredSensor =>
  DeferredSensorSchema.parse({
    schema: DEFERRED_SENSOR_SCHEMA, sensor_id, kind: "deterministic", description, rule_ids, ecosystem: "nuget", package: pkg,
    version: null, acquisition: "NOT_ACQUIRED", applies_to, requires: "STAGE_8_SANDBOX", status: "NOT_PERFORMED", required,
  });

/** Registered, deferred C# sensors. Order is fixed (it is part of the registry hash). */
export const DEFERRED_DOTNET_SENSORS: readonly DeferredSensor[] = Object.freeze([
  def("cdas.csharp.dotnet-build", "dotnet build of the reviewed solution/projects (compilation diagnostics as SARIF via /p:ErrorLog).", ["CDAS-CS-BUILD-001"], null,
    { include: ["**/*.sln", "**/*.slnx", "**/*.csproj"], exclude: [] }, true),
  def("cdas.csharp.dotnet-test", "dotnet test of the reviewed test projects.", ["CDAS-CS-TEST-001"], null,
    { include: ["**/*.csproj"], exclude: [] }, true),
  def("cdas.csharp.securitycodescan", "SecurityCodeScan Roslyn analyzer (injection, XSS, CSRF, weak crypto patterns) over the compilation.", ["CDAS-CS-SCS-001"], "SecurityCodeScan.VS2019",
    csSources, false),
  def("cdas.csharp.meziantou", "Meziantou.Analyzer Roslyn analyzer (API misuse, security and performance rules) over the compilation.", ["CDAS-CS-MEZ-001"], "Meziantou.Analyzer",
    csSources, false),
  def("cdas.csharp.asyncfixer", "AsyncFixer Roslyn analyzer (async/await misuse) over the compilation.", ["CDAS-CS-ASYNC-001"], "AsyncFixer",
    csSources, false),
]);

/** Bind into evidence so a change to the deferred-sensor set invalidates anything that depended on it. */
export const deferredDotnetSensorsHash = (): string => hashJson(DEFERRED_DOTNET_SENSORS);

/* ---------- SDK availability (a fact about this machine, recorded, never used to run repository code) ---------- */

export const SdkAvailabilitySchema = z.strictObject({
  status: z.enum(["AVAILABLE", "UNAVAILABLE"]),
  sdks: z.array(z.string()),
  reason: z.string().nullable(),
});
export type SdkAvailability = z.infer<typeof SdkAvailabilitySchema>;

/** `dotnet --list-sdks` with CDAS's own directory as the working directory, so no repository global.json applies. */
export function probeDotnetSdk(env: NodeJS.ProcessEnv = process.env): SdkAvailability {
  const dotnet = env.CDAS_DOTNET !== undefined && env.CDAS_DOTNET !== "" ? env.CDAS_DOTNET : "dotnet";
  const clean: NodeJS.ProcessEnv = { DOTNET_NOLOGO: "1", DOTNET_CLI_TELEMETRY_OPTOUT: "1" };
  for (const k of ["PATH", "Path", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "DOTNET_ROOT", "HOME"]) if (env[k] !== undefined) clean[k] = env[k];
  const r = checkedSpawnSync("dotnet.probe_sdk", "listing installed .NET SDKs", dotnet, ["--list-sdks"], { cwd: dirname(fileURLToPath(import.meta.url)), env: clean, timeout: 30_000, retryOnTimeout: true });
  if (!r.ok) return { status: "UNAVAILABLE", sdks: [], reason: r.explanation };
  const sdks = r.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).sort();
  return sdks.length ? { status: "AVAILABLE", sdks, reason: null } : { status: "UNAVAILABLE", sdks: [], reason: "no .NET SDK is installed" };
}

/* ---------- command wrappers (contract only: they refuse) ---------- */

export type DotnetCommand = "build" | "test";

export const DotnetCommandResultSchema = z.strictObject({
  schema: z.literal(DOTNET_COMMAND_RESULT_SCHEMA),
  command: z.enum(["build", "test"]),
  status: z.literal("NOT_PERFORMED"),
  /** First reason always starts with CONTAINMENT_UNAVAILABLE. */
  reasons: z.array(z.string().min(1)).min(1),
  executed: z.literal(false),
  containment: z.literal("NOT_EXECUTED"),
  subject_hash: z.string().regex(/^[0-9a-f]{64}$/),
  targets: z.array(z.strictObject({ path: z.string(), kind: z.enum(["solution", "project"]), test_project: z.boolean() })),
  /** What would run once containment exists. Recorded, never executed. */
  planned: z.array(z.strictObject({ argv: z.array(z.string()), working_directory: z.string() })),
  sdk: SdkAvailabilitySchema,
  deferred_sensors: z.array(z.string()),
  tool: z.string(),
});
export type DotnetCommandResult = z.infer<typeof DotnetCommandResultSchema>;

const TOOL = "cdas.dotnet";

/** Bind the subject (source only) and return the refusal for a build/test request. Throws only the store's typed errors. */
export function refuseDotnetCommand(root: string, command: DotnetCommand, opts: { deny?: readonly string[]; limits?: Limits; probe?: () => SdkAvailability } = {}): DotnetCommandResult {
  const limits = opts.limits ?? DEFAULT_LIMITS;
  const scope: ScopeSpec = { allow: ["**"], deny: ["node_modules/", "**/node_modules/", ...(opts.deny ?? [])], tools: [TOOL] };
  const binding = computeBinding({
    root, scope, limits, env: {},
    components: { rule_set: deferredDotnetSensorsHash(), policy: "none", context: "none", config: hashJson({ tool: DOTNET_TOOL_ID, command }) },
    tools: [{ name: "cdas.sensors.dotnet", version: DOTNET_TOOL_ID }],
  });
  const paths = binding.files.map((f) => f.path).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const solutions = paths.filter((p) => /\.(sln|slnx)$/i.test(p));
  const projects = paths.filter((p) => /\.csproj$/i.test(p));
  const isTest = (p: string): boolean => /(^|\/)tests?\//i.test(p) || /[._-]tests?\.csproj$/i.test(p);
  // Prefer solutions; a project covered by no solution is listed on its own (membership is not evaluated).
  const targets = [
    ...solutions.map((p) => ({ path: p, kind: "solution" as const, test_project: false })),
    ...projects.map((p) => ({ path: p, kind: "project" as const, test_project: isTest(p) })),
  ];
  const planned = (command === "test" ? targets.filter((t) => t.kind === "project" && t.test_project) : solutions.length ? targets.filter((t) => t.kind === "solution") : targets)
    .map((t) => ({
      argv: command === "build"
        ? ["dotnet", "build", t.path, "--nologo", "-c", "Release", "-p:ErrorLog=build.sarif%2Cversion%3D2.1"]
        : ["dotnet", "test", t.path, "--nologo", "-c", "Release", "--logger", "trx"],
      working_directory: ".",
    }));
  const sdk = (opts.probe ?? probeDotnetSdk)();
  const reasons = [
    `${CONTAINMENT_UNAVAILABLE}: dotnet ${command} would evaluate and execute reviewed-repository MSBuild targets, analyzers, source generators${command === "test" ? " and test code" : ""}; execution is prohibited until the Stage 8 sandbox provides verified containment`,
    targets.length === 0 ? "no .sln, .slnx or .csproj is bound in scope: nothing would be targeted" : `${targets.length} target(s) bound; none was executed`,
    sdk.status === "AVAILABLE" ? `.NET SDK available on this machine: ${sdk.sdks.length} installed (recorded only)` : `.NET SDK unavailable: ${sdk.reason}`,
  ];
  return DotnetCommandResultSchema.parse({
    schema: DOTNET_COMMAND_RESULT_SCHEMA, command, status: "NOT_PERFORMED", reasons, executed: false, containment: "NOT_EXECUTED",
    subject_hash: binding.subject_hash, targets, planned, sdk, deferred_sensors: DEFERRED_DOTNET_SENSORS.map((s) => s.sensor_id), tool: DOTNET_TOOL_ID,
  });
}
