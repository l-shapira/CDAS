import { createHash } from "node:crypto";
import { opendirSync, writeFileSync } from "node:fs";
import { join, posix } from "node:path";
import { z } from "zod";
import { readDedeBytes, safeDirectory } from "./dede-storage.js";
import type { Stage15Command } from "./environment-execution.js";

const DOCUMENT_LIMIT = 1024 * 1024;
const METADATA_LIMIT = 8 * 1024 * 1024;
const MAX_TARGETS = 64;
const MAX_TRANSLATION_UNITS = 16;
const leaf = z.string().regex(/^[\w.+-]+\.json$/).max(255);
const targetRef = z.object({ id: z.string().max(1024), jsonFile: leaf });
const indexSchema = z.object({ cmake: z.object({ generator: z.object({ name: z.string().max(256), multiConfig: z.boolean().optional() }) }).optional(), reply: z.object({ "codemodel-v2": z.object({ jsonFile: leaf, version: z.object({ major: z.literal(2) }) }) }) });
const codemodelSchema = z.object({
  paths: z.object({ source: z.string(), build: z.string() }),
  configurations: z.array(z.object({ name: z.string().max(256), targets: z.array(targetRef).max(MAX_TARGETS) })).max(8),
});
const targetSchema = z.object({
  id: z.string().max(1024), name: z.string().max(512), type: z.string().max(128),
  sources: z.array(z.object({ path: z.string().max(4096), isGenerated: z.boolean().optional() })).max(2048).optional(),
  dependencies: z.array(z.object({ id: z.string().max(1024) })).max(MAX_TARGETS).optional(),
});
const compilationSchema = z.array(z.object({
  directory: z.string().max(4096), file: z.string().max(4096),
  command: z.string().max(64 * 1024).optional(), arguments: z.array(z.string().max(4096)).max(2048).optional(),
  output: z.string().max(4096).optional(),
})).max(2048);

interface ConfigurePaths { source: string; build: string }
export interface CmakeObservation {
  unit_ids: string[];
  command: string;
  source_binding: string;
  command_index: number;
  recipe: string;
  execution_image: string;
  status: "OBSERVED" | "CONFIGURE_FAILED" | "CONFIGURE_NOT_RUN" | "METADATA_UNAVAILABLE";
  reason: string | null;
  codemodel_sha256?: string;
  generator?: { name: string; multiConfig?: boolean | undefined };
  preset?: string;
  project_paths?: ConfigurePaths;
  native_capabilities?: Array<{ name: string; status: "CONFIGURE_SATISFIED"; manifest: string }>;
  configurations?: Array<{ name: string; targets: Array<{ name: string; id: string; type: string; sources: Array<{ path: string; ownership: "BOUND_SOURCE" | "GENERATED" | "OUTSIDE_BOUND_SOURCE" }>; dependencies: string[] }> }>;
  compilation?: {
    status: "OBSERVED" | "MISSING_COMPILE_CONTEXT" | "INVALID_COMPILE_CONTEXT";
    digest: string | null; paths: string[]; contexts?: Array<{ path: string; directory: string; command_digest: string | null; output: string | null }>; uncovered: Array<{ path: string; reason: string }>;
    semantic?: { analyzer: string | null; status: string; processed: string[]; reasons: string[]; command?: string[] };
  };
}

export function cmakeConfigurePaths(command: Stage15Command): ConfigurePaths | undefined {
  if (command.executable !== "cmake" || command.args[0] !== "-S" || command.args[2] !== "-B") return undefined;
  const source = command.args[1];
  const build = command.args[3];
  const workspacePath = (path: string) => path.length <= 1024 && !posix.isAbsolute(path) && !path.includes("\\") && !path.includes(":") && !path.split("/").includes("..");
  if (source && build && build !== "." && workspacePath(source) && workspacePath(build)) return { source, build };
}

export function requestCmakeCodemodel(workspace: string, paths: ConfigurePaths): void {
  const query = safeDirectory(join(workspace, paths.build, ".cmake", "api", "v1", "query"), true, 0o755);
  writeFileSync(join(query, "codemodel-v2"), "", { flag: "wx" });
}

const sha = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
function inWork(path: string, base: string): string | null {
  if (path.includes("\\") || path.includes("\0")) return null;
  const absolute = posix.resolve(base, path);
  return absolute === "/work" ? "." : absolute.startsWith("/work/") ? absolute.slice("/work/".length) : null;
}

export function observeCmakeConfiguration(workspace: string, paths: ConfigurePaths,
  binding: ReadonlyMap<string, string>, context: Omit<CmakeObservation, "status" | "reason" | "configurations" | "compilation" | "codemodel_sha256">): CmakeObservation {
  const sourceDir = posix.resolve("/work", paths.source);
  const buildDir = posix.resolve("/work", paths.build);
  let remaining = METADATA_LIMIT;
  const read = (path: string) => {
    const content = readDedeBytes(workspace, path, Math.min(DOCUMENT_LIMIT, remaining));
    remaining -= content.length;
    return content;
  };
  const json = (path: string): unknown => JSON.parse(read(path).toString("utf8"));
  const observation: CmakeObservation = { ...context, project_paths: paths, status: "OBSERVED", reason: null };
  try {
    const reply = safeDirectory(join(workspace, paths.build, ".cmake", "api", "v1", "reply"));
    const dir = opendirSync(reply);
    let latest: string | null = null;
    try {
      for (let i = 0;; i++) {
        const entry = dir.readSync();
        if (entry === null) break;
        if (i >= 512) throw new Error("CMake reply directory exceeds the entry limit");
        if (entry.isFile() && /^index-[\w.-]+\.json$/.test(entry.name) && (latest === null || latest < entry.name)) latest = entry.name;
      }
    } finally { dir.closeSync(); }
    if (!latest) throw new Error("CMake did not publish a reply index");
    const index = indexSchema.parse(json(join(reply, latest)));
    const ref = index.reply["codemodel-v2"];
    if (index.cmake) observation.generator = index.cmake.generator;
    const modelBytes = read(join(reply, ref.jsonFile));
    const model = codemodelSchema.parse(JSON.parse(modelBytes.toString("utf8")));
    if (model.paths.source !== sourceDir || model.paths.build !== buildDir) throw new Error("CMake reply paths differ from the executed configuration");
    const configuredTargets = model.configurations.reduce((count, item) => count + item.targets.length, 0);
    if (configuredTargets > MAX_TARGETS) throw new Error("CMake codemodel exceeds the target limit");
    observation.configurations = model.configurations.map(config => ({
      name: config.name, targets: config.targets.map(target => {
        const detail = targetSchema.parse(json(join(reply, target.jsonFile)));
        if (target.id !== detail.id) throw new Error("CMake target identity differs from reply index");
        return { id: detail.id, name: detail.name, type: detail.type,
          sources: (detail.sources ?? []).map(source => {
            const path = inWork(source.path, sourceDir);
            return { path: path ?? "<outside workspace>", ownership: source.isGenerated ? "GENERATED" : path && binding.has(path) ? "BOUND_SOURCE" : "OUTSIDE_BOUND_SOURCE" };
          }), dependencies: (detail.dependencies ?? []).map(dependency => dependency.id) };
      }),
    }));
    observation.codemodel_sha256 = sha(modelBytes);
  } catch (error) {
    observation.status = "METADATA_UNAVAILABLE";
    observation.reason = error instanceof z.ZodError ? "CMake reply differs from the supported File API shape" : "CMake target metadata is missing, oversized, unsafe, or inconsistent with this configuration";
  }
  let digest: string | null = null;
  try {
    const bytes = read(join(workspace, paths.build, "compile_commands.json"));
    digest = sha(bytes);
    const entries = compilationSchema.parse(JSON.parse(bytes.toString("utf8")));
    const counts = new Map<string, number>();
    const contexts: NonNullable<NonNullable<CmakeObservation["compilation"]>["contexts"]> = [];
    const uncovered: Array<{ path: string; reason: string }> = [];
    for (const entry of entries) {
      const directory = inWork(entry.directory, "/work");
      const path = directory === null ? null : inWork(entry.file, entry.directory);
      if (!path || directory === null || !binding.has(path) || !/\.(?:cpp|cxx|cc|c\+\+|c)$/i.test(path)) {
        uncovered.push({ path: path ?? "<outside workspace>", reason: "Translation unit is generated, unsupported, or outside the bound source" });
        continue;
      }
      counts.set(path, (counts.get(path) ?? 0) + 1);
      if (contexts.length < 256) {
        const command = entry.arguments ?? entry.command;
        contexts.push({ path, directory, command_digest: command ? sha(Buffer.from(JSON.stringify(command))) : null,
          output: entry.output ? inWork(entry.output, entry.directory) : null });
      }
    }
    const eligible: string[] = [];
    for (const [path, count] of counts) {
      if (count !== 1 || eligible.length >= MAX_TRANSLATION_UNITS) {
        uncovered.push({ path, reason: count !== 1 ? "Multiple compile contexts for this translation unit" : "Translation unit analysis budget exceeded" });
        continue;
      }
      try {
        if (sha(read(join(workspace, path))) !== binding.get(path)) throw new Error("Source digest differs");
        eligible.push(path);
      } catch { uncovered.push({ path, reason: "Workspace source differs from the bound source or could not be verified" }); }
    }
    observation.compilation = { status: "OBSERVED", digest, paths: eligible, contexts, uncovered };
  } catch {
    observation.compilation = { status: digest ? "INVALID_COMPILE_CONTEXT" : "MISSING_COMPILE_CONTEXT", digest, paths: [], uncovered: [] };
  }
  return observation;
}
