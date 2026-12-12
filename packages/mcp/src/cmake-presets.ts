import { posix } from "node:path";
import { z } from "zod";
import { cmakeCommands } from "@cdas/runner";

const nameSchema = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$/);
const documentation = { displayName: z.string().optional(), description: z.string().optional() };
const configuration = z.enum(["Debug", "Release", "RelWithDebInfo", "MinSizeRel"]);
const cacheValueSchema = z.union([
  z.boolean(),
  z.string(),
  z.strictObject({ type: z.enum(["BOOL", "STRING", "FILEPATH", "PATH", "INTERNAL"]).optional(), value: z.union([z.boolean(), z.string()]) }),
]);
const inheritsSchema = z.union([nameSchema, z.array(nameSchema).min(1).max(16)]);
const configureSchema = z.strictObject({
  ...documentation, name: nameSchema, hidden: z.literal(false).optional(),
  inherits: inheritsSchema.optional(),
  generator: z.literal("Unix Makefiles"), binaryDir: z.string().regex(/^\$\{sourceDir\}\/build(?:\/[A-Za-z0-9_][A-Za-z0-9_-]{0,79})*$/),
  cacheVariables: z.record(z.string(), cacheValueSchema).optional(),
});
const buildSchema = z.strictObject({
  ...documentation, name: nameSchema, configurePreset: nameSchema, hidden: z.literal(false).optional(),
  configuration: configuration.optional(), targets: z.union([nameSchema, z.array(nameSchema).min(1).max(32)]).optional(),
});
const testSchema = z.strictObject({
  ...documentation, name: nameSchema, configurePreset: nameSchema, hidden: z.literal(false).optional(),
  configuration: configuration.optional(), output: z.strictObject({ outputOnFailure: z.boolean().optional() }).optional(),
});
const candidate = z.looseObject({ name: nameSchema, hidden: z.boolean().optional() });
const related = candidate.extend({ configurePreset: nameSchema.optional() });
const documentSchema = z.strictObject({
  version: z.number().int().min(3).max(10), "$schema": z.string().optional(),
  cmakeMinimumRequired: z.strictObject({ major: z.number().int(), minor: z.number().int().optional(), patch: z.number().int().optional() }).optional(),
  configurePresets: z.array(candidate).max(64), buildPresets: z.array(related).max(64).optional(), testPresets: z.array(related).max(64).optional(),
});

function select<T extends { name: string; hidden?: boolean | undefined }>(presets: readonly T[], preferred?: string): T | undefined {
  const visible = presets.filter(preset => !preset.hidden);
  if (preferred) return visible.find(preset => preset.name === preferred) ?? visible.find(preset => preset.name === "cdas") ?? (visible.length === 1 ? visible[0] : undefined);
  return visible.find(preset => preset.name === "cdas") ?? (visible.length === 1 ? visible[0] : undefined);
}

function resolveConfigureInheritance(
  target: Record<string, unknown>,
  byName: ReadonlyMap<string, Record<string, unknown>>,
  visiting = new Set<string>(),
): Record<string, unknown> | null {
  const name = String(target.name ?? "");
  if (visiting.has(name)) return null;
  visiting.add(name);
  const rawInherits = target.inherits;
  const parentNames = typeof rawInherits === "string" ? [rawInherits] : Array.isArray(rawInherits) ? rawInherits.filter((v): v is string => typeof v === "string") : [];
  if (rawInherits !== undefined && !parentNames.length) return null;
  let merged: Record<string, unknown> = {};
  let mergedCache: Record<string, unknown> = {};
  for (const parentName of parentNames) {
    const parent = byName.get(parentName);
    if (!parent) return null;
    const resolvedParent = resolveConfigureInheritance(parent, byName, visiting);
    if (!resolvedParent) return null;
    const { hidden: _h, name: _n, inherits: _i, cacheVariables: parentCache, ...parentRest } = resolvedParent;
    merged = { ...merged, ...parentRest };
    if (parentCache && typeof parentCache === "object" && !Array.isArray(parentCache)) {
      mergedCache = { ...mergedCache, ...(parentCache as Record<string, unknown>) };
    }
  }
  visiting.delete(name);
  const { cacheVariables: ownCache, ...ownRest } = target;
  if (ownCache && typeof ownCache === "object" && !Array.isArray(ownCache)) {
    mergedCache = { ...mergedCache, ...(ownCache as Record<string, unknown>) };
  }
  return { ...merged, ...ownRest, ...(Object.keys(mergedCache).length ? { cacheVariables: mergedCache } : {}) };
}

function validateConfigurePreset(
  raw: Record<string, unknown>,
  byName: ReadonlyMap<string, Record<string, unknown>>,
  options: ReadonlySet<string>,
  buildPresets: readonly z.infer<typeof related>[],
  testPresets: readonly z.infer<typeof related>[],
  selectedPreset?: string,
): { ok: true; configure: z.infer<typeof configureSchema>; build: string | undefined; test: string | undefined } | { ok: false; reason: string } {
  const resolved = resolveConfigureInheritance(raw, byName);
  if (!resolved) return { ok: false, reason: "CMake configure preset has invalid or cyclic inherits" };
  const configure = configureSchema.safeParse(resolved);
  if (!configure.success) return { ok: false, reason: "Supply a single visible configure preset or one named cdas, with Unix Makefiles, a binaryDir under ${sourceDir}/build, and supported fields" };
  for (const [key, entry] of Object.entries(configure.data.cacheVariables ?? {})) {
    const setting = typeof entry === "object" && entry !== null ? entry.value : entry;
    const allowed = key === "CMAKE_BUILD_TYPE" ? configuration.safeParse(setting).success
      : key === "CMAKE_EXPORT_COMPILE_COMMANDS" ? (typeof setting === "boolean" || setting === "ON" || setting === "OFF")
        : options.has(key) && (typeof setting === "boolean" || setting === "ON" || setting === "OFF");
    if (!allowed) return { ok: false, reason: `CMake configure preset has an unsupported cache variable: ${key}` };
  }
  const relatedBuild = buildPresets.filter(preset => !preset.hidden && preset.configurePreset === configure.data.name);
  const relatedTest = testPresets.filter(preset => !preset.hidden && preset.configurePreset === configure.data.name);
  const build = buildSchema.optional().safeParse(select(relatedBuild, selectedPreset));
  const test = testSchema.optional().safeParse(select(relatedTest, selectedPreset));
  if (!build.success || !test.success || (relatedBuild.length && !build.data) || (relatedTest.length && !test.data)) {
    return { ok: false, reason: "Build or test presets for the selected configuration are unsupported or ambiguous; provide one or name it cdas" };
  }
  return { ok: true, configure: configure.data, build: build.data?.name, test: test.data?.name };
}

/** The repository selects a preset with `selectedPreset`, the name `cdas`, or by providing a sole visible preset.
 * CDAS only dispatches configurations whose generator, writable paths and fields it can verify. */
export function cmakePreset(manifest: string, read: (path: string) => string | null, selectedPreset?: string) {
  const dir = posix.dirname(manifest);
  const path = posix.join(dir, "CMakePresets.json");
  const reject = (reason: string) => ({ status: "unsupported" as const, path, reason });
  if (read(posix.join(dir, "CMakeUserPresets.json")) !== null) return reject("CMakeUserPresets.json is present and can change preset resolution; supply the shared configuration in CMakePresets.json");
  const text = read(path);
  if (text === null) {
    return selectedPreset ? reject(`CMake preset '${selectedPreset}' was requested, but ${path} is absent`) : { status: "absent" as const };
  }
  let value: unknown;
  try { value = JSON.parse(text); } catch { return reject("CMakePresets.json is invalid JSON"); }
  const result = documentSchema.safeParse(value);
  if (!result.success) return reject("CMakePresets.json uses an unsupported document shape or version");
  const { configurePresets, buildPresets = [], testPresets = [] } = result.data;
  if ([configurePresets, buildPresets, testPresets].some(presets => new Set(presets.map(preset => preset.name)).size !== presets.length)) return reject("CMakePresets.json has duplicate preset names");
  const byName = new Map(configurePresets.map(preset => [preset.name, preset as Record<string, unknown>]));
  const options = new Set(cmakeCommands(read(manifest) ?? "").filter(command => command.name === "option" && !command.conditional).map(command => command.args[0]).filter((name): name is string => typeof name === "string"));
  const visible = configurePresets.filter(preset => !preset.hidden);
  let chosen: z.infer<typeof candidate> | undefined;
  if (selectedPreset) {
    chosen = visible.find(preset => preset.name === selectedPreset);
    if (!chosen) return reject(`CMake configure preset '${selectedPreset}' was not found; available visible presets: ${visible.map(preset => preset.name).join(", ") || "(none)"}`);
  } else {
    chosen = visible.find(preset => preset.name === "cdas") ?? (visible.length === 1 ? visible[0] : undefined);
    if (!chosen && visible.length > 1) {
      const supported = visible.filter(preset => validateConfigurePreset(preset as Record<string, unknown>, byName, options, buildPresets, testPresets, preset.name).ok).map(preset => preset.name);
      if (supported.length > 0) {
        return {
          status: "ambiguous" as const,
          path,
          available: supported,
          reason: `CMakePresets.json declares multiple visible configure presets (${visible.map(preset => preset.name).join(", ")}); pass cmake_preset to select one (supported: ${supported.join(", ")})`,
        };
      }
      return reject("Supply a single visible configure preset or one named cdas, with Unix Makefiles, a binaryDir under ${sourceDir}/build, and supported fields");
    }
  }
  if (!chosen) return reject("Supply a single visible configure preset or one named cdas, with Unix Makefiles, a binaryDir under ${sourceDir}/build, and supported fields");
  const validated = validateConfigurePreset(chosen as Record<string, unknown>, byName, options, buildPresets, testPresets, selectedPreset);
  if (!validated.ok) return reject(validated.reason);
  return {
    status: "available" as const, path, dir, binary: posix.join(dir, validated.configure.binaryDir.slice("${sourceDir}/".length)),
    configure: validated.configure.name, build: validated.build, test: validated.test,
  };
}
