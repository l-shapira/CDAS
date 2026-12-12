import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE10_RULE_IDS, STAGE10_TOOL_IDS } from "./stage10-vocab.js";

const NATIVE_CONFIGS = [
  "CMakeLists.txt", "compile_commands.json", "Makefile", "vcpkg.json",
] as const;

const NATIVE_SOURCES = {
  include: ["**/*.cpp", "**/*.cc", "**/*.cxx", "**/*.hpp", "**/*.h"],
  exclude: ["**/build/**", "**/dist/**", "**/third_party/**"],
};

export const LIBFUZZER_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.LIBFUZZER,
  version: "1",
  kind: "deterministic",
  description: "Native C/C++ in-process fuzzing via libFuzzer inside the Stage 8 Docker sandbox.",
  rule_ids: [STAGE10_RULE_IDS.LIBFUZZER_FUZZ],
  evidence_kind: "static",
  tool: { package: "clang-libfuzzer", bin: "clang++" },
  applies_to: NATIVE_SOURCES,
  config: { any_of: [...NATIVE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 600_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export const AFLPP_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.AFLPP,
  version: "1",
  kind: "deterministic",
  description: "Native C/C++ coverage-guided fuzzing via AFL++ inside the Stage 8 Docker sandbox.",
  rule_ids: [STAGE10_RULE_IDS.AFLPP_FUZZ],
  evidence_kind: "static",
  tool: { package: "aflplusplus", bin: "afl-fuzz" },
  applies_to: NATIVE_SOURCES,
  config: { any_of: [...NATIVE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 600_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export const ASAN_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.ASAN,
  version: "1",
  kind: "deterministic",
  description: "AddressSanitizer (ASan) runtime memory safety check inside the Stage 8 Docker sandbox.",
  rule_ids: [STAGE10_RULE_IDS.ASAN_SANITIZER],
  evidence_kind: "static",
  tool: { package: "clang-asan", bin: "clang++" },
  applies_to: NATIVE_SOURCES,
  config: { any_of: [...NATIVE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export const UBSAN_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.UBSAN,
  version: "1",
  kind: "deterministic",
  description: "UndefinedBehaviorSanitizer (UBSan) undefined behavior checks inside the Stage 8 Docker sandbox.",
  rule_ids: [STAGE10_RULE_IDS.UBSAN_SANITIZER],
  evidence_kind: "static",
  tool: { package: "clang-ubsan", bin: "clang++" },
  applies_to: NATIVE_SOURCES,
  config: { any_of: [...NATIVE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export const TSAN_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.TSAN,
  version: "1",
  kind: "deterministic",
  description: "ThreadSanitizer (TSan) data race detection inside the Stage 8 Docker sandbox.",
  rule_ids: [STAGE10_RULE_IDS.TSAN_SANITIZER],
  evidence_kind: "static",
  tool: { package: "clang-tsan", bin: "clang++" },
  applies_to: NATIVE_SOURCES,
  config: { any_of: [...NATIVE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 300_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export interface SanitizerReport {
  sanitizer: "ASan" | "UBSan" | "TSan" | "libFuzzer" | "AFL++";
  defect_type: string;
  location?: { file: string; line: number; column: number } | undefined;
  stack_trace: string[];
}

export function parseSanitizerOutput(rawOutput: string): { observations: Observation[]; reports: SanitizerReport[] } {
  const observations: Observation[] = [];
  const reports: SanitizerReport[] = [];

  const lines = rawOutput.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;

    // AddressSanitizer
    const asanMatch = line.match(/==\d+==ERROR: AddressSanitizer:\s*([a-zA-Z0-9_-]+)/);
    if (asanMatch) {
      const defect = asanMatch[1]!;
      const stack: string[] = [];
      let loc: { file: string; line: number; column: number } | undefined;

      for (let j = i + 1; j < Math.min(lines.length, i + 20); j++) {
        const frame = lines[j]!.trim();
        if (frame.startsWith("#")) {
          stack.push(frame);
          const frameMatch = frame.match(/#\d+\s+0x[0-9a-f]+\s+in\s+([^\s]+)\s+([^\s:]+):(\d+):?(\d+)?/i);
          if (frameMatch && !loc) {
            loc = { file: frameMatch[2]!, line: parseInt(frameMatch[3]!, 10), column: frameMatch[4] ? parseInt(frameMatch[4], 10) : 1 };
          }
        } else if (frame.startsWith("==") || frame.startsWith("SUMMARY:")) {
          break;
        }
      }

      reports.push({ sanitizer: "ASan", defect_type: defect, location: loc, stack_trace: stack });
      observations.push({
        rule: `ASAN-${defect.toUpperCase()}`,
        severity: "error",
        message: `AddressSanitizer violation: ${defect}${loc ? ` at ${loc.file}:${loc.line}` : ""}`,
        location: loc ? { path: loc.file, line: loc.line, column: loc.column } : null,
      });
    }

    // UndefinedBehaviorSanitizer
    const ubsanMatch = line.match(/(.+?):(\d+):(\d+):\s+runtime error:\s+(.+)/);
    if (ubsanMatch) {
      const [, file, lineNum, colNum, errText] = ubsanMatch;
      const loc = { file: file!, line: parseInt(lineNum!, 10), column: parseInt(colNum!, 10) };
      reports.push({ sanitizer: "UBSan", defect_type: errText!, location: loc, stack_trace: [line] });
      observations.push({
        rule: "UBSAN-UNDEFINED-BEHAVIOR",
        severity: "error",
        message: `UBSan runtime error: ${errText} at ${loc.file}:${loc.line}`,
        location: { path: loc.file, line: loc.line, column: loc.column },
      });
    }

    // ThreadSanitizer
    const tsanMatch = line.match(/WARNING: ThreadSanitizer:\s*([a-zA-Z0-9_-]+)/);
    if (tsanMatch) {
      const defect = tsanMatch[1]!;
      reports.push({ sanitizer: "TSan", defect_type: defect, stack_trace: [line] });
      observations.push({
        rule: `TSAN-${defect.toUpperCase()}`,
        severity: "error",
        message: `ThreadSanitizer detected ${defect}`,
        location: null,
      });
    }

    // libFuzzer crash
    const fuzzerMatch = line.match(/==\d+==\s+ERROR:\s+libFuzzer:\s+(.+)/);
    if (fuzzerMatch) {
      const defect = fuzzerMatch[1]!;
      reports.push({ sanitizer: "libFuzzer", defect_type: defect, stack_trace: [line] });
      observations.push({
        rule: "LIBFUZZER-CRASH",
        severity: "error",
        message: `libFuzzer crash: ${defect}`,
        location: null,
      });
    }
  }

  return { observations, reports };
}

function makeSanitizerAdapter(sensor_id: string, name: string): SensorAdapter {
  return {
    sensor_id,
    batchable: false,
    args: (_m, config, targets) => ["-fsanitize=address,undefined", "-g", "--", config, ...targets],
    interpret(exec, input): Interpretation {
      const trust = processTrust(name, exec, [0], input.timeoutMs);
      if (trust.length) return { trust, coverage: [], observations: [] };
      const { observations } = parseSanitizerOutput(exec.stdout + "\n" + exec.stderr);
      return { trust: [], coverage: [], observations };
    },
  };
}

export const libFuzzerAdapter = makeSanitizerAdapter(LIBFUZZER_MANIFEST.sensor_id, "libfuzzer");
export const aflppAdapter = makeSanitizerAdapter(AFLPP_MANIFEST.sensor_id, "afl++");
export const asanAdapter = makeSanitizerAdapter(ASAN_MANIFEST.sensor_id, "asan");
export const ubsanAdapter = makeSanitizerAdapter(UBSAN_MANIFEST.sensor_id, "ubsan");
export const tsanAdapter = makeSanitizerAdapter(TSAN_MANIFEST.sensor_id, "tsan");
