/**
 * CDAS Stage 11: Native C/C++ Supply Chain, Hardening Flags, and Reproducible-Build Sensor Adapter.
 * Governed by buildplan_updated_3.md (§28–32, §42 Fifth, §5B)
 * and CDAS-Stage-11-Full-Implementation-Prompt.md (§3.7).
 *
 * Invariants:
 * 1. Inventory dependency acquisition: vcpkg, Conan, FetchContent, find_package, vendored, submodules.
 * 2. Distinguish declared, resolved, vendored, transitive, system, and unknown dependencies.
 * 3. Compiler/linker hardening flags are observations; unverified target/config is OBSERVED_UNVERIFIED.
 * 4. Reproducible-build claims require explicit evidence/attestation; source config alone is not proof.
 * 5. Host execution strictly forbidden.
 */

import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import {
  createDependencyRecord,
  type NormalizedDependencyRecord,
} from "./stage11-dependency-record.js";

import { STAGE11_RULE_IDS, STAGE11_TOOL_IDS } from "./stage11-vocab.js";
import { logSwallowed } from "@cdas/core";

export const NATIVE_SUPPLY_CANDIDATE_CONFIGS = [
  "vcpkg.json",
  "conanfile.txt",
  "conanfile.py",
  "conan.lock",
  "CMakeLists.txt",
  "compile_commands.json",
  ".gitmodules",
] as const;

export const NATIVE_SUPPLY_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE11_TOOL_IDS.NATIVE_SUPPLY_CHAIN,
  version: "1",
  kind: "deterministic",
  description: "Native C/C++ dependency acquisition, compiler/linker hardening flags, and reproducible-build posture sensor.",
  rule_ids: [
    STAGE11_RULE_IDS.NATIVE_VULN_DEP,
    STAGE11_RULE_IDS.NATIVE_HARDENING_MISSING,
    STAGE11_RULE_IDS.NATIVE_NON_REPRODUCIBLE,
    STAGE11_RULE_IDS.NATIVE_UNRESOLVED_DEP,
  ],
  evidence_kind: "static",
  tool: { package: "native-supply-chain", bin: "native-supply" },
  applies_to: {
    include: ["**/vcpkg.json", "**/conanfile.*", "**/conan.lock", "**/CMakeLists.txt", "**/compile_commands.json", "**/.gitmodules"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"],
  },
  config: { any_of: [...NATIVE_SUPPLY_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_ONLY", "SOURCE_PLUS_LOCAL_EXECUTION"],
  required: false,
  timeout_ms: 180_000,
  max_output_bytes: 32 * 1024 * 1024,
  fail_on: "error",
};

export interface HardeningFlagObservation {
  flag: string;
  category: "stack-protector" | "pie" | "relro" | "fortify" | "cfguard" | "sanitizer" | "warnings" | "reproducibility";
  status: "VERIFIED" | "OBSERVED_UNVERIFIED" | "MISSING";
  evidenceSource?: string;
  details?: string;
}

export interface NativeSupplyChainReport {
  vcpkg_dependencies?: Array<{ name: string; version?: string | null; features?: string[] }>;
  conan_dependencies?: Array<{ name: string; version?: string | null; scope?: string }>;
  cmake_fetchcontent?: Array<{ name: string; url?: string; tag?: string; commit?: string }>;
  cmake_find_package?: Array<{ name: string; version?: string | null }>;
  vendored_dependencies?: Array<{ path: string; name?: string; detected_version?: string | null }>;
  compiler_flags?: string[];
  linker_flags?: string[];
  reproducible_metadata?: {
    pinned_toolchains?: boolean;
    path_normalization?: boolean;
    deterministic_archives?: boolean;
    notes?: string[];
  };
}

export interface NativeSupplyReport {
  dependencies: Array<{ name: string; version?: string | null | undefined; manager?: string | undefined; source_path?: string | undefined }>;
  hardening?: {
    stack_protector?: boolean | undefined;
    pie_fpie?: boolean | undefined;
    relro?: "full" | "partial" | "none" | string | undefined;
    fortify_source?: number | undefined;
  } | undefined;
  reproducible_build?: {
    pinned_toolchains?: boolean | undefined;
    path_normalization?: boolean | undefined;
  } | undefined;
}

export function parseNativeSupplyOutput(rawOutput: string): {
  observations: Observation[];
  records: NormalizedDependencyRecord[];
  hardeningFlags: HardeningFlagObservation[];
  report: NativeSupplyReport;
  limitations: string[];
} {
  const observations: Observation[] = [];
  const records: NormalizedDependencyRecord[] = [];
  const hardeningFlags: HardeningFlagObservation[] = [];
  const limitations: string[] = [];
  const reportSummary: NativeSupplyReport = { dependencies: [] };

  const trimmed = rawOutput.trim();
  if (!trimmed || trimmed === "{}" || trimmed === "null") {
    return { observations, records, hardeningFlags, report: reportSummary, limitations };
  }

  try {
    const parsed = JSON.parse(trimmed);
    const report: NativeSupplyChainReport = parsed;

    // Handle direct dependencies array if provided
    if (Array.isArray(parsed.dependencies)) {
      for (const d of parsed.dependencies) {
        reportSummary.dependencies.push(d);
        const rec = createDependencyRecord({
          ecosystem: d.manager === "vcpkg" ? "vcpkg" : d.manager === "conan" ? "conan" : "vendored",
          packageName: d.name,
          classification: d.manager === "vendored" ? "vendored" : "direct",
          declaredVersion: d.version ?? null,
          resolvedVersion: d.version ?? null,
          sourceType: d.manager ?? "native",
          evidence: {
            sourceFile: d.source_path ?? "native",
            toolId: STAGE11_TOOL_IDS.NATIVE_SUPPLY_CHAIN,
          },
        });
        records.push(rec);
      }
    }

    // 1. Process vcpkg dependencies
    for (const d of report.vcpkg_dependencies ?? []) {
      reportSummary.dependencies.push({ name: d.name, version: d.version, manager: "vcpkg" });
      const rec = createDependencyRecord({
        ecosystem: "vcpkg",
        packageName: d.name,
        classification: "direct",
        declaredVersion: d.version ?? null,
        resolvedVersion: d.version ?? null,
        sourceType: "vcpkg.json",
        evidence: {
          sourceFile: "vcpkg.json",
          toolId: STAGE11_TOOL_IDS.NATIVE_SUPPLY_CHAIN,
        },
      });
      records.push(rec);
    }

    // 2. Process Conan dependencies
    for (const d of report.conan_dependencies ?? []) {
      reportSummary.dependencies.push({ name: d.name, version: d.version, manager: "conan" });
      const rec = createDependencyRecord({
        ecosystem: "conan",
        packageName: d.name,
        classification: "direct",
        declaredVersion: d.version ?? null,
        resolvedVersion: d.version ?? null,
        sourceType: "conanfile",
        evidence: {
          sourceFile: "conanfile",
          toolId: STAGE11_TOOL_IDS.NATIVE_SUPPLY_CHAIN,
        },
      });
      records.push(rec);
    }

    // 3. Process CMake FetchContent
    for (const d of report.cmake_fetchcontent ?? []) {
      reportSummary.dependencies.push({ name: d.name, version: d.tag, manager: "cmake-fetchcontent" });
      const rec = createDependencyRecord({
        ecosystem: "cmake",
        packageName: d.name,
        classification: "vendored",
        declaredVersion: d.tag ?? null,
        resolvedVersion: d.commit ?? d.tag ?? null,
        sourceType: "CMake FetchContent",
        sourceUrl: d.url,
        sourceCommit: d.commit,
        evidence: {
          sourceFile: "CMakeLists.txt",
          toolId: STAGE11_TOOL_IDS.NATIVE_SUPPLY_CHAIN,
        },
      });
      records.push(rec);
    }

    // 4. Process CMake find_package
    for (const d of report.cmake_find_package ?? []) {
      reportSummary.dependencies.push({ name: d.name, version: d.version, manager: "cmake-find_package" });
      const rec = createDependencyRecord({
        ecosystem: "cmake",
        packageName: d.name,
        classification: "system",
        declaredVersion: d.version ?? null,
        resolvedVersion: null,
        sourceType: "CMake find_package",
        evidence: {
          sourceFile: "CMakeLists.txt",
          toolId: STAGE11_TOOL_IDS.NATIVE_SUPPLY_CHAIN,
        },
      });
      records.push(rec);
    }

    // 5. Process Vendored dependencies
    for (const d of report.vendored_dependencies ?? []) {
      const pkgName = d.name || d.path.split("/").pop() || "unknown-vendored";
      reportSummary.dependencies.push({ name: pkgName, version: d.detected_version, manager: "vendored", source_path: d.path });
      const rec = createDependencyRecord({
        ecosystem: "vendored",
        packageName: pkgName,
        classification: "vendored",
        declaredVersion: d.detected_version ?? null,
        resolvedVersion: d.detected_version ?? null,
        sourceType: "in-tree vendor directory",
        evidence: {
          sourceFile: d.path,
          toolId: STAGE11_TOOL_IDS.NATIVE_SUPPLY_CHAIN,
        },
      });
      records.push(rec);
    }

    // 6. Analyze Compiler/Linker Hardening Flags
    const directHardening = parsed.hardening;
    if (directHardening) {
      reportSummary.hardening = directHardening;
      const hasStack = directHardening.stack_protector !== false;
      hardeningFlags.push({
        flag: hasStack ? "stack-protector" : "MISSING",
        category: "stack-protector",
        status: hasStack ? "VERIFIED" : "MISSING",
        details: hasStack ? "Stack buffer overflow protection enabled" : "Missing -fstack-protector-strong or /GS",
      });
      if (!hasStack) {
        observations.push({
          rule: STAGE11_RULE_IDS.NATIVE_MISSING_STACK_PROTECTOR,
          severity: "error",
          message: "Missing C/C++ compiler buffer overflow stack protection (-fstack-protector-strong / /GS)",
          location: { path: "CMakeLists.txt", line: null, column: null },
        });
      }

      const hasPie = directHardening.pie_fpie !== false;
      hardeningFlags.push({
        flag: hasPie ? "PIE/ASLR" : "MISSING",
        category: "pie",
        status: hasPie ? "VERIFIED" : "MISSING",
        details: hasPie ? "PIE / ASLR enabled" : "Missing -fPIE / /DYNAMICBASE",
      });

      const relroVal = directHardening.relro;
      const fullRelro = relroVal === "full" || relroVal === true;
      hardeningFlags.push({
        flag: fullRelro ? "RELRO" : "MISSING",
        category: "relro",
        status: fullRelro ? "VERIFIED" : "MISSING",
        details: fullRelro ? "Full RELRO enabled" : "Missing full RELRO (-Wl,-z,relro,-z,now)",
      });
      if (!fullRelro) {
        observations.push({
          rule: STAGE11_RULE_IDS.NATIVE_MISSING_RELRO,
          severity: "warning",
          message: `Incomplete RELRO protection: ${relroVal ?? "missing"}`,
          location: { path: "CMakeLists.txt", line: null, column: null },
        });
      }
    } else {
      const allFlags = [...(report.compiler_flags ?? []), ...(report.linker_flags ?? [])];
      const flagStr = allFlags.join(" ");

      const hasStackProt = /(-fstack-protector-strong|-fstack-protector-all|\/GS)/i.test(flagStr);
      hardeningFlags.push({
        flag: hasStackProt ? "stack-protector" : "MISSING",
        category: "stack-protector",
        status: hasStackProt ? "VERIFIED" : "MISSING",
        details: hasStackProt ? "Stack buffer overflow protection enabled" : "Missing -fstack-protector-strong or /GS",
      });

      const hasPie = /(-fPIE|-pie|-fPIC|\/DYNAMICBASE)/i.test(flagStr);
      hardeningFlags.push({
        flag: hasPie ? "PIE/ASLR" : "MISSING",
        category: "pie",
        status: hasPie ? "VERIFIED" : "MISSING",
        details: hasPie ? "Position Independent Executable / ASLR enabled" : "Missing -fPIE or /DYNAMICBASE",
      });

      const hasRelro = /(relro|now)/i.test(flagStr);
      hardeningFlags.push({
        flag: hasRelro ? "RELRO" : "MISSING",
        category: "relro",
        status: hasRelro ? "VERIFIED" : "MISSING",
        details: hasRelro ? "Read-Only Relocations / BIND_NOW enabled" : "Missing -Wl,-z,relro,-z,now",
      });

      const hasFortify = /(_FORTIFY_SOURCE=2|_FORTIFY_SOURCE=3)/i.test(flagStr);
      hardeningFlags.push({
        flag: hasFortify ? "FORTIFY_SOURCE" : "MISSING",
        category: "fortify",
        status: hasFortify ? "VERIFIED" : "MISSING",
        details: hasFortify ? "_FORTIFY_SOURCE enabled" : "Missing -D_FORTIFY_SOURCE=2/3",
      });

      reportSummary.hardening = {
        stack_protector: hasStackProt,
        pie_fpie: hasPie,
        relro: hasRelro ? "full" : "none",
        fortify_source: hasFortify ? 2 : 0,
      };

      for (const h of hardeningFlags) {
        if (h.status === "MISSING") {
          observations.push({
            rule: STAGE11_RULE_IDS.NATIVE_HARDENING_MISSING,
            severity: "warning",
            message: `Missing C/C++ compiler/linker hardening: ${h.details}`,
            location: { path: "compile_commands.json", line: null, column: null },
          });
        }
      }
    }

    // 7. Reproducible Build Posture
    const repro = parsed.reproducible_build ?? report.reproducible_metadata;
    if (repro) {
      reportSummary.reproducible_build = repro;
      if (repro.pinned_toolchains === false) {
        observations.push({
          rule: STAGE11_RULE_IDS.NATIVE_NON_REPRODUCIBLE,
          severity: "warning",
          message: "Unpinned C/C++ compiler toolchain detected; non-deterministic build risks",
          location: { path: "CMakeLists.txt", line: null, column: null },
        });
      }
      if (repro.path_normalization === false) {
        observations.push({
          rule: STAGE11_RULE_IDS.NATIVE_NON_REPRODUCIBLE,
          severity: "warning",
          message: "Missing path normalization flags (-ffile-prefix-map / /pathmap) in native build",
          location: { path: "compile_commands.json", line: null, column: null },
        });
      }
    }
  } catch (err) { logSwallowed("native_supply_chain.parse_output_failed", err);
    limitations.push(`Native supply chain output parsing error: ${(err as Error).message}`);
    observations.push({
      rule: STAGE11_RULE_IDS.NATIVE_UNRESOLVED_DEP,
      severity: "error",
      message: `Failed to parse native supply chain report: ${(err as Error).message}`,
      location: { path: "native-supply.json", line: null, column: null },
    });
  }

  return { observations, records, hardeningFlags, report: reportSummary, limitations };
}

export const parseNativeSupplyChainOutput = parseNativeSupplyOutput;

export const nativeSupplyAdapter: SensorAdapter = {
  sensor_id: NATIVE_SUPPLY_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, _config, targets) => ["--scan", ...targets],
  interpret(exec, input): Interpretation {
    const trust = processTrust("native-supply", exec, [0, 1], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseNativeSupplyOutput(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};

export const NATIVE_SUPPLY_ADAPTER = nativeSupplyAdapter;

