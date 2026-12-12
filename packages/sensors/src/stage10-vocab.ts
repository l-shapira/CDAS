import { logSwallowed } from "@cdas/core";
/**
 * Stage 10: Dynamic, Fuzz, Property, Browser, Coverage, and Sanitizer Tool Integrations.
 * Governed by buildplan_updated_3.md (§22–27, §42 Fourth, §0A.11, §34.9) and stage10decisions.txt.
 */

export const STAGE10_TOOL_IDS = {
  RESTLER: "cdas.dynamic.restler",
  ZAP: "cdas.dynamic.zap",
  NUCLEI: "cdas.dynamic.nuclei",
  FSCHECK: "cdas.property.fscheck",
  FAST_CHECK: "cdas.property.fast-check",
  SHARPFUZZ: "cdas.fuzz.sharpfuzz",
  PLAYWRIGHT: "cdas.browser.playwright",
  COVERLET: "cdas.coverage.coverlet",
  LIBFUZZER: "cdas.native.libfuzzer",
  AFLPP: "cdas.native.aflpp",
  ASAN: "cdas.native.asan",
  UBSAN: "cdas.native.ubsan",
  TSAN: "cdas.native.tsan",
} as const;

export type Stage10ToolId = (typeof STAGE10_TOOL_IDS)[keyof typeof STAGE10_TOOL_IDS];

export const STAGE10_RULE_IDS = {
  RESTLER_API_STATE: "CDAS-DYN-RESTLER-001",
  ZAP_DYNAMIC_SCAN: "CDAS-DYN-ZAP-001",
  NUCLEI_SPEC_CHECK: "CDAS-DYN-NUCLEI-001",
  FSCHECK_PROPERTY: "CDAS-PROP-FSCHECK-001",
  FAST_CHECK_PROPERTY: "CDAS-PROP-FASTCHECK-001",
  PROP_ENVELOPE_REJECT: "CDAS-PROP-ENVELOPE-001",
  PROP_ROUNDTRIP_SERIAL: "CDAS-PROP-SERIALIZE-001",
  SHARPFUZZ_HARNESS: "CDAS-FUZZ-SHARPFUZZ-001",
  PLAYWRIGHT_BROWSER: "CDAS-BROWSER-PLAYWRIGHT-001",
  COVERLET_COVERAGE: "CDAS-COV-COVERLET-001",
  LIBFUZZER_FUZZ: "CDAS-NATIVE-LIBFUZZER-001",
  AFLPP_FUZZ: "CDAS-NATIVE-AFLPP-001",
  ASAN_SANITIZER: "CDAS-NATIVE-ASAN-001",
  UBSAN_SANITIZER: "CDAS-NATIVE-UBSAN-001",
  TSAN_SANITIZER: "CDAS-NATIVE-TSAN-001",
} as const;

/** Target boundary validator: only authorized local fixture loopback targets are permitted. */
export function isAuthorizedLocalTarget(urlStr: string): { authorized: boolean; reason?: string | undefined } {
  try {
    const u = new URL(urlStr);
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return { authorized: false, reason: `unsupported protocol '${u.protocol}'; only http/https local targets allowed` };
    }
    const host = u.hostname.toLowerCase();
    const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
    if (!isLoopback) {
      return { authorized: false, reason: `target '${host}' is external; only local fixtures (localhost/127.0.0.1) are authorized` };
    }
    return { authorized: true };
  } catch (e) { logSwallowed("stage10_vocab.is_authorized_local_target_failed", e);
    return { authorized: false, reason: `invalid target URL '${urlStr}': ${(e as Error).message}` };
  }
}

/** Standard 7-step applicability & capability result structure */
export interface Stage10Evaluation {
  tool_id: Stage10ToolId;
  applicability: "APPLICABLE" | "NOT_APPLICABLE";
  capability: "AVAILABLE" | "UNAVAILABLE";
  containment: "CONTAINED" | "CONTAINMENT_UNAVAILABLE";
  status: "PASS" | "FAIL" | "NOT_APPLICABLE" | "NOT_PERFORMED" | "INCONCLUSIVE" | "NEEDS_SPECIFICATION";
  reasons: string[];
  tool_version?: string | undefined;
  target?: string | undefined;
  config_path?: string | undefined;
}
