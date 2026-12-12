export * from "./schemas.js";
export * from "./registry.js";
export * from "./runner.js";
export * from "./applicability.js";
export * from "./scope.js";
export * from "./interpret.js";
export * from "./eslint.js";
export * from "./tsc.js";
export * from "./sensor.js";
export * from "./in-process.js";
export * from "./python-syntax.js";
export * from "./builtin.js";
export * from "./containment.js";
export * from "./dotnet.js";
export * from "./sarif.js";
export * from "./nodesec.js";
export * from "./sandbox-config.js";
export * from "./sandbox-status.js";
export { nodeModulesClosure, containerEnv } from "./sandboxed.js";

// Stage 10: Dynamic, Fuzz, Property, Browser, Coverage, and Native Sanitizer Integrations
export * from "./stage10-vocab.js";
export * from "./dynamic-restler.js";
export * from "./dynamic-zap.js";
export * from "./dynamic-nuclei.js";
export * from "./property-checks.js";
export * from "./fuzz-sharpfuzz.js";
export * from "./browser-playwright.js";
export * from "./coverage-coverlet.js";
export * from "./native-fuzz-sanitizers.js";
export * from "./stage10-registry.js";

// Stage 11: Supply Chain & CI Posture Analysis (CDAS - Codebase Deep Analysis System)
export * from "./stage11-vocab.js";
export * from "./stage11-dependency-record.js";
export * from "./supply-gitleaks.js";
export * from "./supply-trivy.js";
export * from "./supply-osv.js";
export * from "./supply-depcheck.js";
export * from "./posture-scorecard.js";
export * from "./ci-zizmor.js";
export * from "./native-supply-chain.js";
export * from "./stage11-gates.js";
export * from "./stage11-registry.js";
export * from "./scanner-execution-record.js";
export * from "./stage11-review.js";
export * from "./stage11-receipt.js";

// Scanner Upgrade Ruleset Engine (re-exported from runner for convenience)
export type {
  ScannerUpgradeAuditRecord,
  ScannerCandidateManifest,
  ScannerCatalog,
  ScannerUpgradeEvaluationContext,
  UpgradeTriggerKind,
  UpgradeResolutionStatus,
  UpgradeTriggerEvaluation,
} from "@cdas/runner";
export {
  SCANNER_UPGRADE_AUDIT_SCHEMA,
  compareToolVersions,
  evaluateScannerUpgrade,
} from "@cdas/runner";

export * from "./stage11-analyses.js";
