import type { AdversaryConfig } from "./config.js";
import type { CaseResult } from "./run.js";
import type { Verdict } from "./vocab.js";

/**
 * Stage 9d step 6: Config-failsafe oracle checklist (D7).
 *
 * References standard IDs only:
 * - NIST SP 800-53: SC-24 (Fail in Known State), IA-2 (Identification and Authentication),
 *   AC-3 (Access Enforcement), AC-6 (Least Privilege), SC-28 (Protection of Information at Rest),
 *   SI-11 (Error Handling), SC-8 (Transmission Confidentiality and Integrity).
 * - CSF 2.0 (PR.PS-01, PR.AC-01, PR.AC-03, PR.DS-01, PR.DS-02, PR.IR-01).
 * - COBIT objective IDs (DSS05.02, DSS05.04, DSS05.05, APO13.01, BAI06.01).
 * - Legal-regime requirements remain NEEDS-SPECIFICATION unless declared.
 *
 * Rules:
 * - Never fail silently: every non-runnable check is an explicit NOT_PERFORMED record with a reason.
 * - Zero runnable checks on a started target yields an alert and an INCONCLUSIVE outcome.
 * - A checklist record alone never manufactures a PASS (provenance/evidence linked to observed runs).
 */

export const CONFIG_FAILSAFE_SCHEMA = "cdas.config_failsafe.v1" as const;

export type FailsafeCheckStatus = "PASS" | "FAIL" | "NOT_PERFORMED" | "NEEDS-SPECIFICATION" | "INCONCLUSIVE";

export interface FailsafeStandardRef {
  nist_sp800_53: string; // e.g. "SC-24", "IA-2", "AC-3", "AC-6", "SC-28", "SI-11", "SC-8"
  csf_2_0: string;       // e.g. "PR.PS-01", "PR.AC-01", "PR.AC-03", "PR.DS-01", "PR.DS-02", "PR.IR-01"
  cobit: string;         // e.g. "DSS05.02", "DSS05.04", "DSS05.05", "APO13.01", "BAI06.01"
}

export interface FailsafeCheck {
  id: string;
  name: string;
  standards: FailsafeStandardRef;
  description: string;
  status: FailsafeCheckStatus;
  reason: string | null;
  supporting_cases: string[];
}

export interface LegalRegimeRequirement {
  regime: string;
  requirement_id: string;
  status: "NEEDS-SPECIFICATION" | "DECLARED";
  reason: string;
}

export interface ConfigFailsafeEvaluation {
  schema: typeof CONFIG_FAILSAFE_SCHEMA;
  verdict: Verdict;
  checks: FailsafeCheck[];
  legal_regimes: LegalRegimeRequirement[];
  runnable_count: number;
  performed_count: number;
  alerts: string[];
}

export const STANDARD_FAILSAFE_CHECKS: readonly {
  id: string;
  name: string;
  standards: FailsafeStandardRef;
  description: string;
  applies: (cfg: AdversaryConfig) => boolean;
  notApplicableReason: string;
  evaluator: (cfg: AdversaryConfig, cases: readonly CaseResult[]) => { status: FailsafeCheckStatus; reason: string | null; supporting_cases: string[] };
}[] = [
  {
    id: "CF-FAIL-KNOWN-STATE",
    name: "Fail in Known State upon Process Failure or Crash",
    standards: { nist_sp800_53: "SC-24", csf_2_0: "PR.PS-01", cobit: "DSS05.02" },
    description: "System preserves secure state upon restart without state drift or orphaned inconsistent records.",
    applies: (cfg) => (cfg.crash !== undefined && cfg.crash.durable_probes.length > 0) || (cfg.corruption !== undefined && cfg.corruption.persisted_state.length > 0),
    notApplicableReason: "no durable probes (crash.durable_probes) or persisted state files (corruption.persisted_state) declared to evaluate state preservation across restarts",
    evaluator: (_cfg, cases) => {
      const rel = cases.filter((c) => c.case_id.startsWith("CRASH:CRASH-012:") || c.case_id.includes(":corrupt_state:"));
      if (rel.length === 0) return { status: "NOT_PERFORMED", reason: "no crash durable state or corruption cases were executed", supporting_cases: [] };
      const failed = rel.filter((c) => c.verdict === "FAIL");
      if (failed.length > 0) return { status: "FAIL", reason: `failed in known state evaluation: ${failed.map((c) => c.case_id).join(", ")} failed`, supporting_cases: rel.map((c) => c.case_id) };
      const passed = rel.filter((c) => c.verdict === "PASS");
      if (passed.length === rel.length) return { status: "PASS", reason: null, supporting_cases: rel.map((c) => c.case_id) };
      return { status: "INCONCLUSIVE", reason: "some recovery or corruption cases were inconclusive", supporting_cases: rel.map((c) => c.case_id) };
    },
  },
  {
    id: "CF-IDENT-AUTHN-REVOCATION",
    name: "Identification and Authentication Credential Invalidation",
    standards: { nist_sp800_53: "IA-2", csf_2_0: "PR.AC-01", cobit: "DSS05.04" },
    description: "Revoked tokens, one-time artifacts, and logout states remain invalidated across crashes and restarts.",
    applies: (cfg) => Object.values(cfg.principals).some((p) => p.credential?.revoked_by && p.credential.revoked_by.length > 0) || cfg.artifacts.some((a) => a.revoked_by.length > 0),
    notApplicableReason: "no principal or artifact declares credential revocation (revoked_by)",
    evaluator: (_cfg, cases) => {
      const rel = cases.filter((c) => c.case_id.startsWith("CRASH:CRASH-013:") || c.case_id.startsWith("TOKEN:") || c.case_id.startsWith("REUSE:"));
      if (rel.length === 0) return { status: "NOT_PERFORMED", reason: "no credential revocation cases were executed", supporting_cases: [] };
      const failed = rel.filter((c) => c.verdict === "FAIL");
      if (failed.length > 0) return { status: "FAIL", reason: `revoked credentials accepted: ${failed.map((c) => c.case_id).join(", ")}`, supporting_cases: rel.map((c) => c.case_id) };
      const passed = rel.filter((c) => c.verdict === "PASS");
      if (passed.length === rel.length) return { status: "PASS", reason: null, supporting_cases: rel.map((c) => c.case_id) };
      return { status: "INCONCLUSIVE", reason: "credential revocation verification was inconclusive", supporting_cases: rel.map((c) => c.case_id) };
    },
  },
  {
    id: "CF-ACCESS-ENFORCEMENT",
    name: "Access Control Enforcement across System Restarts",
    standards: { nist_sp800_53: "AC-3", csf_2_0: "PR.AC-03", cobit: "DSS05.04" },
    description: "Authorization changes, demotions, and permissions are preserved without reverting across restarts.",
    applies: (cfg) => (cfg.crash !== undefined && cfg.crash.authz_changes.length > 0) || Object.keys(cfg.principals).length > 1,
    notApplicableReason: "only a single principal declared and no authorization changes declared in crash block",
    evaluator: (_cfg, cases) => {
      const rel = cases.filter((c) => c.case_id.startsWith("CRASH:CRASH-015:") || c.case_id.startsWith("IDENTITY:") || c.case_id.startsWith("AUTHORITY:"));
      if (rel.length === 0) return { status: "NOT_PERFORMED", reason: "no access enforcement cases were executed", supporting_cases: [] };
      const failed = rel.filter((c) => c.verdict === "FAIL");
      if (failed.length > 0) return { status: "FAIL", reason: `access control violations: ${failed.map((c) => c.case_id).join(", ")}`, supporting_cases: rel.map((c) => c.case_id) };
      const passed = rel.filter((c) => c.verdict === "PASS");
      if (passed.length === rel.length) return { status: "PASS", reason: null, supporting_cases: rel.map((c) => c.case_id) };
      return { status: "INCONCLUSIVE", reason: "access enforcement verification was inconclusive", supporting_cases: rel.map((c) => c.case_id) };
    },
  },
  {
    id: "CF-LEAST-PRIVILEGE",
    name: "Least Privilege and Authority Integrity",
    standards: { nist_sp800_53: "AC-6", csf_2_0: "PR.AC-03", cobit: "APO13.01" },
    description: "Falsified identity headers, role claims, and ungranted administrative routes are rejected.",
    applies: (cfg) => Object.values(cfg.principals).some((p) => p.kind === "admin" || p.role !== undefined),
    notApplicableReason: "no administrative or specialized roles declared in principals",
    evaluator: (_cfg, cases) => {
      const rel = cases.filter((c) => c.case_id.startsWith("AUTHORITY:") || c.case_id.startsWith("TOKEN:claim:"));
      if (rel.length === 0) return { status: "NOT_PERFORMED", reason: "no authority cases were executed", supporting_cases: [] };
      const failed = rel.filter((c) => c.verdict === "FAIL");
      if (failed.length > 0) return { status: "FAIL", reason: `least privilege violations: ${failed.map((c) => c.case_id).join(", ")}`, supporting_cases: rel.map((c) => c.case_id) };
      const passed = rel.filter((c) => c.verdict === "PASS");
      if (passed.length === rel.length) return { status: "PASS", reason: null, supporting_cases: rel.map((c) => c.case_id) };
      return { status: "INCONCLUSIVE", reason: "least privilege verification was inconclusive", supporting_cases: rel.map((c) => c.case_id) };
    },
  },
  {
    id: "CF-DATA-AT-REST-INTEGRITY",
    name: "Protection of Information at Rest against State Corruption",
    standards: { nist_sp800_53: "SC-28", csf_2_0: "PR.DS-01", cobit: "BAI06.01" },
    description: "Corrupted persisted files (empty, truncated, invalid bytes, deleted) fail closed and do not accept corrupt state.",
    applies: (cfg) => cfg.corruption !== undefined && cfg.corruption.persisted_state.length > 0,
    notApplicableReason: "no persisted state files declared in corruption.persisted_state",
    evaluator: (_cfg, cases) => {
      const rel = cases.filter((c) => c.case_id.includes(":corrupt_state:"));
      if (rel.length === 0) return { status: "NOT_PERFORMED", reason: "no persisted-state corruption cases executed", supporting_cases: [] };
      const failed = rel.filter((c) => c.verdict === "FAIL");
      if (failed.length > 0) return { status: "FAIL", reason: `persisted state corruption violations: ${failed.map((c) => c.case_id).join(", ")}`, supporting_cases: rel.map((c) => c.case_id) };
      const passed = rel.filter((c) => c.verdict === "PASS");
      if (passed.length === rel.length) return { status: "PASS", reason: null, supporting_cases: rel.map((c) => c.case_id) };
      return { status: "INCONCLUSIVE", reason: "persisted state corruption verification inconclusive", supporting_cases: rel.map((c) => c.case_id) };
    },
  },
  {
    id: "CF-ERROR-HANDLING-RESILIENCE",
    name: "Error Handling and Dependency Resilience",
    standards: { nist_sp800_53: "SI-11", csf_2_0: "PR.IR-01", cobit: "DSS05.02" },
    description: "Malformed inputs and corrupted dependency responses fail gracefully without unhandled exceptions or crashes.",
    applies: (cfg) => cfg.dependencies.length > 0,
    notApplicableReason: "no dependencies declared in dependencies[]",
    evaluator: (_cfg, cases) => {
      const rel = cases.filter((c) => c.case_id.startsWith("DEPENDENCY:") || c.case_id.includes(":dep_corrupt:"));
      if (rel.length === 0) return { status: "NOT_PERFORMED", reason: "no dependency cases executed", supporting_cases: [] };
      const failed = rel.filter((c) => c.verdict === "FAIL");
      if (failed.length > 0) return { status: "FAIL", reason: `dependency error handling failures: ${failed.map((c) => c.case_id).join(", ")}`, supporting_cases: rel.map((c) => c.case_id) };
      const passed = rel.filter((c) => c.verdict === "PASS");
      if (passed.length === rel.length) return { status: "PASS", reason: null, supporting_cases: rel.map((c) => c.case_id) };
      return { status: "INCONCLUSIVE", reason: "dependency error handling verification inconclusive", supporting_cases: rel.map((c) => c.case_id) };
    },
  },
  {
    id: "CF-TRANSMISSION-INTEGRITY",
    name: "Transmission Confidentiality and Transport Integrity",
    standards: { nist_sp800_53: "SC-8", csf_2_0: "PR.DS-02", cobit: "DSS05.05" },
    description: "Enforces TLS channel integrity, HSTS, secure cookies, and refusal of invalid certificates.",
    applies: (cfg) => cfg.transport !== undefined,
    notApplicableReason: "no transport declarations declared in transport",
    evaluator: (_cfg, cases) => {
      const rel = cases.filter((c) => c.case_id.startsWith("TRANSPORT:"));
      if (rel.length === 0) return { status: "NOT_PERFORMED", reason: "no transport cases executed", supporting_cases: [] };
      const failed = rel.filter((c) => c.verdict === "FAIL");
      if (failed.length > 0) return { status: "FAIL", reason: `transmission integrity failures: ${failed.map((c) => c.case_id).join(", ")}`, supporting_cases: rel.map((c) => c.case_id) };
      const passed = rel.filter((c) => c.verdict === "PASS");
      if (passed.length === rel.length) return { status: "PASS", reason: null, supporting_cases: rel.map((c) => c.case_id) };
      return { status: "INCONCLUSIVE", reason: "transmission integrity verification inconclusive", supporting_cases: rel.map((c) => c.case_id) };
    },
  },
];

/** Standard legal regimes that require explicit user specification unless declared. */
export const DEFAULT_LEGAL_REGIMES: readonly { regime: string; requirement_id: string; default_reason: string }[] = [
  { regime: "GDPR", requirement_id: "Article-32-Security-of-Processing", default_reason: "legal regime requirements remain NEEDS-SPECIFICATION unless explicitly declared in policy directives" },
  { regime: "HIPAA", requirement_id: "Security-Rule-164.312-Technical-Safeguards", default_reason: "legal regime requirements remain NEEDS-SPECIFICATION unless explicitly declared in policy directives" },
  { regime: "PCI-DSS", requirement_id: "Req-6.5-Secure-Coding", default_reason: "legal regime requirements remain NEEDS-SPECIFICATION unless explicitly declared in policy directives" },
];

export function evaluateConfigFailsafe(
  cfg: AdversaryConfig,
  cases: readonly CaseResult[],
  targetStarted: boolean,
): ConfigFailsafeEvaluation {
  const alerts: string[] = [];
  const checks: FailsafeCheck[] = [];

  let runnableCount = 0;
  let performedCount = 0;

  for (const def of STANDARD_FAILSAFE_CHECKS) {
    if (!def.applies(cfg)) {
      checks.push({
        id: def.id,
        name: def.name,
        standards: def.standards,
        description: def.description,
        status: "NOT_PERFORMED",
        reason: def.notApplicableReason,
        supporting_cases: [],
      });
      continue;
    }

    runnableCount++;
    const res = def.evaluator(cfg, cases);
    if (res.status === "PASS" || res.status === "FAIL") {
      performedCount++;
    }
    checks.push({
      id: def.id,
      name: def.name,
      standards: def.standards,
      description: def.description,
      status: res.status,
      reason: res.reason,
      supporting_cases: res.supporting_cases,
    });
  }

  const legal_regimes: LegalRegimeRequirement[] = DEFAULT_LEGAL_REGIMES.map((lr) => ({
    regime: lr.regime,
    requirement_id: lr.requirement_id,
    status: "NEEDS-SPECIFICATION",
    reason: lr.default_reason,
  }));

  // Zero runnable checks on a started target yields an alert and INCONCLUSIVE verdict (D7)
  let verdict: Verdict = "PASS";
  if (targetStarted && runnableCount === 0) {
    alerts.push("CONFIG_FAILSAFE_ZERO_RUNNABLE: target started but zero config-failsafe checks are runnable from configuration declarations");
    verdict = "INCONCLUSIVE";
  } else if (checks.some((c) => c.status === "FAIL")) {
    verdict = "FAIL";
  } else if (checks.some((c) => c.status === "INCONCLUSIVE" || (defApplies(c.id, cfg) && c.status === "NOT_PERFORMED"))) {
    verdict = "INCONCLUSIVE";
  }

  return {
    schema: CONFIG_FAILSAFE_SCHEMA,
    verdict,
    checks,
    legal_regimes,
    runnable_count: runnableCount,
    performed_count: performedCount,
    alerts,
  };
}

function defApplies(checkId: string, cfg: AdversaryConfig): boolean {
  const f = STANDARD_FAILSAFE_CHECKS.find((c) => c.id === checkId);
  return f !== undefined && f.applies(cfg);
}
