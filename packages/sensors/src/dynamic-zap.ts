import { z } from "zod";
import { processTrust } from "./interpret.js";
import type { Interpretation, SensorAdapter } from "./registry.js";
import { SENSOR_MANIFEST_SCHEMA, type Observation, type SensorManifest } from "./schemas.js";
import { STAGE10_RULE_IDS, STAGE10_TOOL_IDS } from "./stage10-vocab.js";
import { logSwallowed } from "@cdas/core";

export const ZAP_CANDIDATE_CONFIGS = [
  "zap.yaml", "zap.yml", "zap.json", ".zap/zap.yaml", ".zap/zap.json",
] as const;

export const ZAP_MANIFEST: SensorManifest = {
  schema: SENSOR_MANIFEST_SCHEMA,
  sensor_id: STAGE10_TOOL_IDS.ZAP,
  version: "1",
  kind: "deterministic",
  description: "OWASP ZAP Automation Framework dynamic web and API security scanning.",
  rule_ids: [STAGE10_RULE_IDS.ZAP_DYNAMIC_SCAN],
  evidence_kind: "static",
  tool: { package: "zaproxy", bin: "zap.sh" },
  applies_to: {
    include: ["**/*.yaml", "**/*.yml", "**/*.json"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/build/**"],
  },
  config: { any_of: [...ZAP_CANDIDATE_CONFIGS] },
  allowed_modes: ["SOURCE_PLUS_LOCAL_EXECUTION", "SOURCE_PLUS_STAGING", "SOURCE_PLUS_AUTHENTICATED_RUNTIME"],
  required: false,
  timeout_ms: 600_000,
  max_output_bytes: 64 * 1024 * 1024,
  fail_on: "error",
};

const ZapAlertSchema = z.object({
  pluginId: z.string().optional(),
  alertRef: z.string().optional(),
  alert: z.string().min(1),
  name: z.string().optional(),
  riskcode: z.string().optional(),
  confidence: z.string().optional(),
  riskdesc: z.string().optional(),
  desc: z.string().optional(),
  cweid: z.string().optional(),
  wascid: z.string().optional(),
  uri: z.string().optional(),
  url: z.string().optional(),
  param: z.string().optional(),
  attack: z.string().optional(),
  evidence: z.string().optional(),
});

const ZapReportSchema = z.object({
  site: z.array(z.object({
    "@name": z.string().optional(),
    alerts: z.array(ZapAlertSchema).optional(),
  })).optional(),
  alerts: z.array(ZapAlertSchema).optional(),
});

export function parseZapOutput(rawJson: string): { observations: Observation[]; alerts: z.infer<typeof ZapAlertSchema>[] } {
  const observations: Observation[] = [];
  const alerts: z.infer<typeof ZapAlertSchema>[] = [];

  try {
    const data = JSON.parse(rawJson);
    const parsed = ZapReportSchema.safeParse(data);
    if (!parsed.success) return { observations, alerts };

    const rawAlerts: z.infer<typeof ZapAlertSchema>[] = [];
    if (parsed.data.alerts) rawAlerts.push(...parsed.data.alerts);
    if (parsed.data.site) {
      for (const s of parsed.data.site) {
        if (s.alerts) rawAlerts.push(...s.alerts);
      }
    }

    for (const a of rawAlerts) {
      alerts.push(a);
      const risk = (a.riskdesc ?? a.riskcode ?? "").toLowerCase();
      const severity = risk.includes("high") || risk.includes("critical") || risk.includes("medium") ? "error" : "warning";
      const rule = a.pluginId ? `ZAP-${a.pluginId}` : `ZAP-${a.cweid ?? "ALERT"}`;
      const path = a.uri ?? a.url ?? "/";
      observations.push({
        rule,
        severity,
        message: `${a.alert || a.name || "ZAP Alert"}${a.cweid ? ` (CWE-${a.cweid})` : ""}: ${a.desc || a.attack || "detected"}${a.param ? ` [param: ${a.param}]` : ""}`,
        location: { path, line: null, column: null },
      });
    }
  } catch (e) { logSwallowed("dynamic_zap.risk_failed", e);
    // Malformed JSON yields no observations
  }

  return { observations, alerts };
}

export const zapAdapter: SensorAdapter = {
  sensor_id: ZAP_MANIFEST.sensor_id,
  batchable: false,
  args: (_m, config) => ["-cmd", "-autorun", config],
  interpret(exec, input): Interpretation {
    const trust = processTrust("zap", exec, [0], input.timeoutMs);
    if (trust.length) return { trust, coverage: [], observations: [] };
    const { observations } = parseZapOutput(exec.stdout);
    return { trust: [], coverage: [], observations };
  },
};
