import { spawn } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { canonicalJson, checkSpawnInputs, logSwallowed, readTextBounded, resolveOnPath } from "@cdas/core";
import { resolveReportsDir, type LoadedConfig } from "./config.js";
import { resolveTempRoot } from "./runtime-paths.js";

export interface ReportViewerToolResponse {
  ok: boolean;
  text: string;
}

export const viewReportsSpec = {
  report_paths: z
    .array(z.string().min(1))
    .optional()
    .describe("Optional list of absolute paths to CDAS text report files (cdas-report-*.txt)."),
  report_dir: z
    .string()
    .min(1)
    .optional()
    .describe("Optional absolute directory path to search for cdas-report-*.txt files."),
  launch_gui: z
    .boolean()
    .optional()
    .describe("When true, launches the Tkinter CDAS Report Viewer GUI (tools/cdas-report-viewer/cdas_report_viewer.py) in a detached window."),
};

export interface ReportStage15Summary {
  environment_plan: string;
  build_status: string;
  build_summary: string;
  test_status: string;
  test_summary: string;
  test_interpretation_status: string;
  test_execution_complete: boolean | null;
  interpreted_test_results: Array<{ action: string; purpose: string; host_results: unknown }>;
  image_digest: string | null;
  recipe_hash: string | null;
  executed_commands: Array<{ phase: string; detail: string }>;
  test_harness: string | null;
  stage15e_verification: string | null;
  follow_up_directions: string[];
}

export interface ParsedCdasReportSummary {
  path: string;
  title: string;
  codebase_root: string;
  generated: string;
  total_files: string;
  language_breakdown: string;
  unique_findings: string;
  cpp_structure_observations: string;
  python_analysis: {
    files: string;
    structures: string;
    risky_call_observations: string;
  };
  endpoints_discovered: string;
  dataflow_flows: string;
  value_candidates: string;
  inventory_blockers: string;
  stage15: ReportStage15Summary;
  supply_chain_status: string;
  design_evaluation_status: string;
  sandbox_status: string;
  excluded_artifacts: string[];
  missing_configs: string[];
  tool_status_counts: Record<string, number>;
  finding_counts_by_rule: Array<{
    rule_id: string;
    count: number;
    sample_message: string;
  }>;
  priorities: Array<{
    level: "HIGH" | "MEDIUM" | "INFO";
    title: string;
    detail: string;
  }>;
  section6_tools: string[];
  dede_discovery_evidence: { path: string; sha256: string } | null;
}

export interface ReportViewerResult {
  schema: "cdas.report_viewer_result.v1";
  status: "COMPLETED" | "NO_REPORTS_FOUND";
  viewer_script: string;
  viewer_script_exists: boolean;
  gui_launched: boolean;
  gui_command: string | null;
  gui_error: string | null;
  reports_count: number;
  reports: ParsedCdasReportSummary[];
}

export function resolveViewerScriptPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(here, "..", "..", "..");
  return path.join(repoRoot, "tools", "cdas-report-viewer", "cdas_report_viewer.py");
}

function firstMatch(pattern: RegExp, text: string, fallback = "Not stated"): string {
  const m = pattern.exec(text);
  return m?.[1]?.trim() ?? fallback;
}

function extractSection(text: string, sectionNumber: number): string {
  const startRe = new RegExp(`^SECTION ${sectionNumber}\\.`, "m");
  const startMatch = startRe.exec(text);
  if (!startMatch) return "";
  const startIdx = startMatch.index;
  const rest = text.slice(startIdx);
  const nextRe = /^SECTION \d+\./gm;
  nextRe.exec(rest); // skip first header (current section)
  const nextMatch = nextRe.exec(rest);
  return nextMatch ? rest.slice(0, nextMatch.index) : rest;
}

function statusToken(line: string): string {
  if (line === "Not stated" || !line.trim()) return "Not stated";
  const cleaned = line.trim().replace(/^TOOL ERROR:\s*/i, "");
  const words = cleaned.split(/\s+/);
  const token = (words[0]?.startsWith("[") && words[0]?.endsWith("]") ? words[1] : words[0])?.replace(/[:,;]+$/, "");
  return token && token.length > 0 ? token : "Not stated";
}

function formatLanguages(filesJsonRaw: string): string {
  try {
    const parsed = JSON.parse(filesJsonRaw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const entries = Object.entries(parsed as Record<string, unknown>)
        .filter(([, v]) => typeof v === "number")
        .map(([k, v]) => [k, v as number] as const)
        .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0].localeCompare(b[0])));
      if (entries.length > 0) {
        return entries.map(([k, v]) => `${k}: ${v}`).join(", ");
      }
    }
  } catch (e) { logSwallowed("report_viewer.format_languages_failed", e, {}, "INFO");
    // Fall back to raw string
  }
  return filesJsonRaw || "Not stated";
}

function parseToolLine(s1: string, toolName: string): string {
  const escaped = toolName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const timedRe = new RegExp(`^\\s*${escaped}\\s+(.+?)\\s*\\(\\d+(?:\\.\\d+)?s\\)\\s*$`, "m");
  const timedMatch = timedRe.exec(s1);
  if (timedMatch?.[1]) {
    return timedMatch[1].trim();
  }
  const plainRe = new RegExp(`^\\s*${escaped}\\s+(.+)$`, "m");
  return firstMatch(plainRe, s1);
}

function parseSection6ToolNames(s6: string): string[] {
  if (!s6) return [];
  const names: string[] = [];
  const re = /^#{20,}\r?\n(cdas_[a-zA-Z0-9_]+)\s+args=/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(s6)) !== null) {
    const name = m[1];
    if (name && !names.includes(name)) {
      names.push(name);
    }
  }
  return names;
}

export function parseCdasReport(reportPath: string, text: string): ParsedCdasReportSummary {
  // Normalize only report headings. Keep sidecar paths and source text as recorded.
  text = text.replace(/^(\s*(?:-\s+)?)das_(?=[a-zA-Z0-9_]+\b)/gm, "$1cdas_")
    .replace(/^DAS CODE REVIEW REPORT:/im, "CDAS CODE REVIEW REPORT:");
  const normalizedPath = path.resolve(reportPath);
  const stem = path.basename(normalizedPath, path.extname(normalizedPath));
  const title = firstMatch(/^CDAS CODE REVIEW REPORT:\s*(.+)$/im, text, stem);
  const root = firstMatch(/^Codebase root:\s*(.+)$/im, text);
  const generated = firstMatch(/^Generated:\s*(.+)$/im, text);

  // Section numbers have changed between report versions, so sections are found by TITLE (as the Python viewer does).
  // Current layout: 1 tool list, 2 source-located results, 3 key results, 4 not run, 5 full results (an index; each tool's text is in a sidecar file).
  // Older layout:   0 scope, 1 tool list, 2 environment, 3 results, 4 key results, 5 not run, 6 full results.
  const byTitle = (...words: string[]): string => {
    for (let n = 0; n < 10; n++) {
      const body = extractSection(text, n);
      const head = (body.split(/\r?\n/, 1)[0] ?? "").toUpperCase();
      if (body && words.every((w) => head.includes(w))) return body;
    }
    return "";
  };
  const firstSection = /^SECTION \d+\./m.exec(text);
  const s0 = (firstSection ? text.slice(0, firstSection.index) : "") + byTitle("SCOPE");
  const s1 = byTitle("TOOLS");
  const s3 = byTitle("SOURCE-LOCATED");
  const s4 = byTitle("KEY RESULTS");
  const s2 = byTitle("ENVIRONMENT") || s4;
  const s6 = byTitle("FULL RESULTS");
  const dedeEvidence = /^DEDE Discovery Evidence: (\S+) \(SHA-256 ([a-f0-9]{64})\)\.$/im.exec(text);

  const envPlan = parseToolLine(s1, "cdas_environment_plan");
  const supply = firstMatch(/cdas_supply_chain_review\s+([A-Z_]+)/i, s1);
  const design = firstMatch(/cdas_evaluate_design\s+([A-Z_]+)/i, s1);
  const sandbox = firstMatch(/cdas_sandbox_status\s+([A-Z_]+)/i, s1);
  const buildLine = parseToolLine(s1, "cdas_build");
  const testLine = parseToolLine(s1, "cdas_test");
  const build = statusToken(buildLine);
  const tests = statusToken(testLine);

  const uniqueMatch = /SECTION \d+\. SOURCE-LOCATED RESULTS \((\d+) unique/i.exec(text);
  const uniqueFindings = uniqueMatch?.[1] ?? "0/unknown";

  const filesByLangRaw = firstMatch(/^\s*files:\s*(\{[^\r\n]+\})\s+total=\d+/m, s4, "{}");
  const totalFiles = firstMatch(/^\s*files:\s*\{[^\r\n]+\}\s+total=(\d+)/m, s4, "?");
  const langSummary = formatLanguages(filesByLangRaw);
  const endpointsDiscovered = firstMatch(/^\s*endpoints discovered:\s*(\d+)/m, s4, "0");
  const valueCandidates = firstMatch(/§34\.9 value candidates:\s*(\d+)/m, s4, "0");
  const dataflowFlows = firstMatch(/cdas_trace_dataflow\s+COMPLETED:\s*(\d+)\s+flows/i, s1, "0");
  const pyFilesCount = firstMatch(/cdas_analyze_python\s+COMPLETED:\s*(\d+)\s+Python files/i, s1, "0");
  const pyStructuresCount = firstMatch(
    /cdas_analyze_python\s+COMPLETED:\s*\d+\s+Python files,\s*(\d+)\s+structures/i,
    s1,
    "0",
  );
  const pyRiskyCalls = firstMatch(
    /cdas_analyze_python\s+COMPLETED:.*?(\d+)\s+risky-call observations/i,
    s1,
    "0",
  );
  let cppFindingsCount = firstMatch(
    /cdas\.source\.cpp-structure\s+\[[^\]]+\].*?findings=(\d+)/i,
    s4,
    "0",
  );
  const cppRiskyObs = firstMatch(
    /cdas\.source\.cpp-structure.*?(\d+)\s+risky-API observation/i,
    s4,
    "0",
  );
  if (cppFindingsCount === "0" && cppRiskyObs !== "0" && cppRiskyObs !== "Not stated") {
    cppFindingsCount = cppRiskyObs;
  }

  let imageDigest = firstMatch(/image=(sha256:[0-9a-f]{64})/i, s2, "");
  if (!imageDigest) {
    imageDigest = firstMatch(/image_digest:\s*(sha256:[0-9a-f]{64})/i, s4, "");
  }
  const recipeHash = firstMatch(/recipe=([0-9a-f]{64})/i, s2, "");
  const stage15eNote = firstMatch(/\[Stage 15e \/ container verification\]\s*(.+)$/im, s2, "");
  const harnessNote = firstMatch(/\[CDAS test harness\]\s*(.+)$/im, s2, "");

  const executedCmds: Array<{ phase: string; detail: string }> = [];
  const cmdRe = /^\s*-\s*\[(build|test)\]\s*(.+)$/gm;
  let cmdMatch: RegExpExecArray | null;
  while ((cmdMatch = cmdRe.exec(s2)) !== null) {
    if (cmdMatch[1] && cmdMatch[2]) {
      executedCmds.push({ phase: cmdMatch[1], detail: cmdMatch[2].trim() });
    }
  }

  const interpretationText = firstMatch(/^\s*CDAS interpreted test results:\s*(\{[^\r\n]*\})\s*$/m, s2, "");
  let testInterpretationStatus = "MISSING_MANIFEST_REFERENCE";
  let testExecutionComplete: boolean | null = null;
  let interpretedTestResults: Array<{ action: string; purpose: string; host_results: unknown }> = [];
  if (interpretationText) {
    try {
      const interpretation = JSON.parse(interpretationText) as { status?: unknown; execution_complete?: unknown; results?: unknown };
      testInterpretationStatus = typeof interpretation.status === "string" ? interpretation.status : "UNAVAILABLE";
      testExecutionComplete = typeof interpretation.execution_complete === "boolean" ? interpretation.execution_complete : null;
      if (Array.isArray(interpretation.results)) interpretedTestResults = interpretation.results.flatMap((result) => {
        if (!result || typeof result !== "object") return [];
        const item = result as { action?: unknown; purpose?: unknown; hostResults?: unknown };
        return [{ action: typeof item.action === "string" ? item.action : "unknown", purpose: typeof item.purpose === "string" ? item.purpose : "test", host_results: item.hostResults ?? { status: "absent" } }];
      });
    } catch { testInterpretationStatus = "UNAVAILABLE"; }
  }

  const followUpDirs: string[] = [];
  const dirRe = /^\s*-\s*\[reviewer follow_up_direction\]\s*(.+)$/gm;
  let dirMatch: RegExpExecArray | null;
  while ((dirMatch = dirRe.exec(s2)) !== null) {
    if (dirMatch[1]) {
      followUpDirs.push(dirMatch[1].trim());
    }
  }

  let inventoryBlockers = firstMatch(
    /cdas_inventory\s+COMPLETED:.*?inventory gate clean=false\s+\((\d+) blockers\)/i,
    s1,
  );
  if (inventoryBlockers === "Not stated") {
    inventoryBlockers = firstMatch(/inventory gate clean=false\s*\((\d+) blockers\)/i, s1);
  }

  const excluded: string[] = [];
  if (s0.includes("Excluded:")) {
    const after = s0.split("Excluded:")[1] ?? "";
    for (const rawLine of after.split(/\r?\n/)) {
      if (rawLine.startsWith("  - ")) {
        excluded.push(rawLine.slice(4).trim());
      } else if (excluded.length > 0 && rawLine.trim().length > 0 && !rawLine.startsWith(" ")) {
        break;
      }
    }
  }

  const missingConfigs: string[] = [];
  const combinedS1S2 = `${s1}\n${s2}`;
  for (const cfg of [".cdas/sandbox.json", ".cdas/adversary.json"] as const) {
    const escapedCfg = cfg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp(`${escapedCfg}.{0,35}(?:MISSING|not found)`, "i").test(combinedS1S2)) {
      missingConfigs.push(cfg);
    }
  }
  if (missingConfigs.length === 0 && /\.cdas\/adversary\.json:\s*MISSING/i.test(s2)) {
    missingConfigs.push(".cdas/adversary.json");
  }

  const toolCounts: Record<string, number> = {};
  for (const line of s1.split(/\r?\n/)) {
    const m = /^\s*(cdas_[a-zA-Z0-9_]+)\s+(.+?)\s*$/.exec(line);
    if (!m?.[2]) continue;
    const statusToken = (m[2].split(/\s+/)[0] ?? "").replace(/[:,;]+$/, "");
    if (statusToken) {
      toolCounts[statusToken] = (toolCounts[statusToken] ?? 0) + 1;
    }
  }

  const findingCounts: Array<{ rule_id: string; count: number; sample_message: string }> = [];
  let inCounts = false;
  for (const line of s3.split(/\r?\n/)) {
    if (line.trim() === "Counts by id:") {
      inCounts = true;
      continue;
    }
    if (inCounts) {
      if (!line.trim()) {
        if (findingCounts.length > 0) break;
        continue;
      }
      const m = /^\s{2}([A-Za-z0-9_.-]+)\s+(\d+)\s+(.*)$/.exec(line);
      if (m?.[1] && m[2]) {
        findingCounts.push({
          rule_id: m[1],
          count: Number.parseInt(m[2], 10),
          sample_message: (m[3] ?? "").trim(),
        });
      } else if (findingCounts.length > 0) {
        break;
      }
    }
  }

  const priorities: Array<{ level: "HIGH" | "MEDIUM" | "INFO"; title: string; detail: string }> = [];
  if (executedCmds.length > 0 || stage15eNote) {
    let cmdSummary = executedCmds
      .slice(0, 6)
      .map((c) => `[${c.phase}] ${c.detail}`)
      .join("; ");
    if (stage15eNote) {
      cmdSummary = (cmdSummary ? `${cmdSummary} | ` : "") + stage15eNote;
    }
    const imgShort = imageDigest ? ` (${imageDigest.slice(0, 23)}…)` : "";
    if (build === "EXECUTED") priorities.push({ level: "INFO", title: "Successful build", detail: buildLine });
    else if (build === "EXECUTION_FAILED") priorities.push({ level: "HIGH", title: "Build process failed", detail: buildLine });
    const verdicts = interpretedTestResults.flatMap((result) => {
      const host = result.host_results as { status?: string; value?: { verdict?: string } };
      return host?.status === "available" && typeof host.value?.verdict === "string" ? [host.value.verdict] : [];
    });
    if (verdicts.includes("assertion-failure")) priorities.push({ level: "HIGH", title: "Failed tests", detail: `CDAS interpreted test results: ${verdicts.join(", ")}.` });
    if (verdicts.includes("process-failure")) priorities.push({ level: "HIGH", title: "Test process failure", detail: `CDAS interpreted test results: ${verdicts.join(", ")}.` });
    if (verdicts.includes("execution-incomplete")) priorities.push({ level: "MEDIUM", title: "Test execution was incomplete", detail: `CDAS interpreted test results: ${verdicts.join(", ")}.` });
    if (verdicts.some((v) => !["passing-tests", "passing-checks", "assertion-failure", "process-failure", "execution-incomplete"].includes(v))) priorities.push({ level: "MEDIUM", title: "Incomplete test verification", detail: `CDAS interpreted test results: ${verdicts.join(", ")}.` });
    else if (verdicts.length > 0 && verdicts.every((v) => ["passing-tests", "passing-checks"].includes(v))) priorities.push({ level: "INFO", title: "Successful test execution", detail: `CDAS interpreted test results: ${verdicts.join(", ")}.` });
    else priorities.push({ level: "MEDIUM", title: "Test verdict verification is incomplete", detail: `Interpreted test verdicts are unavailable (${testInterpretationStatus}); the separately recorded test execution status is ${tests}.` });
    if (testExecutionComplete === false) priorities.push({ level: "MEDIUM", title: "Test execution was incomplete", detail: "The interpreted test verdicts above are preserved; the run manifest separately records incomplete execution." });
    if (!buildLine && !testLine) priorities.push({ level: "INFO", title: `Stage 15 container build/test${imgShort}`, detail: cmdSummary || "Build and command execution evidence is recorded in Section 2 and Section 4." });
  } else if (build === "NOT_PERFORMED" || tests === "NOT_PERFORMED") {
    priorities.push({
      level: "HIGH",
      title: "Build/test execution was not performed",
      detail:
        "The report cites unavailable verified containment; do not interpret this as a passing build or test suite.",
    });
  }

  if (harnessNote || followUpDirs.length > 0) {
    let detail = harnessNote ? `Harness: ${harnessNote}. ` : "";
    if (followUpDirs[0]) {
      detail += `Reviewer direction: ${followUpDirs[0]}`;
    }
    priorities.push({
      level: "MEDIUM",
      title: "Missing/placeholder scripts.test handled via CDAS test harness",
      detail: detail.trim(),
    });
  }

  if (text.slice(0, 1800).includes("UNVERIFIED") || s1.includes("UNVERIFIED")) {
    priorities.push({
      level: "HIGH",
      title: "Stage 11 scanner catalog verification is incomplete",
      detail:
        "Stage 11 scanner results are UNVERIFIED pending the approved pinned scanner image and Docker end-to-end validation.",
    });
  }
  if (supply === "NOT_READY") {
    priorities.push({
      level: "HIGH",
      title: "Supply-chain review: NOT_READY",
      detail:
        "Open the supply-chain section in Key tool results or Full report for the toolchain advisory finding and gate evidence.",
    });
  }
  if (uniqueFindings !== "0" && uniqueFindings !== "0/unknown") {
    const rulePreview = findingCounts
      .slice(0, 5)
      .map((f) => `${f.rule_id} (${f.count})`)
      .join(", ");
    priorities.push({
      level: "HIGH",
      title: `${uniqueFindings} unique source-located results in Section 3`,
      detail: `Rules: ${rulePreview}. Inspect the Findings view and original evidence.`,
    });
  }
  if (cppFindingsCount !== "0" && cppFindingsCount !== "Not stated") {
    priorities.push({
      level: "HIGH",
      title: `C/C++ structure & risky-API analysis: ${cppFindingsCount} observations (INCONCLUSIVE)`,
      detail: `cdas.source.cpp-structure recorded ${cppFindingsCount} C/C++ observations in Section 4/6, plus ${inventoryBlockers} inventory blockers (header language / compile_commands.json).`,
    });
  }
  const pyFilesNumeric = Number.parseInt(pyFilesCount, 10);
  if (!Number.isNaN(pyFilesNumeric) && pyFilesNumeric > 0) {
    priorities.push({
      level: "MEDIUM",
      title: `Python AST analysis (cdas_analyze_python): ${pyFilesCount} files, ${pyStructuresCount} structures, ${pyRiskyCalls} risky-call observations`,
      detail:
        "Tree-sitter Python 0.25.0 syntax/structure extraction completed; see Key tool results and Raw tool JSON (Sec 6).",
    });
  }
  if (sandbox === "UNAVAILABLE" || missingConfigs.length > 0) {
    let detail = "Active HTTP service adversary tools require .cdas/sandbox.json and .cdas/adversary.json.";
    if (missingConfigs.length > 0) {
      detail += ` Missing: ${missingConfigs.join(", ")}.`;
    }
    priorities.push({
      level: "MEDIUM",
      title: "Active HTTP service adversary coverage is NOT_PERFORMED",
      detail,
    });
  }
  if (excluded.length > 0) {
    priorities.push({
      level: "MEDIUM",
      title: `${excluded.length} exclusion(s) from reviewed snapshot`,
      detail:
        "All report digests describe the reduced tree, not the original repository. Excluded artifacts are not covered by this report.",
    });
  }
  if (design === "FAIL") {
    priorities.push({
      level: "HIGH",
      title: "Design evaluation: FAIL",
      detail:
        "The report identifies unhandled critical failure paths; review Key tool results (cdas_evaluate_design).",
    });
  } else if (design === "NEEDS_SPECIFICATION") {
    priorities.push({
      level: "MEDIUM",
      title: "Design evaluation: NEEDS_SPECIFICATION",
      detail:
        "Expected outcomes and/or entry-module information are missing, so some design checks were not performed.",
    });
  }
  if (priorities.length === 0) {
    priorities.push({
      level: "INFO",
      title: "No priority flags parsed",
      detail: "Open the full report and verify the summary manually.",
    });
  }

  return {
    path: normalizedPath,
    title,
    codebase_root: root,
    generated,
    total_files: totalFiles,
    language_breakdown: langSummary,
    unique_findings: uniqueFindings,
    cpp_structure_observations: cppFindingsCount,
    python_analysis: {
      files: pyFilesCount,
      structures: pyStructuresCount,
      risky_call_observations: pyRiskyCalls,
    },
    endpoints_discovered: endpointsDiscovered,
    dataflow_flows: dataflowFlows,
    value_candidates: valueCandidates,
    inventory_blockers: inventoryBlockers,
    stage15: {
      environment_plan: envPlan,
      build_status: build,
      build_summary: buildLine,
      test_status: tests,
      test_summary: testLine,
      test_interpretation_status: testInterpretationStatus,
      test_execution_complete: testExecutionComplete,
      interpreted_test_results: interpretedTestResults,
      image_digest: imageDigest || null,
      recipe_hash: recipeHash || null,
      executed_commands: executedCmds,
      test_harness: harnessNote || null,
      stage15e_verification: stage15eNote || null,
      follow_up_directions: followUpDirs,
    },
    supply_chain_status: supply,
    design_evaluation_status: design,
    sandbox_status: sandbox,
    excluded_artifacts: excluded,
    missing_configs: missingConfigs,
    tool_status_counts: toolCounts,
    finding_counts_by_rule: findingCounts,
    priorities,
    section6_tools: parseSection6ToolNames(s6),
    dede_discovery_evidence: dedeEvidence ? { path: dedeEvidence[1]!, sha256: dedeEvidence[2]! } : null,
  };
}

export function discoverReportFiles(options?: {
  reportPaths?: string[] | undefined;
  reportDir?: string | undefined;
  config?: LoadedConfig | { reports_dir?: unknown } | null | undefined;
  root?: string | undefined;
}): string[] {
  if (options?.reportPaths && options.reportPaths.length > 0) {
    return options.reportPaths
      .map((p) => path.resolve(p))
      .filter((p) => existsSync(p) && statSync(p).isFile());
  }

  let dir: string;
  if (options?.reportDir) {
    dir = path.resolve(options.reportDir);
  } else {
    const root = options?.root ?? resolveTempRoot();
    const resolved = resolveReportsDir(options?.config, root);
    dir = resolved.dir;
  }

  if (!existsSync(dir) || !statSync(dir).isDirectory()) {
    return [];
  }

  const entries = readdirSync(dir);
  // Sort with plain string comparison (< / >) per D3/D7
  entries.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const discovered: string[] = [];
  for (const entry of entries) {
    if (/^cdas-report-.*\.txt$/i.test(entry)) {
      const candidate = path.resolve(dir, entry);
      if (statSync(candidate).isFile()) {
        discovered.push(candidate);
      }
    }
  }
  return discovered;
}

export async function viewReportsTool(
  args: {
    report_paths?: string[] | undefined;
    report_dir?: string | undefined;
    launch_gui?: boolean | undefined;
  },
  config?: LoadedConfig,
): Promise<ReportViewerToolResponse> {
  const viewerScript = resolveViewerScriptPath();
  const viewerExists = existsSync(viewerScript);

  if (args.report_dir && !path.isAbsolute(args.report_dir)) {
    return {
      ok: false,
      text: canonicalJson({
        error: "INVALID_PATH",
        message: "report_dir must be an absolute path",
      }),
    };
  }
  if (args.report_paths) {
    for (const p of args.report_paths) {
      if (!path.isAbsolute(p)) {
        return {
          ok: false,
          text: canonicalJson({
            error: "INVALID_PATH",
            message: `report_paths entry must be an absolute path: ${p}`,
          }),
        };
      }
    }
  }

  const files = discoverReportFiles({
    ...(args.report_paths ? { reportPaths: args.report_paths } : {}),
    ...(args.report_dir ? { reportDir: args.report_dir } : {}),
    config,
  });

  const summaries: ParsedCdasReportSummary[] = [];
  for (const file of files) {
    const content = readTextBounded(file, 32 * 1024 * 1024);
    summaries.push(parseCdasReport(file, content));
  }

  let guiLaunched = false;
  let guiCommand: string | null = null;
  let guiError: string | null = null;

  if (args.launch_gui) {
    if (!viewerExists) {
      guiError = `Viewer script not found at ${viewerScript}`;
    } else {
      const pythonBin = process.env["CDAS_PYTHON_BIN"] ?? "python";
      const spawnArgs = [viewerScript, ...files];
      guiCommand = [pythonBin, ...spawnArgs].join(" ");
      try {
        const bad = checkSpawnInputs(pythonBin, spawnArgs, undefined);
        if (bad !== "") throw new Error(bad);
        // CORRECTION: if the named python is not on PATH, try the common names before giving up (python3, then py on Windows).
        let bin = pythonBin;
        if (resolveOnPath(bin, process.env) === null) {
          const alt = ["python3", "python", "py"].find((n) => n !== pythonBin && resolveOnPath(n, process.env) !== null);
          if (alt === undefined) throw new Error(`Python ('${pythonBin}') was not found on PATH. Install Python 3 or set CDAS_PYTHON_BIN to its full path.`);
          logSwallowed("report_viewer.python_corrected", new Error(`'${pythonBin}' was not found; using '${alt}' instead`), {}, "INFO");
          bin = alt;
          guiCommand = [bin, ...spawnArgs].join(" ");
        }
        const child = spawn(bin, spawnArgs, {
          detached: true,
          stdio: "ignore",
          windowsHide: false,
        });
        // Without this handler a failed start would be an unhandled 'error' event and could stop the MCP server.
        child.on("error", (e) => { logSwallowed("report_viewer.gui_spawn_failed", e, { bin }, "ERROR"); });
        child.unref();
        guiLaunched = true;
      } catch (err) { logSwallowed("report_viewer.view_reports_tool_failed", err);
        guiError = err instanceof Error ? err.message : String(err);
      }
    }
  }

  const result: ReportViewerResult = {
    schema: "cdas.report_viewer_result.v1",
    status: summaries.length > 0 ? "COMPLETED" : "NO_REPORTS_FOUND",
    viewer_script: viewerScript,
    viewer_script_exists: viewerExists,
    gui_launched: guiLaunched,
    gui_command: guiCommand,
    gui_error: guiError,
    reports_count: summaries.length,
    reports: summaries,
  };

  return {
    ok: true,
    text: canonicalJson(result),
  };
}
