import { logSwallowed } from "@cdas/core";
/**
 * cdas_test builds the project first and then tests it. The build is one run, so the end-to-end run records that same result as
 * cdas_build's own result (the build commands of cdas_test, with their exit codes and output) instead of building a second time.
 */
export function buildResultFromTest(testText: string): string {
  let result: { commands?: Array<{ purpose?: string; outcome?: string; exit_code?: number | null }>; status?: string; reasons?: string[]; run_manifest?: { digest?: string; path?: string } } = {};
  try { result = JSON.parse(testText) ?? {}; } catch (error) { logSwallowed("build_from_test.result_unreadable", error, {}, "INFO"); }
  const commands = (Array.isArray(result.commands) ? result.commands : []).filter(
    command => command.purpose === "build" && ["EXITED", "TIMEOUT", "OUTPUT_LIMIT"].includes(command.outcome ?? ""),
  );
  const status = commands.length === 0
    ? (result.status === "NOT_APPLICABLE" ? "NOT_APPLICABLE" : "BUILD_NOT_RUN")
    : commands.every(command => command.outcome === "EXITED" && command.exit_code === 0) ? "EXECUTED" : "EXECUTION_FAILED";
  return JSON.stringify({
    schema: "cdas.environment_execution_result.v1",
    action: "build",
    status,
    commands,
    parent_run_manifest: result.run_manifest ?? null,
    parent_status: result.status ?? null,
    ...(status === "BUILD_NOT_RUN" && result.reasons?.length ? { blocked_by: { tool: "cdas_test", status: result.status ?? "UNKNOWN", reasons: result.reasons } } : {}),
    parent_run_manifest_digest: result.run_manifest?.digest ?? null,
    reasons: status === "BUILD_NOT_RUN"
      ? ["Build did not run. The test result contains no observed build command."]
      : status === "NOT_APPLICABLE"
        ? (result.reasons?.length ? result.reasons : ["No build command was applicable for this repository."])
        : [],
  });
}
