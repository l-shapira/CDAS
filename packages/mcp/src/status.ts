import { SCHEMA_VERSION, type Status } from "@cdas/core";

export const TOOL_NAMES = [
  "cdas_get_status",
  "cdas_stage0_preflight",
  "cdas_inventory",
  "cdas_toolchain",
  "cdas_environment_plan",
  "cdas_analyze_python",
  "cdas_get_context",
  "cdas_build",
  "cdas_test",
  "cdas_trace_dataflow",
  "cdas_get_attack_graph",
  "cdas_challenge_plan",
  "cdas_sandbox_status",
  "cdas_record_inception_snapshot",
  "cdas_submission_report",
  "cdas_acknowledge_submission",
  "cdas_mutate_request",
  "cdas_replay_request",
  "cdas_test_contract",
  "cdas_run_adversarial",
  "cdas_test_authorization",
  "cdas_test_workflow",
  "cdas_test_concurrency",
  "cdas_endpoint_coverage",
  "cdas_test_webhooks",
  "cdas_test_transport",
  "cdas_test_buffer",
  "cdas_test_crash",
  "cdas_test_offline_license",
  "cdas_validate_finding",
  "cdas_run_poc",
  "cdas_chain_findings",
  "cdas_evaluate_design",
  "cdas_supply_chain_review",
  "cdas_request_human_decision",
  "cdas_submit_human_decision",
  "cdas_verify_release_authorization",
  "cdas_get_decision_receipt",
  "cdas_revoke_decision",
  "cdas_view_reports",
] as const;

/** Stage 14 (human authorization: cdas_request_human_decision, cdas_submit_human_decision, cdas_verify_release_authorization, cdas_get_decision_receipt, cdas_revoke_decision), Stage 11 (supply chain: cdas_supply_chain_review), Stage 13 (design evaluation: cdas_evaluate_design), Stage 12, Stage 9e, Stage 9d, Stage 9c, Stage 9a, Stage 8c, Stage 8b, Stage 8a, Stage 7, Stage 5 Python syntax/structure adapter. */
export const STAGE = 14;

export function getStatus(): Status {
  return {
    schema: SCHEMA_VERSION,
    server: "cdas-codebase-deep-analysis-system",
    version: "0.0.0",
    stage: STAGE,
    deterministic_only: true,
    tools: [...TOOL_NAMES],
  };
}
