import { getApprovedEnvironmentExecution, NODE_IMAGES, type SandboxResult, type WindowsRunSpec } from "@cdas/runner";

/** Simulated runner output for adapter tests; never evidence of live containment. */
export function windowsFixtureRun(spec: WindowsRunSpec): SandboxResult {
  const environment = getApprovedEnvironmentExecution(spec.environmentPermit)!;
  const tool = spec.argv[0]!.includes("python") ? "python" : /node|npm/.test(spec.argv[0]!) ? "node" : "dotnet";
  const ecosystem = environment.ecosystems.find(e => e.language === tool);
  const version = ecosystem?.requirements.find(r => r.component === tool)?.version ?? ecosystem?.requirements.find(r => r.component === "sdk")?.version;
  return { outcome: "EXITED", exit_code: 0, exit_signal_hint: null,
    stdout: spec.argv.includes("--version") ? `${spec.argv[0]!.includes("npm") ? NODE_IMAGES.find(i => i.version === version)?.package_manager.replace(/^npm@/, "") : version}\n` : "", stderr: "", reasons: [],
    evidence: { probe: [] } as unknown as SandboxResult["evidence"], config_sha256: "fixture" };
}
