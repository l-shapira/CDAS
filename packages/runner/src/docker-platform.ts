import { defaultLogger } from "@cdas/core";

export class DockerPlatformError extends Error {
  readonly code = "DOCKER_OS_MISMATCH";
  constructor(readonly expected: "linux" | "windows", readonly actual: string) {
    super(`DOCKER_OS_MISMATCH: Docker reports '${actual}'; this operation requires ${expected} containers. Please switch Docker Desktop to ${expected === "linux" ? "Linux" : "Windows"} containers (Docker tray menu > Switch to ${expected === "linux" ? "Linux" : "Windows"} containers), then retry. No image pull, build or reviewed code was started by this operation.`);
    defaultLogger.event("docker.platform.mismatch", { expected_os: expected, actual_os: actual, correction: `switch-to-${expected}-containers`, automatic_switch: false }, "WARN");
  }
}

/** Check the selected daemon, never the host OS or a cached readiness answer. */
export function requireDockerOs(reported: string, expected: "linux" | "windows"): void {
  const actual = reported.trim().toLowerCase().split("/")[0] ?? "";
  if (actual !== expected) throw new DockerPlatformError(expected, actual || "unknown");
}
