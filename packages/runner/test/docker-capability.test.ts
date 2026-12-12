import { beforeEach, describe, expect, it, vi } from "vitest";

const dockerExec = vi.hoisted(() => vi.fn());
vi.mock("../src/docker.js", () => ({ dockerExec }));

import { clearDockerReadinessCache, dockerReadiness } from "../src/docker-capability.js";

describe("Docker readiness", () => {
  beforeEach(() => { clearDockerReadinessCache(); dockerExec.mockReset(); });

  it("stops retrying when Docker Desktop reports that its engine cannot start", async () => {
    dockerExec.mockResolvedValue({ ok: false, stdout: "", stderr: "Error response from daemon: Docker Desktop is unable to start", timedOut: false });
    const started = Date.now();
    const result = await dockerReadiness({ bin: "docker", env: process.env as Record<string, string> }, { deadlineMs: 300_000, pollMs: 1 });
    expect(result).toMatchObject({ state: "AVAILABLE", ready: false, reason: expect.stringContaining("Docker Desktop is unable to start") });
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(dockerExec).toHaveBeenCalledTimes(1);
  });
});
