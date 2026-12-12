import { describe, expect, it } from "vitest";
import { DockerPlatformError, requireDockerOs } from "../src/docker-platform.js";

describe("selected Docker engine OS", () => {
  it.each(["linux", "linux/amd64", " LINUX\n"])("accepts Linux engine report %j", report => {
    expect(() => requireDockerOs(report, "linux")).not.toThrow();
  });
  it("requests Windows containers for Windows work on a Linux engine", () => {
    expect(() => requireDockerOs("linux", "windows")).toThrow("Please switch Docker Desktop to Windows containers");
  });
  it("preserves typed diagnostics for Linux work on a Windows engine", () => {
    try { requireDockerOs("windows/amd64", "linux"); throw new Error("Expected mismatch"); }
    catch (error) {
      expect(error).toBeInstanceOf(DockerPlatformError);
      expect(error).toMatchObject({ code: "DOCKER_OS_MISMATCH", expected: "linux", actual: "windows" });
    }
  });
});
