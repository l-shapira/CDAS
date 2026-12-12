import { afterEach, describe, expect, it } from "vitest";
import { discoverDocker } from "../src/docker.js";
import { dockerCommandEnvironment } from "../src/docker-run.js";

const names = ["TEMP", "TMP", "TMPDIR", "DOCKER_CONTEXT", "NVD_API_KEY", "CDAS_TEST_SECRET"] as const;
const saved = Object.fromEntries(names.map((name) => [name, process.env[name]]));

describe("Docker CLI environment", () => {
  afterEach(() => {
    for (const name of names) {
      const value = saved[name];
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  });

  it("preserves the configured host temporary root for Docker subprocesses", () => {
    process.env.TEMP = "E:\\cdas-data\\temp";
    process.env.TMP = "E:\\cdas-data\\temp";
    process.env.TMPDIR = "E:\\cdas-data\\temp";

    expect(discoverDocker().env).toMatchObject({
      TEMP: "E:\\cdas-data\\temp",
      TMP: "E:\\cdas-data\\temp",
      TMPDIR: "E:\\cdas-data\\temp",
    });
  });

  it("keeps the configured temp root when Docker callers provide a curated environment", () => {
    process.env.TEMP = "E:\\cdas-data\\temp";
    process.env.TMP = "E:\\cdas-data\\temp";
    process.env.TMPDIR = "E:\\cdas-data\\temp";

    expect(dockerCommandEnvironment({ PATH: "C:\\tools" })).toMatchObject({
      PATH: "C:\\tools",
      TEMP: "E:\\cdas-data\\temp",
      TMP: "E:\\cdas-data\\temp",
      TMPDIR: "E:\\cdas-data\\temp",
    });
    expect(dockerCommandEnvironment({ TEMP: "E:\\operation\\temp" })).toMatchObject({
      TEMP: "E:\\operation\\temp",
      TMP: "E:\\cdas-data\\temp",
      TMPDIR: "E:\\cdas-data\\temp",
    });
  });

  it("inherits Docker connection settings without passing unrelated host secrets", () => {
    process.env.DOCKER_CONTEXT = "cdas-engine";
    process.env.NVD_API_KEY = "must-not-leak";
    process.env.CDAS_TEST_SECRET = "must-not-leak";

    expect(dockerCommandEnvironment({ DOCKER_BUILDKIT: "1", BUILDKIT_PROGRESS: "plain" })).toMatchObject({
      DOCKER_CONTEXT: "cdas-engine",
      DOCKER_BUILDKIT: "1",
      BUILDKIT_PROGRESS: "plain",
    });
    expect(dockerCommandEnvironment({ DOCKER_BUILDKIT: "1" })).not.toHaveProperty("NVD_API_KEY");
    expect(dockerCommandEnvironment({ DOCKER_BUILDKIT: "1" })).not.toHaveProperty("CDAS_TEST_SECRET");
  });
});
