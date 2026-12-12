import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import { writeFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { testTempRoot } from "./helpers.js";

describe("configured Vitest scratch root", () => {
  it("uses the selected test root for fixtures and Node's temp API", () => {
    const selected = process.env.CDAS_TEST_TEMP_ROOT;
    expect(selected, "Vitest global setup must provide CDAS_TEST_TEMP_ROOT").toBeTruthy();
    expect(isAbsolute(testTempRoot(import.meta.url))).toBe(true);
    const base = resolve(selected!);
    const fromOs = relative(base, resolve(tmpdir()));
    expect(fromOs === "" || (!fromOs.startsWith("..") && !isAbsolute(fromOs))).toBe(true);
    const fromFixtureHelper = relative(base, resolve(testTempRoot(import.meta.url)));
    expect(fromFixtureHelper === "" || (!fromFixtureHelper.startsWith("..") && !isAbsolute(fromFixtureHelper))).toBe(true);
  });

  it("rejects a relative explicit test temp root instead of silently falling back", () => {
    vi.stubEnv("CDAS_TEST_TEMP_ROOT", "relative-temp");
    expect(() => testTempRoot(import.meta.url)).toThrow(/CDAS_TEST_TEMP_ROOT must be absolute/);
    vi.unstubAllEnvs();
  });

  it("uses the selected config temp_dir before CDAS_TEMP_DIR", () => {
    const config = join(process.env.CDAS_TEST_TEMP_ROOT!, "temp-root-precedence-config.json");
    const configured = join(process.env.CDAS_TEST_TEMP_ROOT!, "configured-from-file");
    writeFileSync(config, JSON.stringify({ schema: "cdas.config.v1", memory_dir: join(configured, "memory"), temp_dir: configured }));
    vi.stubEnv("CDAS_TEST_TEMP_ROOT", "");
    vi.stubEnv("CDAS_TEST_TEMP", "");
    vi.stubEnv("CDAS_CONFIG", config);
    vi.stubEnv("CDAS_TEMP_DIR", join(process.env.CDAS_TEST_TEMP_ROOT!, "environment-value"));
    expect(testTempRoot(import.meta.url)).toBe(join(configured, "vitest"));
    vi.unstubAllEnvs();
  });
});
