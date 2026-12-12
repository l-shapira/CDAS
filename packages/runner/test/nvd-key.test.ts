import { describe, expect, it } from "vitest";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { resolveNvdKey } from "../src/nvd-key.js";
import { testTempPath } from "../../store/test/helpers.js";

const base = testTempPath(import.meta.url, "nvd-key");
const dir = (): string => {
  const path = join(base, `case-${Date.now()}-${Math.random().toString(16).slice(2)}`);
  mkdirSync(path, { recursive: true });
  return path;
};
const noEnv = (extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => ({ ...extra });

describe("resolveNvdKey", () => {
  it("uses the environment before a caller-provided answer", () => {
    expect(resolveNvdKey(" k1 ", noEnv({ NVD_API_KEY: "k2" }))).toMatchObject({ key: "k2", source: "environment" });
    expect(resolveNvdKey(undefined, noEnv({ NVD_API_KEY: " k2 " }))).toMatchObject({ key: "k2", source: "environment" });
  });

  it("uses NVD_API_KEY before NVD_ENV_FILE", () => {
    const f = join(dir(), "nvd.env");
    writeFileSync(f, "NVD_API_KEY=file-key\n");
    expect(resolveNvdKey(undefined, noEnv({ NVD_API_KEY: "env-key", NVD_ENV_FILE: f }))).toMatchObject({ key: "env-key", source: "environment" });
  });

  it("uses only the explicitly configured file, before a caller-provided answer", () => {
    const f = join(dir(), "nvd.env");
    writeFileSync(f, "NVD_API_KEY=file-key\n");
    expect(resolveNvdKey("provided-key", noEnv({ NVD_ENV_FILE: f }))).toMatchObject({ key: "file-key", source: "nvd.env" });
    expect(resolveNvdKey(undefined, noEnv({ NVD_ENV_FILE: "relative.env" }))).toMatchObject({ key: undefined, source: "none", problem: "NVD_ENV_FILE must be an absolute path" });
  });

  it("uses a provided key only when environment and explicit file do not provide one", () => {
    expect(resolveNvdKey("answer-key", noEnv())).toMatchObject({ key: "answer-key", source: "provided" });
    expect(resolveNvdKey(undefined, noEnv())).toMatchObject({ key: undefined, source: "none" });
  });

  it("reads NVD_API_KEY from the nvd.env file when the variable is empty, and reports only where it came from", () => {
    const f = join(dir(), "nvd.env");
    writeFileSync(f, "# comment\nNVD_API_KEY=\"abc-123\"\r\n");
    const r = resolveNvdKey(undefined, noEnv({ NVD_API_KEY: "  ", NVD_ENV_FILE: f }));
    expect(r).toMatchObject({ key: "abc-123", source: "nvd.env", file: f, problem: null });
  });

  it("a file without a usable line gives no key and a reason that does not contain the file's text", () => {
    const f = join(dir(), "nvd.env");
    writeFileSync(f, "OTHER=secret-value\n");
    const r = resolveNvdKey(undefined, noEnv({ NVD_ENV_FILE: f }));
    expect(r.key === undefined).toBe(true); // compared as a boolean so a failure can never print a key
    expect(r.problem).toMatch(/no NVD_API_KEY line/);
    expect(JSON.stringify(r)).not.toContain("secret-value");
  });
});
