import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { APPROVED_IMAGES, compileSandboxConfig, loadSandboxConfig, SANDBOX_CEILINGS } from "@cdas/runner";
import { builtinRegistry, resolveSensorSandbox, runSensor, CONTAINMENT_UNAVAILABLE } from "../src/index.js";
import { bind, ESLINT_CONFIG, MODE, repo, tempDir, TSCONFIG } from "./fixture.js";

const reg = builtinRegistry();
const CLEAN = { "eslint.config.mjs": ESLINT_CONFIG, "tsconfig.json": TSCONFIG, "src/a.ts": "export const a: number = 1;\n" };
const SCHEMA = "cdas.sandbox_config.v1";
const SCRATCH = testTempPath(import.meta.url, "sensor-sandbox-tests");

describe("repository sandbox configuration (.cdas/sandbox.json) fails closed and can only tighten", () => {
  it("accepts a minimal declaration and applies CDAS defaults", () => {
    const r = compileSandboxConfig({ schema: SCHEMA }, ".cdas/sandbox.json", "a".repeat(64));
    expect(r.status).toBe("CONFIGURED");
    expect(r.config).toMatchObject({ image: APPROVED_IMAGES[0], network: "none", user: "1000:1000", memory_mb: 512, pids: 128 });
  });

  it("refuses fields that would weaken isolation: network, user, mounts, privileged, caps, env, docker binary", () => {
    for (const f of ["network", "user", "mounts", "privileged", "cap_add", "env", "dockerBin", "volumes", "pull"]) {
      const r = compileSandboxConfig({ schema: SCHEMA, [f]: "x" }, ".cdas/sandbox.json", null);
      expect(r.status, f).toBe("UNSUPPORTED");
      expect(r.config).toBeNull();
    }
  });

  it("refuses limits above the CDAS ceilings, unapproved or tag images, wrong schema, wrong types", () => {
    expect(compileSandboxConfig({ schema: SCHEMA, memory_mb: SANDBOX_CEILINGS.memory_mb + 1 }, "p", null).status).toBe("WEAKER_THAN_POLICY");
    expect(compileSandboxConfig({ schema: SCHEMA, pids: 100000 }, "p", null).status).toBe("WEAKER_THAN_POLICY");
    expect(compileSandboxConfig({ schema: SCHEMA, image: "node:22" }, "p", null).status).toBe("UNSUPPORTED");
    expect(compileSandboxConfig({ schema: SCHEMA, image: `evil@sha256:${"0".repeat(64)}` }, "p", null).status).toBe("UNSUPPORTED");
    expect(compileSandboxConfig({ schema: "cdas.sandbox_config.v9" }, "p", null).status).toBe("UNSUPPORTED");
    expect(compileSandboxConfig({}, "p", null).status).toBe("INVALID");
    expect(compileSandboxConfig({ schema: SCHEMA, memory_mb: "lots" }, "p", null).status).toBe("INVALID");
    expect(compileSandboxConfig({ schema: SCHEMA, cpus: -1 }, "p", null).status).toBe("INVALID");
    expect(compileSandboxConfig([1], "p", null).status).toBe("INVALID");
  });

  it("MISSING, malformed JSON, oversized file and symlinked file all yield no configuration", () => {
    const dir = tempDir("sbcfg");
    expect(loadSandboxConfig(dir).status).toBe("MISSING");
    mkdirSync(join(dir, ".cdas"));
    writeFileSync(join(dir, ".cdas", "sandbox.json"), "{ not json");
    expect(loadSandboxConfig(dir).status).toBe("INVALID");
    writeFileSync(join(dir, ".cdas", "sandbox.json"), JSON.stringify({ schema: SCHEMA, pad: "x".repeat(20000) }));
    expect(loadSandboxConfig(dir).status).toBe("INVALID");
    const dir2 = tempDir("sbcfg2");
    mkdirSync(join(dir2, ".cdas"));
    writeFileSync(join(dir2, "real.json"), JSON.stringify({ schema: SCHEMA }));
    try {
      symlinkSync(join(dir2, "real.json"), join(dir2, ".cdas", "sandbox.json"), "file");
      expect(loadSandboxConfig(dir2).status).toBe("UNREADABLE");
    } catch { /* symlink creation not permitted here */ }
  });

  it("a BOM-prefixed file loads and is hashed over its exact bytes", () => {
    const dir = tempDir("sbcfg3");
    mkdirSync(join(dir, ".cdas"));
    writeFileSync(join(dir, ".cdas", "sandbox.json"), "\uFEFF" + JSON.stringify({ schema: SCHEMA, memory_mb: 1024 }));
    const r = loadSandboxConfig(dir);
    expect(r.status).toBe("CONFIGURED");
    expect(r.file_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(r.config!.memory_mb).toBe(1024);
  });
});

describe("resolveSensorSandbox binds the configuration to the subject", () => {
  const withConfig = (cfg: object | null) => repo({ ...CLEAN, ...(cfg ? { ".cdas/sandbox.json": JSON.stringify(cfg) } : {}) });

  it("no file: no sandbox, CONTAINMENT_UNAVAILABLE, and runSensor refuses", async () => {
    const root = withConfig(null);
    const b = bind(root, reg);
    const s = resolveSensorSandbox(root, b, SCRATCH);
    expect(s.sandbox).toBeNull();
    expect(s.reasons[0]).toContain(CONTAINMENT_UNAVAILABLE);
    const r = (await runSensor(reg, "cdas.node.eslint", { root, binding: b, mode: MODE })).result;
    expect(r.status).toBe("NOT_PERFORMED");
  });

  it("bound valid file: sandbox is offered (still unprobed)", () => {
    const root = withConfig({ schema: SCHEMA, memory_mb: 1024 });
    const s = resolveSensorSandbox(root, bind(root, reg), SCRATCH);
    expect(s.reasons).toEqual([]);
    expect(s.sandbox!.config.memory_mb).toBe(1024);
    expect(s.sandbox!.scratchParent).toBe(SCRATCH);
  });

  it("a configuration edited after binding is refused", () => {
    const root = withConfig({ schema: SCHEMA, memory_mb: 1024 });
    const b = bind(root, reg);
    writeFileSync(join(root, ".cdas", "sandbox.json"), JSON.stringify({ schema: SCHEMA, memory_mb: 2048 }));
    const s = resolveSensorSandbox(root, b, SCRATCH);
    expect(s.sandbox).toBeNull();
    expect(s.reasons[0]).toMatch(/changed after binding/);
  });

  it("a configuration excluded from the bound scope is not used", () => {
    const root = withConfig({ schema: SCHEMA });
    const b = bind(root, reg, { scope: { allow: ["src/**", "*.json", "*.mjs"], deny: [".cdas/**"], tools: ["eslint", "typescript"] } });
    const s = resolveSensorSandbox(root, b, SCRATCH);
    expect(s.sandbox).toBeNull();
    expect(s.reasons[0]).toMatch(/not part of the bound subject/);
  });
});
