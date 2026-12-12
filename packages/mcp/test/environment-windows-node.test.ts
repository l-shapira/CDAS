import { testTempPath } from "../../store/test/helpers.js";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { WindowsContainmentProbeResult, WindowsRunSpec } from "@cdas/runner";
import { environmentExecutionTool as runEnvironmentExecutionTool } from "../src/environment-execution.js";
import type { WindowsHooks } from "../src/environment-windows.js";
import { windowsFixtureRun } from "./windows-fixture-run.js";
import { withReviewExport } from "./dede-test-context.js";

const environmentExecutionTool: typeof runEnvironmentExecutionTool = (action, args) => withReviewExport(args.root, () => runEnvironmentExecutionTool(action, args));

// Fixtures live under the project temp folder, never on C:.
const TMP = testTempPath(import.meta.url, "win-part-tests");
const INTEG = `sha512-${Buffer.alloc(64, 7).toString("base64")}`;
const probe: WindowsContainmentProbeResult = { schema: "cdas.env_windows_containment.v1", status: "AVAILABLE", daemon_os: "windows", isolation: "hyperv", network: "none", user: "ContainerUser", reasons: [] };

/** A Node-only project: the Windows part runs it, since the daemon is Windows and every runnable unit is Node. */
function nodeProject(installed: boolean): string {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "node-"));
  const put = (rel: string, text: string): void => {
    const p = join(dir, rel);
    mkdirSync(join(p, ".."), { recursive: true });
    writeFileSync(p, text);
  };
  put(".nvmrc", "26.12.1\n");
  put("lib/math.js", "module.exports = { add: (a, b) => a + b };\n"); // a module the generated harness can load
  put("package.json", JSON.stringify({ name: "w", version: "1.0.0", main: "lib/math.js",scripts: { build: "node -e \"0\"" }, dependencies: { addon: "1.0.0" } }));
  put("package-lock.json", JSON.stringify({ name: "w", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "w", version: "1.0.0", dependencies: { addon: "1.0.0" } }, "node_modules/addon": { version: "1.0.0", resolved: "https://registry.npmjs.org/addon/-/addon-1.0.0.tgz", integrity: INTEG } } }));
  if (installed) {
    put("node_modules/addon/package.json", JSON.stringify({ name: "addon", version: "1.0.0" }));
    put("node_modules/addon/index.js", "module.exports = 1\n");
  }
  return dir;
}

/** Hooks that record, for each command, whether the installed package and the harness were in the workspace when it ran. */
function recordingHooks(): { hooks: Partial<WindowsHooks>; seen: { modules: boolean; harness: boolean }[] } {
  const seen: { modules: boolean; harness: boolean }[] = [];
  const hooks: Partial<WindowsHooks> = {
    probe: () => probe,
    findImage: async () => "sha256:" + "c".repeat(64),
    build: async () => { throw new Error("the image is already present in this test"); },
    run: async (spec: WindowsRunSpec) => {
      seen.push({
        modules: existsSync(join(spec.workspaceDir, "node_modules", "addon", "index.js")),
        harness: existsSync(join(spec.workspaceDir, ".cdas-test-harness.cjs")),
      });
      return windowsFixtureRun(spec);
    },
  };
  return { hooks, seen };
}

describe("Node packages on the Windows part", () => {
  it("packages installed in the project folder are never copied into the Windows workspace, and the CDAS harness is", async () => {
    const { hooks, seen } = recordingHooks();
    const r = JSON.parse((await environmentExecutionTool("test", { root: nodeProject(true), authorize: true, windowsHooks: hooks })).text);
    expect(r.status).toBe("EXECUTED");
    expect(seen.length).toBeGreaterThanOrEqual(2);
    expect(seen.some((s) => s.modules)).toBe(false);
    expect(seen.every((s) => s.harness)).toBe(true);
    expect(r.dependency_notes.join(" ")).not.toContain("installed yourself");
  });

  it("with downloads waiting for approval nothing is installed, the note says so, and the review still continues", async () => {
    const { hooks, seen } = recordingHooks();
    const r = JSON.parse((await environmentExecutionTool("test", { root: nodeProject(false), authorize: true, windowsHooks: hooks })).text);
    expect(r.dependency_notes.join(" ")).toContain("approve_download");
    expect(seen.length).toBeGreaterThanOrEqual(2);
    expect(seen.some((s) => s.modules)).toBe(false);
    expect(seen.every((s) => s.harness)).toBe(true);
  });
});
