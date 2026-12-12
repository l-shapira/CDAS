import { describe, expect, it } from "vitest";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, discoverEnvironment, ENV_DEFAULTS, mintWindowsLocalReviewPermit, resolveEnvironment, type SandboxResult, type SandboxRunSpec } from "@cdas/runner";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { captureReviewStage0, contextFor, dedePolicyIdentity, dispatchDedeCommand, documentFor, loadDede, withDedeReview, type WindowsDedeAdapter } from "../src/dede.js";
import { createDedeExecution } from "../src/dede-execution.js";
import { runWindowsPart } from "../src/environment-windows.js";
import { windowsFixtureRun } from "./windows-fixture-run.js";
import type { Stage15CommandScope } from "../src/environment-execution.js";
const scope = (purpose: Stage15CommandScope["purpose"]): Stage15CommandScope => ({ units: ["node:package.json"], manifests: ["package.json"], cwd: ".", group: "review-worker", tools: ["npm"], purpose });

async function setup(runtimeOK = true, failInstall = false, throwProbe = false) {
  const root = fixtureRepo({ "package.json": JSON.stringify({ name: "win-adapter", engines: { node: ENV_DEFAULTS.node.version }, scripts: { build: "node build.cjs" } }),
    "package-lock.json": '{"lockfileVersion":3,"packages":{"":{}}}', "build.cjs": "console.log(42);" });
  const intake = await captureReviewStage0(root), profile = intake.dede!;
  const storage = testTempPath(import.meta.url, `windows-adapter-${Math.random().toString(36).slice(2)}`);
  const review = { reviewId: intake.review_id, profile, policyIdentity: dedePolicyIdentity(), storage };
  const image = "cdas-env:windows-fixture", permit = mintWindowsLocalReviewPermit(image, "fixture", `sha256:${"a".repeat(64)}`, "fixture");
  const calls: SandboxRunSpec[] = [];
  const adapter: WindowsDedeAdapter = { os: "windows", async run(spec) {
    calls.push(spec);
    const probe = spec.argv.includes("--version");
    if (probe && throwProbe) throw new Error("fixture Docker cleanup was not verified");
    return { outcome: "EXITED", exit_code: !probe && failInstall ? 1 : 0, stdout: probe ? (runtimeOK ? spec.argv[0] === "npm" ? ENV_DEFAULTS.node.package_manager.replace(/^npm@/, "") : ENV_DEFAULTS.node.version : "0.0.1") : "fixture action", stderr: "", reasons: [],
      evidence: { probe: [] } as unknown as SandboxResult["evidence"], exit_signal_hint: null, config_sha256: "fixture" };
  } };
  const sandbox = { config: { ...DEFAULT_SANDBOX, image }, environmentPermit: permit, workspaceDir: root, workspaceManifestSha256: "fixture", timeoutMs: 60_000, maxOutputBytes: 4096 };
  const execution = await withDedeReview(review, () => createDedeExecution({ profile, root, deny: [], storage, action: "build", overlays: {}, selections: {}, exclusions: [], sandbox, adapter,
    commands: [{ executable: "npm", args: ["ci", "--offline"], text: "npm ci --offline", scope: scope("install") }, { executable: "npm", args: ["run", "build"], text: "npm run build", scope: scope("build") }] }));
  return { root, profile, storage, review, calls, adapter, sandbox, execution };
}

describe("Windows DEDE export dispatch", () => {
  it("keeps the final export and reports failure when workspace cleanup throws", async () => {
    const s = await setup();
    const read = (path: string) => { try { return readFileSync(join(s.root, path), "utf8"); } catch { return null; } };
    const resolution = resolveEnvironment(discoverEnvironment({ paths: ["package.json", "package-lock.json", "build.cjs"], read: path => read(path) ?? "" }), read);
    const result = await withDedeReview(s.review, () => runWindowsPart({ action: "build", resolution, commands: [{ executable: "npm", args: ["run", "build"], text: "npm run build", scope: scope("build") }],
      cacheRoot: s.storage, runApproved: true, downloads: "registry_only", approveDownload: true,
      dede: { root: s.root, profile: s.profile, deny: [], overlays: {}, selections: {}, exclusions: [] },
      makeWorkspace: () => ({ dir: s.root, manifest_sha256: "fixture", destroy() { throw new Error("fixture workspace locked"); } }),
    }, { probe: () => ({ schema: "cdas.env_windows_containment.v1", status: "AVAILABLE", daemon_os: "windows", isolation: "hyperv", network: "none", user: "ContainerUser", reasons: [] }),
      findImage: async () => `sha256:${"a".repeat(64)}`, build: async () => { throw new Error("Unexpected image acquisition"); }, run: async spec => windowsFixtureRun(spec) }));
    expect(result.status).toBe("EXECUTION_FAILED");
    expect(result.reasons.join(" ")).toContain("workspace cleanup could not be verified");
    expect(result.environment_specification?.final).toBeTruthy();
    await withDedeReview(s.review, async () => {
      const { bundle } = await loadDede(result.environment_specification!.final, contextFor(documentFor(s.profile)), { reviewId: s.review.reviewId, storage: s.storage });
      expect(bundle.document.reconciliation.observations.some(o => o.kind === "execution")).toBe(true);
    });
  });
  it("retains runtime infrastructure exceptions as unavailable evidence without dispatching project commands", async () => {
    const s = await setup(true, false, true);
    await expect(s.execution.execute(0, s.sandbox)).rejects.toThrow("prerequisites");
    const final = await s.execution.finish();
    await withDedeReview(s.review, async () => {
      const { bundle } = await loadDede(final.path, contextFor(documentFor(s.profile)), final.access);
      expect(bundle.document.reconciliation.observations).toHaveLength(1);
      expect(bundle.document.reconciliation.observations[0]).toMatchObject({ kind: "property", outcome: "unavailable", exitCode: null });
      expect(s.calls).toHaveLength(1);
    });
  });
  it("loads the production schema and enforces approval, prerequisite, limit, platform and current source guards", async () => {
    const s = await setup();
    await withDedeReview(s.review, async () => {
      const { bundle } = await loadDede(s.execution.initialExport.path, contextFor(documentFor(s.profile)), s.execution.initialExport.access);
      const command = bundle.document.plan.recipes.flatMap(r => r.commands)[0]!;
      const input = { root: s.root, deny: [], authorized: false, completedPrerequisites: command.prerequisites, sandbox: s.sandbox, adapter: s.adapter };
      await expect(dispatchDedeCommand(bundle, command.id, input)).rejects.toMatchObject({ code: "AUTHORIZATION_REQUIRED" });
      await expect(s.execution.execute(1, s.sandbox)).rejects.toThrow("prerequisites");
      await expect(dispatchDedeCommand(bundle, command.id, { ...input, authorized: true, sandbox: { ...s.sandbox, timeoutMs: 60_001 } })).rejects.toThrow("planned limits");
      await expect(dispatchDedeCommand(bundle, command.id, { ...input, authorized: true, adapter: undefined } as unknown as Parameters<typeof dispatchDedeCommand>[2])).rejects.toThrow("different execution platform");
      expect(s.calls).toHaveLength(1); // Only the actual simulated runtime probe.
      await s.execution.execute(0, s.sandbox);
      await s.execution.execute(1, s.sandbox);
      writeFileSync(join(s.root, "build.cjs"), "source changed");
      await expect(s.execution.execute(0, s.sandbox)).rejects.toThrow();
      expect(s.calls).toHaveLength(5); // Primary probe, then npm probe and action for each disposable worker.
    });
  });
  it("retains a failed runtime observation and blocks all project commands", async () => {
    const s = await setup(false);
    await expect(s.execution.execute(0, s.sandbox)).rejects.toThrow("prerequisites");
    const final = await s.execution.finish();
    await withDedeReview(s.review, async () => {
      const { bundle } = await loadDede(final.path, contextFor(documentFor(s.profile)), final.access);
      expect(bundle.document.reconciliation.observations).toHaveLength(1);
      expect(bundle.document.reconciliation.observations[0]).toMatchObject({ kind: "property", outcome: "failed", properties: { "runtime.version": { status: "available", value: "0.0.1" } } });
      expect(s.execution.runtimeVersions).toEqual([]);
      expect(s.calls).toHaveLength(1);
    });
  });
  it("retains installation failure without allowing dependent build or claiming verified Windows controls", async () => {
    const s = await setup(true, true);
    await s.execution.execute(0, s.sandbox);
    await expect(s.execution.execute(1, s.sandbox)).rejects.toThrow("prerequisites");
    const final = await s.execution.finish();
    await withDedeReview(s.review, async () => {
      const { bundle } = await loadDede(final.path, contextFor(documentFor(s.profile)), final.access);
      expect(bundle.document.reconciliation.observations.at(-1)).toMatchObject({ kind: "installation", outcome: "failed", executor: "CDAS.runInWindowsSandbox", controls: { status: "unprobed" } });
      expect(s.calls).toHaveLength(3);
    });
  });
});
