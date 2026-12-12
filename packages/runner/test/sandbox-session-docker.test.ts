import { beforeAll, describe, expect, it } from "vitest";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildEnvironmentImage, createEnvironmentFetchManifest, createWorkspace, DEFAULT_SANDBOX, discoverDocker,
  discoverEnvironment, dockerExec, ENV_DEFAULTS, mintLocalReviewPermit, openSandboxSession, planEnvironmentRecipe,
  resolveEnvironment, type SandboxRunSpec } from "../src/index.js";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { runInventory } from "@cdas/repo-intel";

describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("real Linux review-worker lifecycle", () => {
  const sessionFiles = { "package.json": JSON.stringify({ name: "session-acceptance", engines: { node: ENV_DEFAULTS.node.version } }), "input.txt": "bound-source" };
  let spec: SandboxRunSpec, destroy: () => void;
  beforeAll(async () => {
    const files = sessionFiles;
    const read = (path: string) => files[path as keyof typeof files] ?? null;
    const plan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read }), read), read);
    expect(plan.status, JSON.stringify(plan)).toBe("READY_FOR_FETCH");
    const manifest = createEnvironmentFetchManifest(plan.recipe!, plan.recipe_hash!);
    expect(manifest.items).toEqual([]);
    const built = await buildEnvironmentImage(plan.recipe!, plan.recipe_hash!, manifest,
      { schema: "cdas.env_fetch_result.v1", status: "FETCHED", failure_code: null, records: [{ id: "base-image", status: "FETCHED", sha256: plan.recipe!.baseImage.digest, bytes: 0 }] }, testTempPath(import.meta.url, "image"));
    expect(built.status, JSON.stringify(built)).toBe("IMAGE_VALIDATED");
    const permit = mintLocalReviewPermit(plan.recipe!, plan.recipe_hash!, built.image_digest!)!;
    const root = fixtureRepo(files), binding = runInventory(root).binding;
    const parent = testTempPath(import.meta.url, "workspace"); mkdirSync(parent, { recursive: true });
    const workspace = createWorkspace({ root, files: binding.files, parent, name: "session", limits: binding.limits }); destroy = () => workspace.destroy();
    spec = { config: { ...DEFAULT_SANDBOX, image: `cdas-env:${plan.recipe_hash}` }, environmentPermit: permit,
      workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256,
      env: { HOME: "/tmp" }, argv: ["node", "--version"], timeoutMs: 60_000, maxOutputBytes: 64 * 1024 };
  }, 240_000);
  it("preserves state and identity, kills action children and verifies final removal", async () => {
    const session = await openSandboxSession(spec, undefined, undefined, 120_000);
    try {
      const first = await session.run({ ...spec, argv: ["node", "-e", "require('node:fs').writeFileSync('/work/output.txt','42');console.log(process.getuid());const p=require('node:child_process').spawn('sleep',['600'],{stdio:'ignore'});p.unref()"] });
      expect(first.exit_code, JSON.stringify(first)).toBe(0);
      expect(first.stdout.trim()).not.toBe("0");
      const second = await session.run({ ...spec, argv: ["node", "-e", "console.log(require('node:fs').readFileSync('/work/output.txt','utf8'))"] });
      expect(second.stdout.trim()).toBe("42");
      expect(first.evidence.session!.container_id).toBe(session.containerId);
      expect(second.evidence.session!.container_id).toBe(session.containerId);
      expect(second.evidence.session!.started_at).toBe(first.evidence.session!.started_at);
      if (process.env.DEDE_ACCEPTANCE_EVIDENCE) { mkdirSync(process.env.DEDE_ACCEPTANCE_EVIDENCE, { recursive: true }); writeFileSync(join(process.env.DEDE_ACCEPTANCE_EVIDENCE, "session.json"), JSON.stringify({ first, second }, null, 2)); }
    } finally {
      const closed = await session.close();
      expect(closed.outcome, JSON.stringify(closed)).toBe("EXITED");
      expect(closed.evidence.cleanup_verified).toBe(true);
    }
  }, 180_000);
  it("rejects changed source/permit bindings and isolates a later review's workspace and tmpfs", async () => {
    const firstSession = await openSandboxSession(spec, undefined, undefined, 120_000);
    let firstClosed = false;
    try {
      await expect(firstSession.run({ ...spec, workspaceManifestSha256: "f".repeat(64) })).rejects.toThrow("authority or limits");
      await expect(firstSession.run({ ...spec, environmentPermit: { ...spec.environmentPermit! } })).rejects.toThrow("authority or limits");
      const first = await firstSession.run({ ...spec, argv: ["node", "-e", "require('node:fs').writeFileSync('/work/private.txt','review-one');require('node:fs').writeFileSync('/tmp/private.txt','worker-one');console.log('FIRST_REVIEW_WRITTEN')"] });
      expect(first.exit_code, JSON.stringify(first)).toBe(0);
      expect(first.stdout).toContain("FIRST_REVIEW_WRITTEN");
    } finally {
      const closed = await firstSession.close(); firstClosed = closed.evidence.cleanup_verified;
      expect(firstClosed).toBe(true);
    }

    const secondRoot = fixtureRepo(sessionFiles), secondBinding = runInventory(secondRoot).binding;
    const parent = testTempPath(import.meta.url, "workspace"); mkdirSync(parent, { recursive: true });
    const secondWorkspace = createWorkspace({ root: secondRoot, files: secondBinding.files, parent, name: "session-isolated-review", limits: secondBinding.limits });
    const secondSpec = { ...spec, workspaceDir: secondWorkspace.dir, workspaceManifestSha256: secondWorkspace.manifest_sha256 };
    try {
      const secondSession = await openSandboxSession(secondSpec, undefined, undefined, 120_000);
      let secondClosed = false;
      try {
        const second = await secondSession.run({ ...secondSpec, argv: ["node", "-e", "const fs=require('node:fs');if(fs.existsSync('/work/private.txt')||fs.existsSync('/tmp/private.txt'))process.exit(3);console.log('SECOND_REVIEW_ISOLATED')"] });
        expect(second.exit_code, JSON.stringify(second)).toBe(0);
        expect(second.stdout).toContain("SECOND_REVIEW_ISOLATED");
        expect(second.evidence.session?.container_id).not.toBe(firstSession.containerId);
        const secondClose = await secondSession.close(); secondClosed = secondClose.evidence.cleanup_verified;
        expect(secondClosed).toBe(true);
        if (process.env.DEDE_ACCEPTANCE_EVIDENCE) { mkdirSync(process.env.DEDE_ACCEPTANCE_EVIDENCE, { recursive: true }); writeFileSync(join(process.env.DEDE_ACCEPTANCE_EVIDENCE, "session-isolation.json"), JSON.stringify({ firstClosed, second, cleanup_verified: secondClosed }, null, 2)); }
      } finally {
        if (!secondClosed) expect((await secondSession.close()).evidence.cleanup_verified).toBe(true);
      }
    } finally { secondWorkspace.destroy(); }
  }, 240_000);
  it("invalidates timeout, cancellation and external restart with verified removal", async () => {
    try {
      for (const mode of ["timeout", "cancel", "restart", "crash"] as const) {
        const session = await openSandboxSession(spec, undefined, undefined, 120_000);
        try {
          if (mode === "restart" || mode === "crash") {
            expect((await dockerExec(discoverDocker(), [mode === "restart" ? "restart" : "kill", session.containerId])).ok).toBe(true);
            await expect(session.run(spec)).rejects.toThrow(mode === "restart" ? /restart/i : /stopped|identity/i);
          } else {
            const controller = new AbortController();
            const timer = mode === "cancel" ? setTimeout(() => controller.abort(), 1000) : null;
            try {
              const run = await session.run({ ...spec, argv: ["node", "-e", "setInterval(()=>{},1000)"], timeoutMs: mode === "timeout" ? 1000 : 60_000, signal: controller.signal });
              expect(run.outcome).toBe(mode === "timeout" ? "TIMEOUT" : "SPAWN_ERROR");
              if (mode === "cancel") expect(controller.signal.aborted).toBe(true);
            } finally { if (timer) clearTimeout(timer); }
          }
          await expect(session.run(spec)).rejects.toThrow(/invalidated|closed/);
        } finally { expect((await session.close()).evidence.cleanup_verified).toBe(true); }
      }
    } finally { destroy(); }
  }, 240_000);
});
