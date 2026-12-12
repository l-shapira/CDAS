import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { canonical, type Observation } from "@cdas/dede";
import { buildEnvironmentImage, createEnvironmentFetchManifest, createWorkspace, DEFAULT_SANDBOX,
  discoverDocker, discoverEnvironment, dockerExec, ENV_DEFAULTS, mintLocalReviewPermit,
  planEnvironmentRecipe, resolveEnvironment } from "@cdas/runner";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { runInventory } from "@cdas/repo-intel";
import { cdasPolicy } from "../src/inventory.js";
import { captureReviewStage0, contextFor, dedeScope, dispatchDedeCommand, documentFor, hostPlanningInputs, loadDede, publishDede, withDedeReview, dedePolicyIdentity } from "../src/dede.js";

describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("DEDE exported commands in real Docker", () => {
  it("cold-loads an export, provisions its Node runtime, and runs npm ci/build/test with verified isolation", async () => {
    const cli = discoverDocker();
    const daemon = await dockerExec(cli, ["info", "--format", "{{.OSType}}"]);
    expect(daemon.ok, daemon.stderr).toBe(true);
    expect(daemon.stdout.trim()).toBe("linux");
    const files = {
      "app/package.json": JSON.stringify({ name: "dede-live", version: "1.0.0", engines: { node: ENV_DEFAULTS.node.version },
        scripts: { build: "node build.cjs", test: "node --test --test-reporter=tap test.cjs" } }),
      "app/package-lock.json": JSON.stringify({ name: "dede-live", version: "1.0.0", lockfileVersion: 3,
        packages: { "": { name: "dede-live", version: "1.0.0", engines: { node: ENV_DEFAULTS.node.version } } } }),
      "app/build.cjs": "const fs=require('node:fs');if(fs.existsSync('fail.marker')){console.error('EXPECTED_BUILD_FAILURE');process.exit(9);}if(fs.existsSync('wait.marker')){setInterval(()=>{},1000);}else{fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/value.cjs','module.exports=42;');fs.writeFileSync('dist/build.json',JSON.stringify({cwd:process.cwd(),version:process.version,uid:process.getuid(),interfaces:Object.keys(require('node:os').networkInterfaces()).filter(n=>n!=='lo')}));console.log('DEDE_BUILD_OK');console.log('token=HOST_OUTPUT_FIXTURE_SECRET');}\n",
      "app/test.cjs": "const {test}=require('node:test');const assert=require('node:assert/strict');test('exported build artifact is usable',()=>{assert.equal(require('./dist/value.cjs'),42);assert.equal(process.cwd(),'/work/app');assert.notEqual(process.getuid(),0);});\n",
    };
    const root = fixtureRepo(files);
    const intake = await captureReviewStage0(root);
    const reviewId = `live-${randomUUID()}`;
    const storage = testTempPath(import.meta.url, "dede-live-exports");
    await withDedeReview({ reviewId, profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage }, async () => {
    const document = documentFor(intake.dede!);
    const saved = await publishDede(document, reviewId, root, storage);
    const { bundle } = await loadDede(saved.path, contextFor(document), saved.access);
    const recipe = bundle.document.plan.recipes.find(r => r.cwd === "app")!;
    expect(recipe.runtime.selected).toBe(ENV_DEFAULTS.node.version);
    expect(recipe.unresolved).toEqual([]);
    expect(recipe.commands.map(c => c.purpose)).toEqual(["install", "build", "test"]);
    const read = (path: string) => files[path as keyof typeof files] ?? null;
    const planned = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: Object.keys(files), read }), read), read);
    expect(planned.status).toBe("READY_FOR_FETCH");
    const manifest = createEnvironmentFetchManifest(planned.recipe!, planned.recipe_hash!);
    expect(manifest.items).toHaveLength(0);
    const base = await dockerExec(cli, ["image", "inspect", planned.recipe!.baseImage.reference]);
    expect(base.ok, base.stderr).toBe(true);
    const built = await buildEnvironmentImage(planned.recipe!, planned.recipe_hash!, manifest,
      { schema: "cdas.env_fetch_result.v1", status: "FETCHED", failure_code: null,
        records: [{ id: "base-image", status: "FETCHED", sha256: planned.recipe!.baseImage.digest, bytes: 0 }] },
      testTempPath(import.meta.url, "dede-live-image"));
    expect(built.status, JSON.stringify(built)).toBe("IMAGE_VALIDATED");
    expect(built.probe.every(p => p.status === "PASS")).toBe(true);
    const permit = mintLocalReviewPermit(planned.recipe!, planned.recipe_hash!, built.image_digest!);
    expect(permit).not.toBeNull();
    const binding = runInventory(root, { scope: dedeScope(), policy: cdasPolicy() }).binding;
    const parent = testTempPath(import.meta.url, "dede-live-scratch"); mkdirSync(parent, { recursive: true });
    const workspace = createWorkspace({ root, files: binding.files, parent, name: `export-${randomUUID()}`, limits: binding.limits });
    const completed = [`${recipe.project}:runtime`];
    const runs: Awaited<ReturnType<typeof dispatchDedeCommand>>[] = [];
    const observations: Observation[] = [];
    const input = () => ({ root, deny: [], authorized: true, completedPrerequisites: [...completed], sandbox: {
      config: { ...DEFAULT_SANDBOX, image: `cdas-env:${planned.recipe_hash}` }, environmentPermit: permit!,
      workspaceDir: workspace.dir, workspaceWritable: true, workspaceManifestSha256: workspace.manifest_sha256,
      env: { HOME: "/tmp", npm_config_cache: "/tmp/npm", npm_config_offline: "true", npm_config_audit: "false", npm_config_fund: "false" },
      timeoutMs: 60_000, maxOutputBytes: 1024 * 1024,
    } });
    try {
      await expect(dispatchDedeCommand(bundle, recipe.commands[0]!.id, { ...input(), authorized: false })).rejects.toMatchObject({ code: "AUTHORIZATION_REQUIRED" });
      await expect(dispatchDedeCommand(bundle, recipe.commands[2]!.id, input())).rejects.toMatchObject({ code: "INVALID_INPUT" });
      const baseInputs = hostPlanningInputs();
      const incompatible = documentFor(intake.dede!, { ...baseInputs, context: { ...baseInputs.context!, platform: { status: "available", value: { os: "linux", architecture: "arm64" } } } });
      const incompatibleSaved = await publishDede(incompatible, reviewId, root, storage);
      const incompatibleBundle = await loadDede(incompatibleSaved.path, contextFor(incompatible), incompatibleSaved.access);
      await expect(dispatchDedeCommand(incompatibleBundle.bundle, recipe.commands[0]!.id, input())).rejects.toThrow("platform differs from verified environment permit");
      for (const command of recipe.commands) {
        const result = await dispatchDedeCommand(bundle, command.id, input());
        runs.push(result); observations.push(result.observation);
        expect(result.run.outcome, JSON.stringify(result)).toBe("EXITED");
        expect(result.run.exit_code, JSON.stringify(result)).toBe(0);
        expect(result.run.evidence.cleanup_verified).toBe(true);
        expect(result.run.evidence.network).toBe("none");
        expect(result.run.evidence.environment_binding?.image_digest).toBe(built.image_digest);
        expect(result.observation.outcome).toBe("succeeded");
        expect(result.observation.environmentId).toBe(bundle.document.plan.environmentId);
        completed.push(command.id);
      }
      expect(runs[0]!.run.evidence.argv).toContain("ci");
      expect(runs[1]!.run.stdout).toContain("DEDE_BUILD_OK");
      expect(runs[1]!.run.stdout).not.toContain("HOST_OUTPUT_FIXTURE_SECRET");
      expect(Buffer.from(Object.values(runs[1]!.attachments)[0]!).toString()).not.toContain("HOST_OUTPUT_FIXTURE_SECRET");
      expect(runs[2]!.run.stdout).toContain("# pass 1");
      expect(runs[2]!.observation.hostResults).toMatchObject({ status: "available", value: { authority: "CDAS", verdict: "passing-tests", passed: 1 } });
      writeFileSync(join(workspace.dir, "app/fail.marker"), "fixture-controlled failure");
      const failed = await dispatchDedeCommand(bundle, recipe.commands[1]!.id, input());
      expect(failed.run.exit_code).toBe(9);
      expect(failed.observation).toMatchObject({ outcome: "failed", exitCode: 9 });
      unlinkSync(join(workspace.dir, "app/fail.marker"));
      writeFileSync(join(workspace.dir, "app/wait.marker"), "fixture-controlled wait");
      const short = input();
      const timed = await dispatchDedeCommand(bundle, recipe.commands[1]!.id, { ...short, sandbox: { ...short.sandbox, timeoutMs: 4000 } });
      expect(timed.run.outcome).toBe("TIMEOUT");
      expect(timed.observation.outcome).toBe("timed-out");
      const controller = new AbortController(), cancellation = input();
      const timer = setTimeout(() => controller.abort(), 5000);
      let cancelled: Awaited<ReturnType<typeof dispatchDedeCommand>>;
      try { cancelled = await dispatchDedeCommand(bundle, recipe.commands[1]!.id, { ...cancellation, sandbox: { ...cancellation.sandbox, signal: controller.signal } }); }
      finally { clearTimeout(timer); }
      expect(cancelled.observation.outcome).toBe("cancelled");
      expect(cancelled.run.evidence.cleanup_verified).toBe(true);
      unlinkSync(join(workspace.dir, "app/wait.marker"));
      runs.push(failed, timed, cancelled); observations.push(failed.observation, timed.observation, cancelled.observation);
      unlinkSync(join(workspace.dir, "app/package-lock.json"));
      const failedInstall = await dispatchDedeCommand(bundle, recipe.commands[0]!.id, input());
      expect(failedInstall.observation).toMatchObject({ kind: "installation", outcome: "failed" });
      expect(failedInstall.run.exit_code).not.toBe(0);
      runs.push(failedInstall); observations.push(failedInstall.observation);
      await expect(dispatchDedeCommand(bundle, recipe.commands[1]!.id, { ...input(), completedPrerequisites: [`${recipe.project}:runtime`] })).rejects.toMatchObject({ code: "INVALID_INPUT" });
      const observedDocument = documentFor(intake.dede!, document.plan.inputs, observations.map((observation, sequence) => ({ ...observation, sequence })));
      const attachments = Object.assign({}, ...runs.map(run => run.attachments)) as Record<string, Uint8Array>;
      const final = await publishDede(observedDocument, reviewId, root, storage, { scopeIdentity: intake.dede!.inventory.scopeIdentity, async read(path) { return attachments[path] ? { status: "available", value: attachments[path] } : { status: "absent", reason: "No attempt output" }; } });
      const finalLoaded = await loadDede(final.path, contextFor(observedDocument), final.access);
      expect(finalLoaded.bundle.document.reconciliation.observations).toHaveLength(observations.length);
      expect(finalLoaded.bundle.document.reconciliation.observations.some(observation => observation.outcome === "timed-out")).toBe(true);
      const artifact = JSON.parse(readFileSync(join(workspace.dir, "app/dist/build.json"), "utf8"));
      expect(artifact).toMatchObject({ cwd: "/work/app", version: `v${recipe.runtime.selected}`, uid: 1000, interfaces: [] });
      expect(existsSync(join(root, "app/dist"))).toBe(false);
      for (const [path, content] of Object.entries(files)) expect(readFileSync(join(root, path), "utf8")).toBe(content);
      if (process.env.DEDE_LIVE_EVIDENCE) {
        mkdirSync(process.env.DEDE_LIVE_EVIDENCE, { recursive: true });
        writeFileSync(join(process.env.DEDE_LIVE_EVIDENCE, "execution.json"), JSON.stringify({ built, artifact, observations, runs }, null, 2));
        writeFileSync(join(process.env.DEDE_LIVE_EVIDENCE, "export.json"), canonical(bundle));
      }
      writeFileSync(join(root, "app/build.cjs"), `${files["app/build.cjs"]}// changed after export\n`);
      await expect(dispatchDedeCommand(bundle, recipe.commands[1]!.id, input())).rejects.toMatchObject({ code: "BINDING_MISMATCH" });
    } finally {
      workspace.destroy();
      expect(existsSync(workspace.dir)).toBe(false);
    }
    });
  }, 600_000);
});
