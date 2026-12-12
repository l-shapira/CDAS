import { describe, expect, it } from "vitest";
import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { BUILD_BACKENDS, ENV_DEFAULTS } from "@cdas/runner";
import { fixtureRepo } from "../../store/test/helpers.js";
import { environmentExecutionTool } from "../src/environment-execution.js";
import { captureReviewStage0, dedePolicyIdentity, withDedeReview } from "../src/dede.js";
import { withStage0 } from "../src/stage0.js";
import { resolveCacheRoot } from "../src/cache-root.js";

describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("installed combined Node/Python worker", () => {
  it("installs both nonempty locks offline, measures distinct managers and retains one-worker evidence", async ({ signal }) => {
    const pkg = BUILD_BACKENDS.find(p => p.name === "flit-core")!, wheel = pkg.files[0]!;
    const files = {
      "web/package.json": JSON.stringify({ name: "polyglot-web", version: "1.0.0", engines: { node: ENV_DEFAULTS.node.version }, dependencies: { semver: "7.7.3" }, scripts: { test: "node --test --test-reporter=tap test.cjs" } }),
      "web/package-lock.json": JSON.stringify({ name: "polyglot-web", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "polyglot-web", version: "1.0.0", dependencies: { semver: "7.7.3" }, engines: { node: ENV_DEFAULTS.node.version } }, "node_modules/semver": { version: "7.7.3", resolved: "https://registry.npmjs.org/semver/-/semver-7.7.3.tgz", integrity: "sha512-SdsKMrI9TdgjdweUSR9MweHA4EJ8YxHn8DFaDisvhVlUOe4BF1tLD7GAj0lIqWVl+dPb/rExr0Btby5loQm20Q==", bin: { semver: "bin/semver.js" }, engines: { node: ">=10" } } } }),
      "web/test.cjs": "const {test}=require('node:test');const assert=require('node:assert/strict');test('locked semver',()=>{assert.equal(require('semver').valid('7.7.3'),'7.7.3');assert.equal(process.cwd(),'/work/web');});",
      "api/pyproject.toml": `[project]\nname="api"\nversion="1.0.0"\ndependencies=["flit-core==${pkg.version}"]\n`, "api/.python-version": "3.14.8",
      "api/pylock.toml": `lock-version="1.0"\n[[packages]]\nname="${pkg.name}"\nversion="${pkg.version}"\n[[packages.wheels]]\nname="${wheel.filename}"\nurl="${wheel.url}"\n[packages.wheels.hashes]\nsha256="${wheel.sha256}"\n`,
      "api/test_value.py": "import flit_core,sys\ndef test_locked():\n assert flit_core.__version__ == '4.1.0'\n assert sys.prefix.startswith('/work/.cdas-python/')\n print('POLYGLOT_PYTHON_ASSERTION_PASSED')\n",
    };
    const root = fixtureRepo(files);
    const intake = await captureReviewStage0(root), profile = intake.dede!;
    const body = JSON.parse((await withStage0(intake, () => withDedeReview({ reviewId: intake.review_id, storage: resolveCacheRoot(), profile, policyIdentity: dedePolicyIdentity() }, () => environmentExecutionTool("test", { root, authorize: true, approveDownload: true, downloads: "registry_only", signal })))).text);
    if (process.env.DEDE_ACCEPTANCE_EVIDENCE) {
      const destination = join(process.env.DEDE_ACCEPTANCE_EVIDENCE, "installed-combined-worker"); mkdirSync(destination, { recursive: true });
      writeFileSync(join(destination, "response.json"), JSON.stringify(body, null, 2));
      if (body.environment_specification?.final) cpSync(dirname(body.environment_specification.final), join(destination, "bundle"), { recursive: true });
      if (body.run_manifest?.path) cpSync(dirname(dirname(body.run_manifest.path)), join(destination, "review"), { recursive: true });
    }
    expect(body.status, JSON.stringify(body)).toBe("EXECUTED");
    expect(body.worker_session?.cleanup_verified).toBe(true);
    expect(body.run_manifest?.complete).toBe(true);
    const bundle = JSON.parse(readFileSync(body.environment_specification.final, "utf8"));
    expect(bundle.document.plan.execution.groups).toHaveLength(1);
    expect(bundle.document.plan.execution.unresolved).toEqual([]);
    const observations = bundle.document.reconciliation.observations;
    const actions = observations.filter((o: { kind: string }) => ["execution", "installation"].includes(o.kind));
    expect(actions.length).toBeGreaterThan(2);
    for (const action of actions) expect(action.properties["worker.containerId"].value).toBe(body.worker_session.container_id);
    const managers = observations.filter((o: { action: string; properties: Record<string, { value: string }> }) => o.action.startsWith("tool:") && ["npm", "pip"].includes(o.properties["tool.name"]?.value ?? ""));
    expect(managers).toHaveLength(2);
    expect(managers.every((o: { outcome: string }) => o.outcome === "succeeded")).toBe(true);
    expect(body.commands.some((c: { stdout: string }) => c.stdout.includes("POLYGLOT_PYTHON_ASSERTION_PASSED"))).toBe(true);
    for (const [path, content] of Object.entries(files)) expect(readFileSync(join(root, path), "utf8")).toBe(content);
  }, 1_200_000);
});
