import { randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve, relative, isAbsolute } from "node:path";
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { discoverDocker, dockerExec, dockerCheckedRunAsync, removeVerified, buildEnvironmentImage, discoverEnvironment, resolveEnvironment, planEnvironmentRecipe, createEnvironmentFetchManifest, type FetchResult } from "@cdas/runner";
import { testTempRoot } from "../../store/test/helpers.js";
import { createServer } from "../src/server.js";
import { sweepStaleContainers } from "../src/stale-containers.js";
import { environmentExecutionTool } from "../src/environment-execution.js";

const root = mkdtempSync(join(testTempRoot(import.meta.url), "archfix-docker-"));
const cli = discoverDocker();
const daemon = await dockerExec(cli, ["info", "--format", "{{.OSType}}"]);
const live = process.env.CDAS_INTEGRATION === "1" && daemon.ok && daemon.stdout.trim() === "linux";
const processAlive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const image = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe.skipIf(!live)("ARCHFIX Docker lifecycle (real Linux Docker)", () => {
  it("D11 answers a concurrent MCP status request during a live long image build", async () => {
    const context = join(root, "slow-build"); mkdirSync(context);
    const tag = `cdas-acceptance:${randomUUID()}`;
    writeFileSync(join(context, "Dockerfile"), `FROM ${image}\nRUN node -e "setTimeout(()=>{},5000)"\n`);
    const server = createServer(); const client = new Client({ name: "archfix-status", version: "1" });
    const [a, b] = InMemoryTransport.createLinkedPair(); await server.connect(b); await client.connect(a);
    let completed = false;
    try {
      const build = dockerCheckedRunAsync(["build", "--network=none", "--pull=false", "--no-cache", "--tag", tag, context], undefined, 60_000).finally(() => { completed = true; });
      await new Promise((r) => setTimeout(r, 1000));
      const started = Date.now(); const status = await client.callTool({ name: "cdas_get_status", arguments: {} });
      expect(status.isError).not.toBe(true); expect(Date.now() - started).toBeLessThan(3000);
      expect(completed).toBe(false);
      await build;
    } finally {
      await client.close(); await server.close();
      await dockerExec(cli, ["image", "rm", tag]);
    }
  }, 90_000);
  it("D14/L03 preserves owned recovery identity after controlled build-dispatch interruption with real Docker preflight", async () => {
    const cache = join(root, "interrupted-build"); mkdirSync(cache);
    const read = (p: string) => p === "package.json" ? '{"name":"fixture","version":"1.0.0"}' : null;
    const plan = planEnvironmentRecipe(resolveEnvironment(discoverEnvironment({ paths: ["package.json"], read }), read), read);
    expect(plan.status).toBe("READY_FOR_FETCH");
    const recipe = plan.recipe!; const hash = plan.recipe_hash!;
    const manifest = createEnvironmentFetchManifest(recipe, hash);
    expect(manifest.items).toHaveLength(0);
    const fetched: FetchResult = { schema: "cdas.env_fetch_result.v1", status: "FETCHED", failure_code: null, records: [{ id: "base-image", status: "FETCHED", sha256: recipe.baseImage.digest, bytes: 0 }] };
    const controller = new AbortController();
    const events: Array<{ event: string; fields?: Record<string, unknown> }> = [];
    const built = await buildEnvironmentImage(recipe, hash, manifest, fetched, cache, async (args, env, signal) => {
      if (args[0] === "build") throw new Error("controlled interruption at build dispatch", { cause: { code: "ABORT_ERR", timedOut: false, commandId: randomUUID(), status: null } });
      return dockerCheckedRunAsync(args, env, 60_000, signal);
    }, { event: (event, fields) => { events.push({ event, fields }); } }, cache, {}, controller.signal);
    expect(built.status).toBe("BUILD_FAILED");
    const records = readdirSync(cache).filter((n) => n.endsWith(".daemon-recovery.json"));
    expect(records).toHaveLength(1);
    const recovery = JSON.parse(readFileSync(join(cache, records[0]!), "utf8"));
    expect(recovery).toMatchObject({ status: "CLEANUP_UNVERIFIED", owner_pid: process.pid, recipe_hash: hash });
    expect(recovery.docker_command_id).toBeTruthy();
    expect(existsSync(recovery.build_context)).toBe(true);
    const rel = relative(resolve(cache), resolve(recovery.build_context));
    expect(rel !== "" && !rel.startsWith("..") && !isAbsolute(rel)).toBe(true);
    expect(events.some((e) => e.fields?.condition === "CLEANUP_UNVERIFIED" || e.fields?.cleanup_status === "CLEANUP_UNVERIFIED")).toBe(true);
    // Preserve the diagnostic record until teardown. No shared daemon build cache or image is pruned.
  }, 120_000);
  it("P08/D15 concurrent restart sweeps remove only confirmed stale fixture resources", async () => {
    const scope = randomUUID();
    const child = spawnSync(process.execPath, ["-e", "process.exit(0)"], { windowsHide: true });
    expect(child.status).toBe(0); expect(processAlive(child.pid!)).toBe(false);
    const stale = `cdas-${child.pid}-${scope}`;
    const active = `cdas-${process.pid}-${scope}`;
    const unrelated = `unrelated-${scope}`;
    try {
      for (const [name, pid] of [[stale, child.pid!], [active, process.pid], [unrelated, process.pid]] as const) {
        const created = await dockerExec(cli, ["create", "--name", name, "--label", `cdas.acceptance=${scope}`, ...(name === unrelated ? [] : ["--label", "cdas.run=archfix-recovery", "--label", `cdas.owner_pid=${pid}`]), "--network", "none", image, "node", "-e", "setTimeout(()=>{},60000)"]);
        expect(created.ok, created.stderr).toBe(true);
      }
      const scopedExecute: typeof dockerExec = (docker, args, timeout) => dockerExec(docker, args[0] === "ps" ? [...args, "--filter", `label=cdas.acceptance=${scope}`] : args, timeout);
      await Promise.all([sweepStaleContainers(cli, processAlive, scopedExecute), sweepStaleContainers(cli, processAlive, scopedExecute)]);
      expect((await dockerExec(cli, ["inspect", stale])).ok).toBe(false);
      expect((await dockerExec(cli, ["inspect", active])).ok).toBe(true);
      expect((await dockerExec(cli, ["inspect", unrelated])).ok).toBe(true);
    } finally { for (const name of [stale, active, unrelated]) expect(await removeVerified(cli, name)).toBe(true); }
  }, 120_000);
  it("P07 two concurrent full build reviews use isolated workspaces and cleanup", async () => {
    mkdirSync(join(root, "scratch"));
    const subjects = ["one", "two"].map((name) => {
      const subject = join(root, name); mkdirSync(subject);
      writeFileSync(join(subject, "package.json"), JSON.stringify({ name, version: "1.0.0", scripts: { build: "node index.js" } }));
      writeFileSync(join(subject, "index.js"), `console.log('${name}:'+process.cwd());\n`);
      return subject;
    });
    const results = await Promise.all(subjects.map((subject) => environmentExecutionTool("build", { root: subject, authorize: true, downloads: "registry_only", scratchDir: join(root, "scratch") })));
    const bodies = results.map((r) => JSON.parse(r.text));
    for (const body of bodies) expect(body.status, JSON.stringify(body)).toBe("EXECUTED");
    expect(bodies[0].commands[0].stdout).toContain("one:/work");
    expect(bodies[1].commands[0].stdout).toContain("two:/work");
    expect(readdirSync(join(root, "scratch"))).toEqual([]);
    for (const subject of subjects) expect(readdirSync(subject).sort()).toEqual(["index.js", "package.json"]);
  }, 300_000);
});
