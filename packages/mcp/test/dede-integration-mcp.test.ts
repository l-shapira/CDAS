import { describe, expect, it } from "vitest";
import { mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { NO_CONFIG } from "../src/config.js";
import { createServer } from "../src/server.js";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";

const bodyOf = (result: unknown): Record<string, unknown> => {
  const content = (result as { content: { text: string }[] }).content;
  try { return JSON.parse(content[0]!.text) as Record<string, unknown>; }
  catch { throw new Error(`MCP tool returned non-JSON text: ${content[0]!.text.slice(0, 500)}`); }
};

describe("DEDE integration through normal MCP entry points", () => {
  it("publishes fresh Stage 0 evidence for planning and inventory", async () => {
    const root = fixtureRepo({
      "package.json": JSON.stringify({ name: "mcp-export-fixture", packageManager: "npm@11.20.0", scripts: { build: "node build.cjs" } }),
      "package-lock.json": JSON.stringify({ name: "mcp-export-fixture", lockfileVersion: 3, packages: { "": { name: "mcp-export-fixture" } } }),
      "build.cjs": "process.stdout.write('fixture build');",
    });
    const storage = testTempPath(import.meta.url, "normal-mcp-export");
    mkdirSync(storage, { recursive: true });
    const server = createServer({ ...NO_CONFIG, memory_dir: join(storage, "memory"), cache_dir: join(storage, "cache"), scratch_dir: join(storage, "workspaces"), temp_dir: storage,
      setup: { downloads: "never", dependency_source: "none", logging: "on", toolchain_updates: "off" } });
    const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "dede-export-acceptance", version: "1" });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const tools = (await client.listTools()).tools;
      expect(tools).toHaveLength(41);
      expect(tools.every(tool => ["none", "boundary", "discovery", "planning", "execution"].includes(String(tool._meta?.["cdas/dede"])))).toBe(true);
      const stage0 = bodyOf(await client.callTool({ name: "cdas_stage0_preflight", arguments: { root } }));
      expect(stage0).toMatchObject({ schema: "cdas.stage0_intake.v3", discovery_engine: { name: "@cdas/dede" }, dede_export: { engine: "@cdas/dede" } });
      const planned = bodyOf(await client.callTool({ name: "cdas_environment_plan", arguments: { root } }));
      expect(planned.discovery_evidence).toMatchObject({ status: "AVAILABLE", engine: "@cdas/dede" });
      expect((planned.resolution as { units: unknown[] }).units).toHaveLength(1);
      const inventoryResult = await client.callTool({ name: "cdas_inventory", arguments: { root } });
      const inventory = bodyOf(inventoryResult);
      expect(inventory.dede_discovery).toMatchObject({ status: "AVAILABLE", engine: "@cdas/dede" });
      expect((inventory.inventory as { projects: { manifest: { path: string } }[] }).projects.map(p => p.manifest.path)).toEqual(["package.json"]);
      const reportPath = (inventoryResult.content as { text: string }[]).map(item => /^CDAS report: (.+)$/.exec(item.text)?.[1]).find(Boolean);
      expect(reportPath).toBeTruthy();
      const report = readFileSync(reportPath!, "utf8");
      expect(report).toContain("STAGE 0 DEDE DISCOVERY EVIDENCE");
      const evidenceRef = /^DEDE Discovery Evidence: (\S+) \(SHA-256 ([a-f0-9]{64})\)\.$/m.exec(report);
      expect(evidenceRef).toBeTruthy();
      const evidencePath = join(dirname(reportPath!), evidenceRef![1]!);
      const evidenceBytes = readFileSync(evidencePath);
      const { createHash } = await import("node:crypto");
      expect(createHash("sha256").update(evidenceBytes).digest("hex")).toBe(evidenceRef![2]);
      const dedeEvidence = JSON.parse(evidenceBytes.toString("utf8")) as { schema: string; review_id: string; dede_export: { digest: string }; profile: { projects: unknown[] }; environment_discovery: { units: unknown[] }; review_diagnostics: { review_id: string; events: Array<{ review_id: string; event: string }> } };
      expect(dedeEvidence.schema).toBe("cdas.cdas_report_dede_evidence.v1");
      expect(report).toContain(dedeEvidence.dede_export.digest);
      expect(dedeEvidence.profile.projects).toHaveLength(1);
      expect(dedeEvidence.environment_discovery.units).toHaveLength(1);
      expect(dedeEvidence.review_diagnostics.review_id).toBe(dedeEvidence.review_id);
      expect(dedeEvidence.review_diagnostics.events.map(event => event.event)).toEqual(expect.arrayContaining(["review.scope.decided", "dede.capture.finished", "dede.stage.context.attached", "dede.consumer.used"]));
      expect(dedeEvidence.review_diagnostics.events.every(event => event.review_id === dedeEvidence.review_id)).toBe(true);
      const logs = readdirSync(join(storage, "cache", "logs")).filter(name => name.endsWith(".log")).map(name => readFileSync(join(storage, "cache", "logs", name), "utf8")).join("\n");
      for (const event of ["review.scope.decided", "dede.capture.finished", "dede.stage.context.attached", "dede.consumer.used", "report.published"]) {
        expect(logs).toMatch(new RegExp(`${event}[^\\n]*review_id=${dedeEvidence.review_id}`));
      }
      expect(report).toContain("cdas_environment_plan");
      expect(report).toContain("NOT RUN");
    } finally { await Promise.all([client.close(), server.close()]); }
  }, 120000);

  it("resolves a CMake project when findings are selected from a source subdirectory", async () => {
    const root = fixtureRepo({
      "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(no_lock LANGUAGES CXX)\nadd_executable(check src/main.cpp)\n",
      "tools/other.py": "print(1)",
      "src/message.proto": 'syntax = "proto3"; message Signal { string content = 1; }',
      "src/main.cpp": "int main(){return 0;}\n",
    });
    const storage = testTempPath(import.meta.url, "normal-mcp-no-lock");
    mkdirSync(storage, { recursive: true });
    const server = createServer({ ...NO_CONFIG, memory_dir: join(storage, "memory"), cache_dir: join(storage, "cache"), scratch_dir: join(storage, "workspaces"), temp_dir: storage,
      setup: { downloads: "never", dependency_source: "none", logging: "off", toolchain_updates: "off" } });
    const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "dede-no-lock-acceptance", version: "1" });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const stage0 = bodyOf(await client.callTool({ name: "cdas_stage0_preflight", arguments: { root, findings_path: "src" } }));
      expect(stage0.findings_path).toBe("src");
      const unexpanded = bodyOf(await client.callTool({ name: "cdas_environment_plan", arguments: { root: join(root, "src") } }));
      expect((unexpanded.resolution as { units: unknown[] }).units.length).toBeGreaterThan(0);
      expect(unexpanded.discovery_evidence).toMatchObject({ status: "AVAILABLE", findings_path: "src" });
      expect(stage0.dede).toMatchObject({ declarations: expect.arrayContaining([
        expect.objectContaining({ kind: "proto.interface", value: "SERVICE_DECLARATION_NOT_DETECTED" }),
      ]) });
      const design = bodyOf(await client.callTool({ name: "cdas_evaluate_design", arguments: { root } }));
      expect(design.details).toMatchObject({ native_entry_evidence: { candidates: [expect.objectContaining({ target: "check", evidence_class: "declared" })] },
        receipt: { failure_paths: { completeness: "NOT_PERFORMED", paths_enumerated: 0 } } });
      const project = (stage0.dede as { projects: { manifest: { path: string }; lock: { status: string }; details: { lockOrigin?: string } }[] }).projects[0]!;
      expect(project.lock.status).toBe("absent");
      expect(project.details.lockOrigin).toBe("absent");
      const planned = bodyOf(await client.callTool({ name: "cdas_environment_plan", arguments: { root, findings_path: "src" } }));
      expect(planned.discovery_evidence).toMatchObject({ status: "AVAILABLE", findings_path: "src" });
      expect((planned.resolution as { units: unknown[] }).units.length).toBeGreaterThan(0);
      const inventory = bodyOf(await client.callTool({ name: "cdas_inventory", arguments: { root, findings_path: "src" } }));
      expect(inventory.dede_discovery).toMatchObject({ status: "AVAILABLE" });
      expect((inventory.inventory as { projects: { manifest: { path: string }; lock: { status: string } }[] }).projects)
        .toContainEqual(expect.objectContaining({ manifest: expect.objectContaining({ path: "CMakeLists.txt" }), lock: expect.objectContaining({ status: "absent" }) }));
      const scopedProject = (inventory.inventory as { projects: { manifest: { path: string }; details?: { files: { path: string }[] } }[] }).projects
        .find(item => item.manifest.path === "CMakeLists.txt")!;
      expect(scopedProject.details?.files.length).toBeGreaterThan(0);
      expect(scopedProject.details?.files.every(file => file.path.startsWith("src/"))).toBe(true);
      const context = bodyOf(await client.callTool({ name: "cdas_get_context", arguments: { root, findings_path: "src" } }));
      const python = bodyOf(await client.callTool({ name: "cdas_analyze_python", arguments: { root, findings_path: "src" } }));
      expect(python).toMatchObject({ status: "NOT_APPLICABLE", discovery_evidence: { findings_path: "src" } });
      const invalid = await client.callTool({ name: "cdas_inventory", arguments: { root, findings_path: "../src" } });
      expect(invalid.isError).toBe(true);
      const denied = await client.callTool({ name: "cdas_environment_plan", arguments: { root, findings_path: "src", deny: ["CMakeLists.txt"] } });
      expect(denied.isError).toBe(true);
      expect((denied.content as { text: string }[])[0]!.text).toContain("Command project scope is missing or ambiguous");
      const outside = join(storage, "outside");
      mkdirSync(outside, { recursive: true });
      symlinkSync(outside, join(root, "escape"), process.platform === "win32" ? "junction" : "dir");
      const escaped = await client.callTool({ name: "cdas_inventory", arguments: { root, findings_path: "escape" } });
      expect(escaped.isError).toBe(true);
      expect(bodyOf(escaped).reason).toMatch(/INVALID_FINDINGS_PATH/);
      writeFileSync(join(root, "CMakeLists.txt"), readFileSync(join(root, "CMakeLists.txt"), "utf8") + "# changed manifest\n");
      const changed = bodyOf(await client.callTool({ name: "cdas_environment_plan", arguments: { root, findings_path: "src" } }));
      expect(changed.discovery_evidence).toMatchObject({ status: "AVAILABLE", findings_path: "src" });
      const stale = await client.callTool({ name: "cdas_test", arguments: {
        root, findings_path: "src", authorize: true, expected_plan_identity: planned.plan_identity,
      } });
      expect(stale.isError).toBe(true);
      expect(bodyOf(stale)).toMatchObject({ status: "BLOCKED", commands: [], reasons: [expect.stringContaining("STALE_EXECUTION_PREVIEW")] });
      expect(context.schema).toBe("cdas.get_context_result.v1");
    } finally { await Promise.all([client.close(), server.close()]); }
  }, 120000);

  it("uses an exported npm workspace association to order shared installation before a member build", async () => {
    const semverIntegrity = "sha512-SdsKMrI9TdgjdweUSR9MweHA4EJ8YxHn8DFaDisvhVlUOe4BF1tLD7GAj0lIqWVl+dPb/rExr0Btby5loQm20Q==";
    const root = fixtureRepo({
      "package.json": JSON.stringify({ name: "workspace", private: true, packageManager: "npm@11.20.0", workspaces: ["packages/*"] }),
      "package-lock.json": JSON.stringify({ name: "workspace", lockfileVersion: 3, packages: {
        "": { name: "workspace", workspaces: ["packages/*"] },
        "packages/app": { name: "workspace-app", version: "1.0.0", dependencies: { semver: "7.7.3" } },
        "node_modules/workspace-app": { resolved: "packages/app", link: true },
        "node_modules/semver": { version: "7.7.3", resolved: "https://registry.npmjs.org/semver/-/semver-7.7.3.tgz", integrity: semverIntegrity },
      } }),
      "packages/app/package.json": JSON.stringify({ name: "workspace-app", version: "1.0.0", dependencies: { semver: "7.7.3" }, scripts: { build: "node build.cjs", test: "node --test --test-reporter=tap test.cjs" } }),
      "packages/app/build.cjs": "require('semver').valid('7.7.3');",
      "packages/app/test.cjs": "require('node:test').test('workspace member',()=>{});",
    });
    const storage = testTempPath(import.meta.url, "normal-mcp-workspace");
    mkdirSync(storage, { recursive: true });
    const server = createServer({ ...NO_CONFIG, memory_dir: join(storage, "memory"), cache_dir: join(storage, "cache"), scratch_dir: join(storage, "workspaces"), temp_dir: storage,
      setup: { downloads: "never", dependency_source: "none", logging: "off", toolchain_updates: "off" } });
    const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "dede-workspace-acceptance", version: "1" });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const stage0 = bodyOf(await client.callTool({ name: "cdas_stage0_preflight", arguments: { root } }));
      const profile = stage0.dede as { projects: { id: string; manifest: { path: string } }[]; discovery?: { associations: { project: string; installProject: { status: string; value?: string }; files: { path: string; status: string }[] }[] } };
      const member = profile.projects.find(project => project.manifest.path === "packages/app/package.json")!;
      const workspace = profile.projects.find(project => project.manifest.path === "package.json")!;
      const association = profile.discovery?.associations.find(item => item.project === member.id);
      expect(association?.installProject).toEqual({ status: "available", value: workspace.id });
      expect(association?.files.some(file => file.path === "packages/app/build.cjs" && file.status === "associated")).toBe(true);
      const planningResult = await client.callTool({ name: "cdas_environment_plan", arguments: { root } });
      const planned = bodyOf(planningResult);
      const discoveryEvidence = planned.discovery_evidence as { workspace_installations: { install_project: string; manifest: string; lock: { status: string }; members: { project: string; association: { status: string; value: string }; requirement_ids: string[] }[] }[] };
      expect(discoveryEvidence.workspace_installations).toContainEqual(expect.objectContaining({
        install_project: workspace.id,
        manifest: workspace.manifest.path,
        members: [expect.objectContaining({ project: member.id, association: { status: "available", value: workspace.id }, requirement_ids: [] })],
      }));
      expect(planned).not.toHaveProperty("questions");
      const specification = planned.environment_specification as { plan: { recipes: { project: string; commands: { id: string; purpose: string; prerequisites: string[] }[] }[] } };
      const workspaceInstall = specification.plan.recipes.find(recipe => recipe.project === workspace.id)?.commands.find(command => command.purpose === "install");
      const memberCommands = specification.plan.recipes.find(recipe => recipe.project === member.id)?.commands ?? [];
      const memberBuild = memberCommands.find(command => command.purpose === "build");
      const memberTest = memberCommands.find(command => command.purpose === "test");
      expect(workspaceInstall).toBeTruthy();
      expect(memberBuild?.prerequisites).toContain(workspaceInstall!.id);
      expect(memberTest?.prerequisites).toContain(memberBuild!.id);
      const inventoryResult = await client.callTool({ name: "cdas_inventory", arguments: { root } });
      const inventory = bodyOf(inventoryResult);
      const projects = (inventory.dede_discovery as { projects: { project_id: string; manifest: string; associations: { install_project: { status: string; value?: string } }[] }[] }).projects;
      expect(projects.map(project => project.manifest).sort()).toEqual(["package.json", "packages/app/package.json"]);
      expect(projects.find(project => project.manifest === "packages/app/package.json")?.associations)
        .toContainEqual(expect.objectContaining({ install_project: { status: "available", value: workspace.id } }));
      const reportPath = (inventoryResult.content as { text: string }[]).map(item => /^CDAS report: (.+)$/.exec(item.text)?.[1]).find(Boolean);
      expect(reportPath).toBeTruthy();
      expect(readFileSync(reportPath!, "utf8")).toContain(`install project ${workspace.id}`);
    } finally { await Promise.all([client.close(), server.close()]); }
  }, 120000);

  it("reports Stage 0 export failure at the standalone preflight entry point", async () => {
    const storage = testTempPath(import.meta.url, "normal-mcp-stage0-failure");
    mkdirSync(storage, { recursive: true });
    const server = createServer({ ...NO_CONFIG, memory_dir: join(storage, "memory"), cache_dir: join(storage, "cache"), temp_dir: storage });
    const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "dede-stage0-failure", version: "1" });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const missingRoot = join(storage, "does-not-exist");
      const result = await client.callTool({ name: "cdas_stage0_preflight", arguments: { root: missingRoot } });
      expect(result.isError).toBe(true);
      const body = bodyOf(result);
      expect(body).toMatchObject({ schema: "cdas.stage0_preflight.v1", status: "ERROR", stage: "Stage 0 DEDE discovery", root: missingRoot });
      expect(body.reason).toBeTruthy();
    } finally { await Promise.all([client.close(), server.close()]); }
  }, 120000);
});
