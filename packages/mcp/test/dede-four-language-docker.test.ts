import { describe, expect, it } from "vitest";
import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { BUILD_BACKENDS, ENV_DEFAULTS } from "@cdas/runner";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";


describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("normal MCP four-language worker", () => {
  it("uses one worker for locked four-language execution and a generated frontend-to-.NET artifact", async () => {
    const flit = BUILD_BACKENDS.find(p => p.name === "flit-core")!, wheel = flit.files[0]!;
    const project = readFileSync(new URL("./fixtures/windows-dede/Acceptance.csproj", import.meta.url), "utf8").replace("net8.0-windows", "net8.0")
      .replace("</Project>", '<ItemGroup><CdasArtifactReference Include="../web/site/dist/site.json" Project="../web/package.json" Path="../web/site/dist/site.json" /><CdasArtifactReference Include="../native/build/pyanswer.so" Project="../native/CMakeLists.txt" Path="../native/build/pyanswer.so" /><CdasArtifactReference Include="../native/build/nodeanswer.node" Project="../native/CMakeLists.txt" Path="../native/build/nodeanswer.node" /></ItemGroup></Project>');
    const lock = readFileSync(new URL("./fixtures/windows-dede/packages.lock.json", import.meta.url), "utf8").replaceAll("net8.0-windows7.0", "net8.0");
    // Same-worker artifact consumption is declared in the .csproj and ordered
    // by the source-bound execution graph. Split handoff and native acquisition
    // remain separate gates.
    // /tmp is deliberately mounted noexec by the runner. Reuse the C++ executable built by the declared CMake group
    // so the cross-language assertion exercises the same compiled artifact without weakening sandbox mount flags.
    const python = "import subprocess,sys\nsys.path.insert(0,'/work/native/build')\nimport pyanswer\nprint(pyanswer.answer())\nprint(int(subprocess.check_output(['/work/native/build/bridge'],text=True).strip()))\n";
    const node = `const {execFileSync}=require('node:child_process');const addon=require('/work/native/build/nodeanswer.node');const values=execFileSync('python3',['-c',${JSON.stringify(python)}],{encoding:'utf8'}).trim().split(/\\r?\\n/).map(Number);process.stdout.write(JSON.stringify({pythonExtension:values[0],bridge:values[1],nodeAddon:addon.answer()}));`;
    const cs = `using System; using System.Diagnostics; using Newtonsoft.Json.Linq; using Xunit;
public class CrossRuntimeTests {
 [Fact] public void DotnetNodePythonAndCppAgree() {
  var info = new ProcessStartInfo("node") { RedirectStandardOutput=true, RedirectStandardError=true, UseShellExecute=false };
  info.ArgumentList.Add("-e"); info.ArgumentList.Add(${JSON.stringify(node)});
  using var child = Process.Start(info);
  try { var output=child.StandardOutput.ReadToEnd(); var error=child.StandardError.ReadToEnd();
   Assert.True(child.WaitForExit(30000), "cross-runtime process timed out"); Assert.True(child.ExitCode==0,error);
   var values=JObject.Parse(output.Trim()); Assert.Equal(42,(int)values["bridge"]!); Assert.Equal(42,(int)values["pythonExtension"]!); Assert.Equal(42,(int)values["nodeAddon"]!); Console.WriteLine("DEDE_NATIVE_EXTENSIONS_LOADED"); Console.WriteLine("DEDE_FOUR_LANGUAGE_ASSERTION_PASSED");
  } finally { if(!child.HasExited) { child.Kill(true); child.WaitForExit(); } }
 }
 [Fact] public void BackendConsumesGeneratedFrontendAsset() {
  Assert.Equal("frontend-asset-v1", System.IO.File.ReadAllText("/work/web/site/dist/site.json").Trim());
  Console.WriteLine("DEDE_FRONTEND_ARTIFACT_CONSUMED");
 }
}`;
    const files = {
      "web/package.json": JSON.stringify({ name: "four-web-workspace", private: true, workspaces: ["site"], engines: { node: ENV_DEFAULTS.node.version }, scripts: { build: "npm run build --workspace @fixture/site", test: "node --test --test-reporter=tap site/test.cjs" } }),
      "web/package-lock.json": JSON.stringify({ name: "four-web-workspace", lockfileVersion: 3, requires: true, packages: { "": { name: "four-web-workspace", workspaces: ["site"], engines: { node: ENV_DEFAULTS.node.version } }, "site": { name: "@fixture/site", version: "1.0.0", dependencies: { semver: "7.7.3" } }, "node_modules/@fixture/site": { resolved: "site", link: true }, "node_modules/semver": { version: "7.7.3", resolved: "https://registry.npmjs.org/semver/-/semver-7.7.3.tgz", integrity: "sha512-SdsKMrI9TdgjdweUSR9MweHA4EJ8YxHn8DFaDisvhVlUOe4BF1tLD7GAj0lIqWVl+dPb/rExr0Btby5loQm20Q==", bin: { semver: "bin/semver.js" }, engines: { node: ">=10" } } } }),
      "web/site/package.json": JSON.stringify({ name: "@fixture/site", version: "1.0.0", dependencies: { semver: "7.7.3" }, scripts: { build: "node build.cjs", test: "node --test --test-reporter=tap test.cjs" } }),
      "web/site/build.cjs": "const fs=require('node:fs');fs.mkdirSync('dist',{recursive:true});fs.writeFileSync('dist/site.json','frontend-asset-v1\\n');",
      "web/site/test.cjs": "const {test}=require('node:test');const assert=require('node:assert/strict');const path=require('node:path');const {spawn}=require('node:child_process');test('locked semver',()=>{assert.equal(require('semver').valid('7.7.3'),'7.7.3');assert.equal(require('node:fs').readFileSync(path.join(__dirname,'dist/site.json'),'utf8').trim(),'frontend-asset-v1');});const servicePath=path.resolve(__dirname,'../../api/service.py');const waitReady=(child,timeout=15000)=>new Promise((resolve,reject)=>{let text='',settled=false;const finish=(fn,value)=>{if(settled)return;settled=true;clearTimeout(timer);fn(value);};const timer=setTimeout(()=>finish(reject,new Error('readiness timeout')),timeout);child.stdout.setEncoding('utf8');child.stdout.on('data',chunk=>{text+=chunk;const match=/READY (\\d+)/.exec(text);if(match)finish(resolve,Number(match[1]));});child.once('exit',code=>finish(reject,new Error('service exited '+code)));child.once('error',error=>finish(reject,error));});test('Node verifies Python service readiness, connectivity, failure, timeout, and cleanup',async()=>{for(const mode of ['ready','failure','timeout']){const child=spawn('python3',[servicePath],{env:{...process.env,DEDE_SERVICE_MODE:mode},stdio:['ignore','pipe','pipe']});const exited=new Promise(resolve=>child.once('exit',(code,signal)=>resolve({code,signal})));try{if(mode==='ready'){const port=await waitReady(child);const response=await fetch('http://127.0.0.1:'+port+'/health');assert.equal(response.status,200);assert.equal(await response.text(),'python-service-ready');}else if(mode==='failure'){await assert.rejects(waitReady(child,15000),/service exited 7/);assert.deepEqual(await exited,{code:7,signal:null});}else await assert.rejects(waitReady(child,100),/readiness timeout/);}finally{if(child.exitCode===null&&child.signalCode===null)child.kill('SIGTERM');const result=await exited;if(mode!=='failure')assert.equal(result.signal,'SIGTERM');}}});",
      "api/pyproject.toml": `[project]\nname="api"\nversion="1.0.0"\ndependencies=["flit-core==${flit.version}"]\n`, "api/.python-version": "3.14.8",
      "api/service.py": "import os, time\nfrom http.server import BaseHTTPRequestHandler, HTTPServer\n\ndef main():\n mode = os.environ.get('DEDE_SERVICE_MODE')\n if mode == 'failure':\n  print('SERVICE_FAILED', flush=True)\n  raise SystemExit(7)\n if mode == 'timeout':\n  time.sleep(30)\n  raise SystemExit(0)\n class Handler(BaseHTTPRequestHandler):\n  def do_GET(self):\n   body = b'python-service-ready'\n   self.send_response(200 if self.path == '/health' else 404)\n   self.end_headers()\n   self.wfile.write(body if self.path == '/health' else b'not-found')\n  def log_message(self, *args): pass\n server = HTTPServer(('127.0.0.1', 0), Handler)\n print(f'READY {server.server_port}', flush=True)\n server.serve_forever()\n\nif __name__ == '__main__':\n main()\n",
      "api/pylock.toml": `lock-version="1.0"\n[[packages]]\nname="${flit.name}"\nversion="${flit.version}"\n[[packages.wheels]]\nname="${wheel.filename}"\nurl="${wheel.url}"\n[packages.wheels.hashes]\nsha256="${wheel.sha256}"\n`,
      "api/test_value.py": `import flit_core,sys\ndef test_locked():\n assert flit_core.__version__ == '${flit.version}'\n assert sys.prefix.startswith('/work/.cdas-python/')\n`,
      "native/CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(bridge LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 17)\nadd_library(math STATIC math.cpp)\nadd_executable(bridge bridge.cpp)\ntarget_link_libraries(bridge PRIVATE math)\nadd_library(pyanswer MODULE pyanswer.cpp)\ntarget_include_directories(pyanswer PRIVATE /opt/python/include/python3.14)\nset_target_properties(pyanswer PROPERTIES PREFIX \"\" SUFFIX \".so\")\nadd_library(nodeanswer MODULE nodeanswer.cpp)\ntarget_include_directories(nodeanswer PRIVATE /opt/node/include/node)\nset_target_properties(nodeanswer PROPERTIES PREFIX \"\" SUFFIX \".node\")\nenable_testing()\nadd_test(NAME bridge COMMAND bridge)\n",
      "native/math.cpp": "int answer(){return 42;}\n", "native/bridge.cpp": "#include <iostream>\nint answer(); int main(){std::cout<<answer()<<'\\n';return answer()==42?0:1;}\n",
      "native/pyanswer.cpp": "#include <Python.h>\nstatic PyObject* answer(PyObject*,PyObject*){return PyLong_FromLong(42);}\nstatic PyMethodDef methods[]={{\"answer\",answer,METH_NOARGS,nullptr},{nullptr,nullptr,0,nullptr}};\nstatic PyModuleDef module={PyModuleDef_HEAD_INIT,\"pyanswer\",nullptr,-1,methods};\nPyMODINIT_FUNC PyInit_pyanswer(){return PyModule_Create(&module);}\n",
      "native/nodeanswer.cpp": "#include <node_api.h>\nstatic napi_value answer(napi_env env,napi_callback_info){napi_value value;napi_create_int32(env,42,&value);return value;}\nNAPI_MODULE_INIT(){napi_value fn;napi_create_function(env,\"answer\",NAPI_AUTO_LENGTH,answer,nullptr,&fn);napi_set_named_property(env,exports,\"answer\",fn);return exports;}\n",
      "service/Acceptance.csproj": project, "service/packages.lock.json": lock, "service/Tests.cs": cs,
    };
    const root = fixtureRepo(files);
    const config = testTempPath(import.meta.url, "four-language-config.json");
    writeFileSync(config, JSON.stringify({ schema: "cdas.config.v1", memory_dir: testTempPath(import.meta.url, "memory"), setup: { downloads: "registry_only", dependency_source: "download_pinned", logging: "on", toolchain_updates: "off" } }));
    const client = new Client({ name: "dede-four-language", version: "1" });
    await client.connect(new StdioClientTransport({
      command: process.execPath,
      args: [join(import.meta.dirname, "../dist/main.js"), "--config", config],
      env: Object.fromEntries(Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined)),
    }));
    try {
      const started = Date.now();
      const response = await client.callTool({ name: "cdas_test", arguments: { root, authorize: true, approve_download: true } }, undefined, { timeout: 3600000 });
      const elapsedMs = Date.now() - started;
      const result = JSON.parse((response.content as Array<{ text: string }>)[0]!.text);
      if (process.env.DEDE_ACCEPTANCE_EVIDENCE) {
        const destination = join(process.env.DEDE_ACCEPTANCE_EVIDENCE, "four-language"); mkdirSync(destination, { recursive: true });
        writeFileSync(join(destination, "response.json"), JSON.stringify(result, null, 2));
        writeFileSync(join(destination, "timing.json"), JSON.stringify({ elapsedMs }));
        if (result.run_manifest?.path) cpSync(dirname(dirname(result.run_manifest.path)), join(destination, "review"), { recursive: true });
      }
      const failedCommands = result.commands.filter((command: { outcome: string; exit_code: number | null }) => command.outcome !== "EXITED" || command.exit_code !== 0);
      expect(result.status, JSON.stringify({ reasons: result.reasons, failedCommands })).toBe("EXECUTED");
      const pythonChecks = result.commands.find((command: { command: string }) => command.command.includes(".cdas-test-harness.py"));
      expect(pythonChecks?.stdout).toContain("2 passed, 0 failed, 0 skipped/xfail");
      expect(result.worker_session?.cleanup_verified).toBe(true);
      expect(result.run_manifest?.complete).toBe(true);
      const path = result.environment_specification.final;
      const document = JSON.parse(readFileSync(path, "utf8")).document;
      // The npm workspace root and its site member are separate discovered
      // projects, alongside Python, C++, and .NET.
      expect(document.profile.projects).toHaveLength(5);
      expect(new Set(document.profile.projects.map((p: { root: string }) => p.root))).toEqual(new Set(["web", "web/site", "api", "native", "service"]));
      expect(document.profile.discovery.relationships.some((edge: { kind: string; source: string; target: string }) => edge.kind === "workspace" && edge.source === "web" && edge.target === "web/site")).toBe(true);
      expect(document.plan.execution.groups).toHaveLength(1);
      const artifactEdge = document.profile.discovery.relationships.find((edge: { kind: string }) => edge.kind === "artifact");
      expect(artifactEdge?.resolution.status).toBe("available");
      expect(document.plan.execution.unresolved).toEqual([]);
      expect(new Set(document.profile.projects.map((p: { details: { ecosystem: string } }) => p.details.ecosystem))).toEqual(new Set(["npm", "python", "cpp", "dotnet"]));
      const actions = document.reconciliation.observations.filter((o: { kind: string }) => ["execution", "installation"].includes(o.kind));
      expect(actions.length).toBeGreaterThan(8);
      for (const action of actions) { expect(action.outcome).toBe("succeeded"); expect(action.properties["worker.containerId"].value).toBe(result.worker_session.container_id); }
      expect(new Set(actions.map((action: { project: string }) => action.project))).toEqual(new Set(document.profile.projects.map((p: { id: string }) => p.id)));
      // The generated Python harness reports a verified assertion as `passing-checks`; native CTest and language test runners report `passing-tests`.
      const tests = actions.filter((o: { hostResults: { status: string; value?: { verdict: string; passed: number } } }) => o.hostResults.status === "available" && ["passing-tests", "passing-checks"].includes(o.hostResults.value?.verdict ?? "") && o.hostResults.value!.passed > 0);
      expect(new Set(tests.map((o: { project: string }) => o.project)).size).toBe(5);
      const pythonProject = document.profile.projects.find((p: { details: { ecosystem: string } }) => p.details.ecosystem === "python");
      expect(result.run_manifest.runtimeCoverage).toContainEqual(expect.objectContaining({ project: pythonProject.id, completedTests: 1, completedChecks: 1 }));
      const dotnetProject = document.profile.projects.find((p: { details: { ecosystem: string } }) => p.details.ecosystem === "dotnet");
      // Count the .NET parsed assertions, including the cross-runtime check and
      // generated frontend artifact consumer, independently of console output.
      const dotnetTests = tests.find((o: { project: string }) => o.project === dotnetProject.id);
      expect(dotnetTests?.hostResults.value?.passed).toBe(2);
      const nativeProject = document.profile.projects.find((p: { details: { ecosystem: string } }) => p.details.ecosystem === "cpp");
      const nativeBuild = document.plan.recipes.find((recipe: { project: string }) => recipe.project === nativeProject.id)?.commands.find((command: { purpose: string }) => command.purpose === "build");
      const dotnetTestCommand = document.plan.recipes.find((recipe: { project: string }) => recipe.project === dotnetProject.id)?.commands.find((command: { purpose: string }) => command.purpose.startsWith("test"));
      const nativeAction = document.plan.execution.actions.find((action: { command: string }) => action.command === nativeBuild?.id);
      const dotnetTestAction = document.plan.execution.actions.find((action: { command: string }) => action.command === dotnetTestCommand?.id);
      expect(dotnetTestAction?.prerequisites).toContain(nativeBuild?.id);
      expect(document.plan.execution.order.indexOf(nativeAction?.id)).toBeLessThan(document.plan.execution.order.indexOf(dotnetTestAction?.id));
      const diagnostics = JSON.parse(readFileSync(join(dirname(path), "diagnostics/review.json"), "utf8"));
      expect(diagnostics.completeness, JSON.stringify({ dropped: diagnostics.dropped, truncated: diagnostics.truncated, writeFailures: diagnostics.write_failures, events: diagnostics.events.length })).toBe("complete");
      expect(result.cmake_configurations?.[0]?.status).toBe("OBSERVED");
      expect(result.cmake_configurations?.[0]?.compilation?.semantic?.status).toBe("PROCESSED");
      const count = (event: string) => diagnostics.events.filter((entry: { event: string }) => entry.event === event).length;
      expect(count("env.workspace_staged")).toBe(1);
      expect(count("runner.sandbox.container_created")).toBe(1);
      expect(count("runner.session.started")).toBe(1);
      expect(count("runner.session.closed")).toBe(1);
      for (const [file, content] of Object.entries(files)) expect(readFileSync(join(root, file), "utf8")).toBe(content);
    } finally { await client.close(); }
  }, 3900000);
});
