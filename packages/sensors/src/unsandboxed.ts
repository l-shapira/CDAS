import { executeSensorWith, type ExecStrategy } from "./execute.js";
import type { SensorRegistry } from "./registry.js";
import { implicitEnv, runProcess } from "./runner.js";
import { NODE_TOOL, type SensorContext, type SensorRun } from "./tool.js";

/**
 * INTERNAL, deliberately not exported from the package (see package.json "exports"): executes repository-supplied
 * tool code WITHOUT containment. It exists so the adapters' interpretation, scope, freshness and failure-mode
 * handling can be tested against CDAS-owned fixtures and CDAS-owned tool installs. Every result that ran a process
 * is marked `containment: "NONE"`, and sensorGate treats it (and every PASS) as inadmissible.
 * Production execution is `executeSensorSandboxed` (sandboxed.ts).
 */
const hostStrategy: ExecStrategy = {
  runtime: `node ${process.version}`,
  unbound(tool, binding) {
    const bound = new Map(binding.tools.map((t) => [t.name, t.version]));
    return [[tool.package, tool.version], [NODE_TOOL, process.version]].filter(([n, v]) => bound.get(n!) !== v)
      .map(([n, v]) => `tool not bound: ${n} ${v} is not recorded in the subject binding (bound: ${bound.get(n!) ?? "none"})`);
  },
  envProblems(binding) {
    const leaked = implicitEnv(binding.env);
    return leaked.length ? [`environment not fully bound: the tool would inherit ${leaked.join(", ")} from the CDAS process; declare them in the binding env`] : [];
  },
  async open(tool, ctx) {
    return {
      interpretRoot: ctx.root,
      toolRealDir: tool.realDir,
      async run(args, m) {
        return { exec: await runProcess({
          file: process.execPath, args: [tool.binAbs, ...args], cwd: ctx.root, env: ctx.binding.env,
          timeoutMs: m.timeout_ms, maxOutputBytes: m.max_output_bytes,
        }) };
      },
      close: () => ({ containment: "NONE" as const, trust: [] }),
    };
  },
};

export function executeSensorUnsandboxed(registry: SensorRegistry, sensorId: string, ctx: SensorContext): Promise<SensorRun> {
  return executeSensorWith(registry, sensorId, ctx, hostStrategy);
}
