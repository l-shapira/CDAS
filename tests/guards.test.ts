import { describe, expect, it } from "vitest";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { ESLint } from "eslint";

const root = join(import.meta.dirname, "..");
const skip = new Set(["node_modules", "dist", ".git", "temp"]);

function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    if (skip.has(n)) continue;
    const p = join(dir, n);
    if (lstatSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

const FORBIDDEN_DIRS = ["agents", "agent", "ai", "llm"];
// Package-name fragments identifying LLM/agent SDKs (doc §54).
const FORBIDDEN_DEPS = [/^openai$/, /^@anthropic-ai\//, /^anthropic$/, /^@google\/generative-ai$/, /^@google\/genai$/,
  /^langchain/, /^@langchain\//, /^llamaindex/, /^ollama/, /^@ai-sdk\//, /^ai$/, /^@mistralai\//, /^cohere-ai$/, /autogen|crewai/];

describe("deterministic-only guard (doc §54)", () => {
  it("has no agents/ai/llm directories", () => {
    const bad = walk(root).map((p) => relative(root, p).split(sep)).filter((parts) =>
      parts.slice(0, -1).some((d) => FORBIDDEN_DIRS.includes(d.toLowerCase())));
    expect(bad).toEqual([]);
  });
  it("declares no LLM/agent dependencies", () => {
    const pkgs = walk(root).filter((p) => p.endsWith("package.json") && !p.includes("node_modules"));
    const found: string[] = [];
    for (const p of pkgs) {
      const j = JSON.parse(readFileSync(p, "utf8")) as Record<string, Record<string, string> | undefined>;
      for (const k of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"])
        for (const d of Object.keys(j[k] ?? {})) if (FORBIDDEN_DEPS.some((r) => r.test(d))) found.push(`${relative(root, p)}:${d}`);
    }
    expect(found).toEqual([]);
  });
});

describe("source hygiene", () => {
  it("has no compiler emit inside packages/*/src (emit belongs in dist/)", () => {
    const bad = walk(join(root, "packages")).map((p) => relative(root, p).split(sep).join("/"))
      .filter((p) => /^packages\/[^/]+\/src\/.*\.(js|d\.ts|js\.map)$/.test(p));
    expect(bad).toEqual([]);
  });
});

describe("determinism lint ban", () => {
  it("flags Math.random / Date.now / new Date() in decision code", async () => {
    const eslint = new ESLint({ cwd: root });
    const code = "export const a = Math.random(); export const b = Date.now(); export const c = new Date();\n";
    const [r] = await eslint.lintText(code, { filePath: join(root, "packages/core/src/zz.ts") });
    expect(r!.messages.filter((m) => m.ruleId?.startsWith("no-restricted")).length).toBe(3);
  });
  it("allows the sanctioned clock adapter", async () => {
    const eslint = new ESLint({ cwd: root });
    const [r] = await eslint.lintText("export const c = new Date();\n", { filePath: join(root, "packages/core/src/clock.ts") });
    expect(r!.messages).toEqual([]);
  });
});

/*
 * Human-gate decision: in Stage 14, human authorization is governed exclusively by the cryptographic
 * Stage 14 release tools (cdas_request_human_decision, cdas_submit_human_decision, cdas_verify_release_authorization,
 * cdas_get_decision_receipt, cdas_revoke_decision) with per-decision human presence proofs and Ed25519 signatures.
 * No legacy or unauthenticated decision tools are permitted.
 */
describe("human gate is not reachable over MCP", () => {
  const mcpSrc = walk(join(root, "packages", "mcp", "src")).filter((p) => p.endsWith(".ts"));
  const text = mcpSrc.map((p) => readFileSync(p, "utf8")).join("\n");
  const DECISION_VERBS = /approve|waive|reject|remediate|decide|decision|authori[sz]e|sign.?off|accept/i;

  it("registers only the declared tools, none of which can make a decision", () => {
    const registered = [...text.matchAll(/registerTool\(\s*"([^"]+)"/g)].map((m) => m[1]!).sort();
    const declared = [...readFileSync(join(root, "packages", "mcp", "src", "status.ts"), "utf8").matchAll(/"(cdas_[a-z0-9_]+)"/g)].map((m) => m[1]!).sort();
    expect(registered).toEqual(declared);
    const STAGE_14_AUTHORIZED_DECISION_TOOLS = [
      "cdas_get_decision_receipt",
      "cdas_request_human_decision",
      "cdas_revoke_decision",
      "cdas_submit_human_decision",
    ];
    expect(registered.filter((n) => DECISION_VERBS.test(n))).toEqual(STAGE_14_AUTHORIZED_DECISION_TOOLS);
  });
  it("never calls the store's decision path", () => {
    expect(text).not.toMatch(/\.decide\s*\(|applyHumanDecision|HumanDecisionSchema|DECISION_SCHEMA/);
  });
});

/* Untrusted repository code must not run before the Stage 8 sandbox (user decision 2026-10-09). */
describe("unsandboxed execution is not part of the sensors package surface", () => {
  it("the package entry exports runSensor but not the unsandboxed pipeline or the result factory", async () => {
    const api = await import("@cdas/sensors") as Record<string, unknown>;
    expect(typeof api.runSensor).toBe("function");
    expect(api.executeSensorUnsandboxed).toBeUndefined();
    expect(api.resultFactory).toBeUndefined();
  });
  it("deep imports are closed by the package exports map", () => {
    const pkg = JSON.parse(readFileSync(join(root, "packages", "sensors", "package.json"), "utf8")) as { exports?: Record<string, unknown> };
    expect(Object.keys(pkg.exports ?? {})).toEqual(["."]);
    const index = readFileSync(join(root, "packages", "sensors", "src", "index.ts"), "utf8");
    expect(index).not.toMatch(/unsandboxed|result\.js/);
  });
});
