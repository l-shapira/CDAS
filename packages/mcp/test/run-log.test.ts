import { testTempPath } from "../../store/test/helpers.js";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { environmentExecutionTool as runEnvironmentExecutionTool } from "../src/environment-execution.js";
import { createServer } from "../src/server.js";
import { NO_CONFIG } from "../src/config.js";
import { userDataRoot } from "../src/runtime-paths.js";
import { SETUP_DEFAULTS, effectiveSetup, saveSetup, setupReport } from "../src/setup.js";
import { configureRunLog, createReviewLog, defaultLogDir, formatLine, logEvent, loggedCall, loggingEnabled, reviewLogSnapshot, summarizeArgs, summarizeResult, withReviewLog, LOG_KEEP_DAYS } from "../src/run-log.js";
import { withReviewExport } from "./dede-test-context.js";

const environmentExecutionTool: typeof runEnvironmentExecutionTool = (action, args) => withReviewExport(args.root, () => runEnvironmentExecutionTool(action, args));

const TMP = testTempPath(import.meta.url, "run-log-tests");
const fresh = () => { mkdirSync(TMP, { recursive: true }); return mkdtempSync(join(TMP, "t-")); };
const today = () => new Date().toISOString().slice(0, 10);
const readLog = (dir: string) => { const f = join(dir, `${today()}.log`); return existsSync(f) ? readFileSync(f, "utf8") : ""; };

afterEach(() => configureRunLog({ enabled: () => true, dir: () => defaultLogDir() }));

describe("run log", () => {
  it("is on by default and the saved setting or CDAS_RUN_LOG can turn it off", () => {
    expect(SETUP_DEFAULTS.logging).toBe("on");
    expect(effectiveSetup({}, {}).logging).toBe("on");
    expect(setupReport({}, null, {}).logging).toEqual({ value: "on", from: "default" });
    expect(setupReport({ logging: "off" }, null, {}).logging).toEqual({ value: "off", from: "user" });
    expect(loggingEnabled("on", {})).toBe(true);
    expect(loggingEnabled("off", {})).toBe(false);
    expect(loggingEnabled("on", { CDAS_RUN_LOG: "off" })).toBe(false);
    expect(loggingEnabled("off", { CDAS_RUN_LOG: "on" })).toBe(true);
    const p = join(fresh(), "cdas-config.json");
    expect(saveSetup(p, { logging: "sometimes" }).ok).toBe(false);
    expect(saveSetup(p, { logging: "off" }).ok).toBe(true);
    expect(JSON.parse(readFileSync(p, "utf8")).setup.logging).toBe("off");
  });

  it("puts logs under <cache root>/logs", () => {
    const cache = fresh();
    expect(defaultLogDir({ CDAS_CACHE_ROOT: cache })).toBe(join(cache, "logs"));
    expect(defaultLogDir({})).toBe(join(userDataRoot(), "temp", "cache", "logs"));
  });

  it("writes one plain line per event: time, level, call, tool, event, key=value", () => {
    const line = formatLine("WARN", "env.stop", { status: "BLOCKED", why: "two words", api_token: "abc123", n: 3, gone: undefined }, { id: "0a1b", tool: "cdas_test" }, new Date("2026-10-29T12:00:00.000Z"));
    expect(line).toBe('2026-10-29T12:00:00.000Z WARN  c0a1b cdas_test env.stop status=BLOCKED why="two words" api_token=[hidden] n=3');
    expect(formatLine("INFO", "x", { v: "a\nb" }, undefined)).toMatch(/ - - x v="a b"$/);
    expect(formatLine("INFO", "x", { v: "z".repeat(1000) }, undefined)).toContain("(+600 chars)");
  });

  it("describes arguments without their content", () => {
    expect(summarizeArgs({ root: "E:\\repo", authorize: true, deny: ["a", "b"], reason: "a long private justification", meta: { x: 1 }, none: undefined })).toEqual({
      root: "E:\\repo", authorize: true, deny: "<2 items>", reason: "<28 chars>", meta: "<object>",
    });
    const sample = JSON.stringify({ schema: "s.v1", status: "EXECUTED", reasons: ["a"], secret_field: "x" });
    expect(summarizeResult(sample)).toEqual({ bytes: sample.length, schema: "s.v1", status: "EXECUTED", reasons_count: 1 });
    expect(summarizeResult("not json")).toEqual({ bytes: 8 });
  });

  it("a logged call records start and end with duration, and the error when the handler throws", async () => {
    const dir = fresh();
    configureRunLog({ enabled: () => true, dir: () => dir });
    const r = await loggedCall("cdas_x", { root: "E:\\repo", note: "private" }, async () => { logEvent("step.one", { count: 2 }); return { content: [{ type: "text", text: JSON.stringify({ status: "OK" }) }] }; });
    expect(r.content[0]!.text).toContain("OK");
    await expect(loggedCall("cdas_y", {}, () => { throw new Error("boom"); })).rejects.toThrow("boom");
    const out = readLog(dir);
    const lines = out.trim().split("\n");
    expect(lines[0]).toMatch(/INFO {2}c[\w-]+ cdas_x call\.start root=E:\\repo note="<7 chars>"$/);
    expect(lines[1]).toMatch(/ cdas_x step\.one count=2$/);
    expect(lines[2]).toMatch(/ cdas_x call\.end ms=\d+ ok=true bytes=\d+ status=OK$/);
    expect(lines[3]).toMatch(/ cdas_y call\.start$/);
    expect(lines[4]).toMatch(/ERROR c[\w-]+ cdas_y call\.error ms=\d+ error=boom/);
    expect(out).not.toContain("private");
    // the id ties a call's lines together
    expect(new Set([lines[0], lines[1], lines[2]].map((l) => l!.split(" ")[3])).size).toBe(1);
  });

  it("off writes nothing and logging problems never reach the caller", async () => {
    const dir = fresh();
    configureRunLog({ enabled: () => false, dir: () => dir });
    await loggedCall("cdas_x", {}, async () => ({ content: [] }));
    expect(readdirSync(dir)).toEqual([]);
    const blocker = join(fresh(), "a-file");
    writeFileSync(blocker, "x");
    configureRunLog({ enabled: () => true, dir: () => join(blocker, "logs") });
    const state = createReviewLog("review-write-failure");
    const snapshot = await withReviewLog(state, async () => {
      await expect(loggedCall("cdas_x", {}, async () => 7)).resolves.toBe(7);
      return reviewLogSnapshot("review-write-failure");
    });
    expect(snapshot.write_failures).toBeGreaterThan(0);
    expect(snapshot.completeness).toBe("partial");
  });

  it("keeps diagnostic streams isolated, ties text events to review IDs, and records nested redaction and bounded output", () => {
    const dir = fresh();
    configureRunLog({ enabled: () => true, dir: () => dir });
    const a = createReviewLog("review-a"), b = createReviewLog("review-b");
    const [left, right] = [
      withReviewLog(a, () => { logEvent("review.scope.decided", { candidates: 1, nested: { password: "sentinel-secret-value" } }); return reviewLogSnapshot("review-a"); }),
      withReviewLog(b, () => { logEvent("dede.capture.finished", { cache: "HIT", export_digest: "digest-b" }); return reviewLogSnapshot("review-b"); }),
    ];
    expect(readLog(dir)).toContain("review_id=review-a");
    expect(readLog(dir)).toContain("review_id=review-b");
    expect(left.events).toHaveLength(1);
    expect(JSON.stringify(left.events)).not.toContain("sentinel-secret-value");
    expect(left.redacted).toBeGreaterThan(0);
    expect(JSON.stringify(left.events)).not.toContain("digest-b");
    expect(JSON.stringify(right.events)).not.toContain("sentinel-secret-value");
    const bounded = createReviewLog("review-bounded");
    const snapshot = withReviewLog(bounded, () => {
      for (let i = 0; i < 5000; i++) logEvent("bounded.event", { i, payload: "x".repeat(400) });
      return reviewLogSnapshot("review-bounded");
    });
    expect(snapshot.completeness).toBe("partial");
    expect(snapshot.dropped).toBeGreaterThan(0);
    expect(snapshot.events.length).toBeLessThanOrEqual(4500);
  });

  it("accumulates diagnostic events across calls for the same review ID", () => {
    const first = createReviewLog("review-chain");
    withReviewLog(first, () => logEvent("review.scope.decided", { scope: "src" }));
    const next = createReviewLog("review-chain");
    expect(next).toBe(first);
    const snapshot = withReviewLog(next, () => { logEvent("dede.capture.finished", { projects: 1 }); return reviewLogSnapshot("review-chain"); });
    expect(snapshot.events.map((event: any) => event.event)).toEqual(["review.scope.decided", "dede.capture.finished"]);
  });

  it("keeps truly concurrent review streams attached to their own review IDs", async () => {
    const dir = fresh();
    configureRunLog({ enabled: () => true, dir: () => dir });
    const a = createReviewLog("review-concurrent-a"), b = createReviewLog("review-concurrent-b");
    const writePair = async (state: ReturnType<typeof createReviewLog>, id: string) => withReviewLog(state, async () => {
      logEvent("review.concurrent.started", { marker: id });
      await new Promise<void>(resolve => setImmediate(resolve));
      logEvent("review.concurrent.finished", { marker: id });
      return reviewLogSnapshot(id);
    });
    const [left, right] = await Promise.all([writePair(a, a.reviewId), writePair(b, b.reviewId)]);
    expect(left.events).toHaveLength(2);
    expect(right.events).toHaveLength(2);
    expect(left.events.every((event: any) => event.review_id === a.reviewId && event.fields.marker === a.reviewId)).toBe(true);
    expect(right.events.every((event: any) => event.review_id === b.reviewId && event.fields.marker === b.reviewId)).toBe(true);
  });

  it("retains complete diagnostics for a verbose polyglot review", () => {
    const dir = fresh();
    configureRunLog({ enabled: () => true, dir: () => dir });
    const state = createReviewLog("review-verbose");
    const snapshot = withReviewLog(state, () => {
      for (let i = 0; i < 1100; i++) logEvent("runner.session.action", { action_id: `action-${i}`, outcome: "succeeded" });
      return reviewLogSnapshot("review-verbose");
    });
    expect(snapshot.completeness).toBe("complete");
    expect(snapshot.dropped).toBe(0);
    expect(snapshot.events).toHaveLength(1100);
  });

  it("removes daily files older than 30 days and leaves other files alone", () => {
    const dir = fresh();
    const old = join(dir, "2020-01-01.log"); const keep = join(dir, "notes.txt");
    writeFileSync(old, "x"); writeFileSync(keep, "x");
    const t = new Date(Date.now() - (LOG_KEEP_DAYS + 5) * 86_400_000);
    utimesSync(old, t, t); utimesSync(keep, t, t);
    configureRunLog({ enabled: () => true, dir: () => dir });
    logEvent("hello");
    expect(existsSync(old)).toBe(false);
    expect(existsSync(keep)).toBe(true);
  });

  it("every tool call through the server is logged, including the status tool, and the status names the log folder", async () => {
    const root = fresh();
    const dir = join(root, "logs");
    const prior = process.env.CDAS_CACHE_ROOT;
    process.env.CDAS_CACHE_ROOT = fresh();
    const server = createServer({ ...NO_CONFIG, cache_dir: root });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await server.connect(a);
    const client = new Client({ name: "t", version: "0" });
    await client.connect(b);
    const res = await client.callTool({ name: "cdas_get_status", arguments: {} });
    await client.close();
    if (prior === undefined) delete process.env.CDAS_CACHE_ROOT; else process.env.CDAS_CACHE_ROOT = prior;
    const body = JSON.parse((res.content as Array<{ text: string }>)[0]!.text);
    expect(body.run_log.enabled).toBe(true);
    expect(body.run_log.directory).toBe(dir);
    expect(body.setup.logging).toEqual({ value: "on", from: "default" });
    expect(readLog(dir)).toMatch(/cdas_get_status call\.start[\s\S]*cdas_get_status call\.end ms=\d+ ok=true/);
  });

  it("an environment run that stops early says why in plain words", async () => {
    const dir = fresh();
    configureRunLog({ enabled: () => true, dir: () => dir });
    const empty = fresh();
    writeFileSync(join(empty, "README.md"), "nothing to build");
    const r = await loggedCall("cdas_build", { root: empty }, async () => { const x = await environmentExecutionTool("build", { root: empty, dependencySource: "download_pinned" }); return { content: [{ type: "text" as const, text: x.text }], isError: !x.ok }; });
    expect(JSON.parse(r.content[0]!.text).status).toBe("NOT_APPLICABLE");
    const out = readLog(dir);
    expect(out).toMatch(/env\.start action=build root=\S+ build_id=\w+ dependency_source=download_pinned downloads=ask_each_time run_approval=ask_each_time authorize=false/);
    expect(out).toMatch(/env\.inventory files=\d+ binding=\w{12}/);
    expect(out).toMatch(/INFO {2}c[\w-]+ cdas_build env\.stop status=NOT_APPLICABLE why="No codebase to build supplied"/);
    expect(out).toMatch(/WARN {2}c[\w-]+ cdas_build call\.end ms=\d+ ok=false [^\n]*why="No codebase to build supplied"\n/);
  });
});
