import { describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { checkedSpawnAsync, checkedSpawnSync, checkSpawnInputs, resolveOnPath, setDefaultLogger, noopLogger, type Logger } from "../src/index.js";
import { testTempRoot } from "../../store/test/helpers.js";

const NODE = process.execPath;

function capture(): { events: { event: string; level: string | undefined }[]; records: unknown[]; restore: () => void } {
  const events: { event: string; level: string | undefined }[] = [];
  const records: unknown[] = [];
  const logger: Logger = { event: (event, fields, level) => { events.push({ event, level }); records.push({ event, fields, level }); } };
  setDefaultLogger(logger);
  return { events, records, restore: () => { setDefaultLogger(noopLogger); } };
}

describe("checkedSpawnSync", () => {
  it("returns ok and the output for a normal run, and logs the process start and completion", () => {
    const c = capture();
    try {
      const r = checkedSpawnSync("t.ok", "echoing", NODE, ["-e", "process.stdout.write('hi')"]);
      expect(r).toMatchObject({ ok: true, status: 0, stdout: "hi", explanation: "" });
      expect(c.events).toEqual([
        { event: "process.command.start", level: undefined },
        { event: "process.command.end", level: "INFO" },
      ]);
    } finally { c.restore(); }
  });

  it("says the PROGRAM is missing, not the folder, and logs ERROR", () => {
    const c = capture();
    try {
      const r = checkedSpawnSync("t.noprog", "starting the tool", "definitely-not-a-program-xyz", []);
      expect(r.ok).toBe(false);
      expect(r.code).toBe("ENOENT");
      expect(r.explanation).toMatch(/program 'definitely-not-a-program-xyz' was not found on PATH/);
      expect(c.events).toEqual([
        { event: "process.command.start", level: undefined },
        { event: "process.command.failed", level: "WARN" },
        { event: "t.noprog.failed", level: "ERROR" },
      ]);
    } finally { c.restore(); }
  });

  it("refuses a missing working folder BEFORE starting and names the folder", () => {
    const c = capture();
    try {
      const r = checkedSpawnSync("t.nocwd", "starting the tool", NODE, ["-v"], { cwd: join(testTempRoot(import.meta.url), "no-such-folder-xyz") });
      expect(r).toMatchObject({ ok: false, refused: true, code: "REFUSED" });
      expect(r.explanation).toMatch(/working folder .* does not exist/);
      expect(c.events).toEqual([
        { event: "process.command.start", level: undefined },
        { event: "t.nocwd.refused", level: "ERROR" },
        { event: "process.command.refused", level: "ERROR" },
      ]);
    } finally { c.restore(); }
  });

  it("reports a non-zero exit with the last stderr, and stays quiet for an expected status", () => {
    const c = capture();
    try {
      const r = checkedSpawnSync("t.exit", "failing", NODE, ["-e", "console.error('boom'); process.exit(3)"]);
      expect(r).toMatchObject({ ok: false, status: 3 });
      expect(r.explanation).toMatch(/exited with status 3\. Last error output: boom/);
      expect(c.events).toEqual([
        { event: "process.command.start", level: undefined },
        { event: "process.command.failed", level: "WARN" },
        { event: "t.exit.failed", level: "WARN" },
      ]);
      c.events.length = 0;
      checkedSpawnSync("t.quiet", "failing", NODE, ["-e", "process.exit(3)"], { quietStatuses: [3] });
      expect(c.events).toEqual([
        { event: "process.command.start", level: undefined },
        { event: "process.command.failed", level: "WARN" },
      ]);
    } finally { c.restore(); }
  });

  it("keeps captured output out of sync process logs while returning it to the caller", () => {
    const c = capture();
    const secret = "CDAS_SYNC_OUTPUT_SECRET_987654";
    try {
      const r = checkedSpawnSync("t.sync_output_redaction", "printing output", NODE, ["-e", `process.stdout.write(${JSON.stringify(secret)}); process.stderr.write(${JSON.stringify(secret)}); process.exit(2)`]);
      expect(r.stdout).toBe(secret);
      expect(r.stderr).toBe(secret);
      expect(JSON.stringify(c.records)).not.toContain(secret);
    } finally { c.restore(); }
  });

  it("reports a timeout in plain words", () => {
    const c = capture();
    try {
      const r = checkedSpawnSync("t.slow", "waiting", NODE, ["-e", "setTimeout(()=>{}, 20000)"], { timeout: 300 });
      expect(r.ok).toBe(false);
      expect(r.timedOut).toBe(true);
      expect(r.explanation).toMatch(/did not finish in time/);
    } finally { c.restore(); }
  });

  it("reports output over the limit", () => {
    const r = checkedSpawnSync("t.big", "printing", NODE, ["-e", "process.stdout.write('x'.repeat(100000))"], { maxBuffer: 1000 });
    expect(r.ok).toBe(false);
    expect(r.explanation).toMatch(/more output than CDAS keeps|stopped by signal/);
  });

  it("CORRECTS output over the buffer by running again with a larger one, and records the correction", () => {
    const c = capture();
    try {
      const r = checkedSpawnSync("t.fix_buf", "printing", NODE, ["-e", "process.stdout.write('x'.repeat(10000))"], { maxBuffer: 1000 });
      expect(r.ok).toBe(true);
      expect(r.stdout).toHaveLength(10000);
      expect(r.corrections.length).toBeGreaterThan(0);
      expect(c.events[0]).toEqual({ event: "process.command.start", level: undefined });
      expect(c.events.at(-1)).toEqual({ event: "process.command.end", level: "INFO" });
      expect(c.events.filter((e) => e.event === "t.fix_buf.corrected").length).toBe(r.corrections.length);
      expect(c.events.filter((e) => e.event === "t.fix_buf.corrected").every((e) => e.level === "INFO")).toBe(true);
    } finally { c.restore(); }
  });

  it("CORRECTS a missing working folder only when the caller owns it (createCwd)", () => {
    const root = testTempRoot(import.meta.url);
    mkdirSync(root, { recursive: true });
    const cwd = join(mkdtempSync(join(root, "mk-")), "made", "deep");
    const refused = checkedSpawnSync("t.nomk", "x", NODE, ["-v"], { cwd });
    expect(refused.refused).toBe(true);
    const fixed = checkedSpawnSync("t.mk", "x", NODE, ["-v"], { cwd, createCwd: true });
    expect(fixed.ok).toBe(true);
    expect(fixed.corrections[0]).toMatch(/did not exist, so it was created/);
  });

  it("CORRECTS a timeout by one longer retry only when the caller says the program is safe to repeat", () => {
    const script = "setTimeout(()=>{process.stdout.write('done')}, 900)";
    const no = checkedSpawnSync("t.to_no", "x", NODE, ["-e", script], { timeout: 400 });
    expect(no.ok).toBe(false);
    const yes = checkedSpawnSync("t.to_yes", "x", NODE, ["-e", script], { timeout: 400, retryOnTimeout: true });
    expect(yes.ok).toBe(true);
    expect(yes.corrections[0]).toMatch(/run again with 800 ms/);
  });

  it("never throws on bad inputs", () => {
    expect(checkSpawnInputs("", [], undefined)).toMatch(/no program name/);
    expect(checkSpawnInputs(NODE, "x", undefined)).toMatch(/not a list/);
    expect(checkSpawnInputs(NODE, [1], undefined)).toMatch(/argument 0 is a number/);
    expect(checkSpawnInputs(NODE, ["a\0b"], undefined)).toMatch(/NUL/);
    expect(checkSpawnInputs(NODE, new Array(5000).fill("a"), undefined)).toMatch(/limit is 4096/);
    expect(checkedSpawnSync("t.bad", "x", undefined as unknown as string, []).refused).toBe(true);
  });
});

describe("checkedSpawnAsync", () => {
  it("keeps the event loop responsive and terminates a cancelled child", async () => {
    const controller = new AbortController();
    let eventLoopTick = false;
    const tick = setTimeout(() => { eventLoopTick = true; }, 25);
    const child = checkedSpawnAsync("t.async_cancel", "waiting for a cancellable child", NODE, ["-e", "setTimeout(()=>{}, 30000)"], { timeout: 60_000, signal: controller.signal });
    await new Promise((resolve) => setTimeout(resolve, 50));
    controller.abort();
    const result = await child;
    clearTimeout(tick);
    expect(eventLoopTick).toBe(true);
    expect(result.ok).toBe(false);
    expect(result.code).toBe("ABORT_ERR");
    expect(result.explanation).toContain("cancelled");
  });

  it.skipIf(process.platform !== "win32")("kills a Windows child process tree when a descendant inherits the output pipes", async () => {
    const started = Date.now();
    const script = "const {spawn}=require('node:child_process');spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'inherit'});setInterval(()=>{},1000);";
    const result = await checkedSpawnAsync("t.async_tree_timeout", "waiting for a process tree", NODE, ["-e", script], { timeout: 250 });
    expect(result).toMatchObject({ ok: false, timedOut: true, code: "ETIMEDOUT", termination: "process_tree" });
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it("does not put captured process output in logger fields", async () => {
    const secret = "CDAS_TEST_SECRET_VALUE_987654";
    const records: unknown[] = [];
    setDefaultLogger({ event: (_event, fields) => { records.push(fields); } });
    try {
      await checkedSpawnAsync("t.async_output_redaction", "printing test output", NODE, ["-e", "process.stdout.write(process.env.CDAS_TEST_OUTPUT); process.stderr.write(process.env.CDAS_TEST_OUTPUT); process.exit(2)"], { env: { ...process.env, CDAS_TEST_OUTPUT: secret }, timeout: 5000 });
      expect(JSON.stringify(records)).not.toContain(secret);
    } finally { setDefaultLogger(noopLogger); }
  });
});

describe("resolveOnPath", () => {
  it("finds node by absolute path and returns null for a folder or a missing name", () => {
    const root = testTempRoot(import.meta.url);
    mkdirSync(root, { recursive: true });
    const dir = mkdtempSync(join(root, "path-"));
    expect(resolveOnPath(NODE)).toBe(NODE);
    expect(resolveOnPath(dir)).toBeNull();
    expect(resolveOnPath("definitely-not-a-program-xyz")).toBeNull();
    expect(resolveOnPath("")).toBeNull();
  });
});
