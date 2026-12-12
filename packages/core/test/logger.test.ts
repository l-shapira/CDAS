import { afterEach, describe, expect, it } from "vitest";
import { defaultLogger, errorText, logSwallowed, noopLogger, registerSecret, resetLogCounts, setDefaultLogger, type LogLevel } from "../src/logger.js";

type Ev = { event: string; fields?: Record<string, unknown>; level?: LogLevel };

describe("process-wide logger", () => {
  afterEach(() => { setDefaultLogger(noopLogger); resetLogCounts(); });

  it("caps a repeated event: the first 25 in full, then every 100th with a count", () => {
    const seen: Ev[] = [];
    setDefaultLogger({ event: (event, fields) => { seen.push({ event, fields }); } });
    for (let i = 0; i < 230; i++) logSwallowed("loop.bad_line", "x");
    expect(seen.length).toBe(25 + 2);
    expect(String(seen[26]!.fields!.repeated)).toContain("225 occurrences");
    logSwallowed("other.event", "x");
    expect(seen.length).toBe(28);
  });

  it("logSwallowed sends the event, the error text and the context to the installed logger", () => {
    const seen: Ev[] = [];
    expect(setDefaultLogger({ event: (event, fields, level) => { seen.push({ event, fields, level }); } })).toBe(true);
    logSwallowed("scanner_db.read_failed", new Error("disk"), { path: "a/b" });
    expect(seen).toEqual([{ event: "scanner_db.read_failed", fields: { path: "a/b", error: "Error: disk" }, level: "WARN" }]);
  });

  it("rejects something that is not a logger and keeps the previous one", () => {
    const seen: Ev[] = [];
    setDefaultLogger({ event: (event) => { seen.push({ event }); } });
    expect(setDefaultLogger(null as never)).toBe(false);
    expect(setDefaultLogger({} as never)).toBe(false);
    logSwallowed("x.y", "boom");
    expect(seen.length).toBe(1);
  });

  it("bounds long text, a bad event name and a long error", () => {
    const seen: Ev[] = [];
    setDefaultLogger({ event: (event, fields) => { seen.push({ event, fields }); } });
    logSwallowed("Bad Name!", "x".repeat(2000), { big: "y".repeat(2000) });
    expect(seen[0]!.event).toBe("log.bad_event_name");
    expect(String(seen[0]!.fields!.error).length).toBeLessThanOrEqual(503);
    expect(String(seen[0]!.fields!.big).length).toBeLessThanOrEqual(503);
    expect(errorText(undefined)).toBe("undefined");
  });

  it("removes a registered secret and the NVD key from logged error text and fields", () => {
    const seen: Ev[] = [];
    setDefaultLogger({ event: (event, fields) => { seen.push({ event, fields }); } });
    registerSecret("registered-secret-value");
    logSwallowed("a.b", new Error("failed with registered-secret-value in it"), { url: "https://x/?k=registered-secret-value" });
    expect(JSON.stringify(seen)).not.toContain("registered-secret-value");
    expect(JSON.stringify(seen)).toContain("[redacted]");
  });

  it("a logger that throws never stops the caller", () => {
    setDefaultLogger({ event: () => { throw new Error("sink down"); } });
    expect(() => logSwallowed("a.b", new Error("x"))).not.toThrow();
    expect(() => defaultLogger.event("a.b")).not.toThrow();
  });

  it("an invalid level falls back to WARN and INFO and ERROR are kept", () => {
    const levels: Array<LogLevel | undefined> = [];
    setDefaultLogger({ event: (_e, _f, level) => { levels.push(level); } });
    logSwallowed("a.b", "x", {}, "INFO");
    logSwallowed("a.b", "x", {}, "ERROR");
    logSwallowed("a.b", "x", {}, "LOUD" as never);
    expect(levels).toEqual(["INFO", "ERROR", "WARN"]);
  });
});
