import { describe, expect, it } from "vitest";
import { CLASSIFIER_LABELS, classifyCrash, CRASH_TAXONOMY, type CrashObservation, type ExitEvidence } from "../src/index.js";

/** Stage 9d crash classifier (R4): evidence is separate from any verdict; an exit code or latency alone never establishes a cause. */

const exit = (o: Partial<ExitEvidence> = {}): ExitEvidence => ({
  observed_at: "s0", phase: "after_step", exit_code: 1, signal: null, killed_by_cdas: false, uptime_ms: 50, stderr_tail: "", stderr_bytes: 0, stderr_markers: [],
  oom_kill_delta: 0, oom_source: "cgroup_v2:/sys/fs/cgroup/memory.events (whole container)", ...o,
});
const obs = (o: Partial<CrashObservation> = {}): CrashObservation => ({
  exit: null, generator: null, request: null, liveness: { checked: false, live_after: null, latency_ms: null, request_timeout_ms: 1000 }, ...o,
});
const ids = (o: CrashObservation): string[] => classifyCrash(o).labels.map((l) => `${l.id}:${l.strength}`);
const TRACE = "/work/app.js:4\n    throw new TypeError('x');\n    ^\n\nTypeError: x\n    at Server.<anonymous> (/work/app.js:4:11)\n    at Server.emit (node:events:519:28)\n";

describe("crash taxonomy", () => {
  it("lists CRASH-001..018 from the spec; the classifier only ever emits 001..011", () => {
    expect(Object.keys(CRASH_TAXONOMY)).toEqual(Array.from({ length: 18 }, (_v, i) => `CRASH-${String(i + 1).padStart(3, "0")}`));
    expect(CLASSIFIER_LABELS).toEqual(Object.keys(CRASH_TAXONOMY).slice(0, 11));
  });
});

describe("crash classifier (R4: no verdict authority)", () => {
  it("the record carries signals, labels and notes, never a verdict; verdict_authority is NONE; same input => same record", () => {
    const o = obs({ exit: exit({ stderr_tail: TRACE }) });
    const r = classifyCrash(o);
    expect(Object.keys(r).sort()).toEqual(["labels", "notes", "schema", "signals", "verdict_authority"]);
    expect(r.verdict_authority).toBe("NONE");
    expect(JSON.stringify(r)).not.toMatch(/"verdict"|PASS|FAIL|INCONCLUSIVE/);
    expect(classifyCrash(o)).toEqual(r);
    expect(r.signals).toEqual([...r.signals].sort());
  });

  it("an exit code alone establishes no cause: only CRASH-002 with a note", () => {
    for (const e of [exit({ exit_code: 1 }), exit({ exit_code: 137 }), exit({ exit_code: null, signal: "SIGKILL" }), exit({ exit_code: 134 })]) {
      const r = classifyCrash(obs({ exit: e }));
      expect(r.labels.map((l) => l.id)).toEqual(["CRASH-002"]);
      expect(r.notes.join(" ")).toMatch(/exit code alone does not establish a crash cause/);
    }
    expect(classifyCrash(obs({ exit: exit({ exit_code: null, signal: "SIGKILL" }) })).notes.join(" ")).toMatch(/out-of-memory is not established/);
  });

  it("causes need a second, independent signal", () => {
    expect(ids(obs({ exit: exit({ stderr_tail: TRACE }) }))).toEqual(["CRASH-001:CORROBORATED", "CRASH-002:OBSERVED"]);
    expect(ids(obs({ exit: exit({ exit_code: null, signal: "SIGKILL", oom_kill_delta: 1 }) }))).toEqual(["CRASH-002:OBSERVED", "CRASH-003:CORROBORATED"]);
    expect(ids(obs({ exit: exit({ exit_code: null, signal: "SIGABRT", stderr_tail: "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory" }) })))
      .toEqual(["CRASH-002:OBSERVED", "CRASH-003:CORROBORATED"]);
    expect(ids(obs({ exit: exit({ stderr_tail: "RangeError: Maximum call stack size exceeded\n    at deep (/work/app.js:3:20)\n" }) })))
      .toEqual(["CRASH-002:OBSERVED", "CRASH-004:CORROBORATED"]);
    // a fault signal alone only indicates
    expect(ids(obs({ exit: exit({ exit_code: null, signal: "SIGSEGV" }) }))).toEqual(["CRASH-002:OBSERVED", "CRASH-010:INDICATIVE"]);
    // a parser generator: corroborated by a parse error in stderr, else only indicative
    expect(ids(obs({ generator: "malformed", exit: exit({ stderr_tail: "SyntaxError: Unexpected end of JSON input\n    at JSON.parse (<anonymous>)\n" }) })))
      .toContain("CRASH-008:CORROBORATED");
    expect(ids(obs({ generator: "deep_nesting", exit: exit() }))).toEqual(["CRASH-002:OBSERVED", "CRASH-008:INDICATIVE"]);
  });

  it("a fatal marker line kept from anywhere in stderr counts even when the tail is a native stack dump", () => {
    const dump = Array.from({ length: 20 }, (_v, i) => ` ${i}: 0x1 v8::internal::Factory::AllocateRaw [/usr/local/bin/node]`).join("\n");
    const e = exit({ exit_code: null, signal: "SIGABRT", stderr_tail: dump, stderr_markers: ["FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory"] });
    expect(ids(obs({ exit: e }))).toEqual(["CRASH-002:OBSERVED", "CRASH-003:CORROBORATED"]);
    expect(ids(obs({ exit: { ...e, stderr_markers: [] } }))).toEqual(["CRASH-002:OBSERVED", "CRASH-010:INDICATIVE"]);
  });

  it("an unavailable oom counter is recorded as such, never as zero", () => {
    const r = classifyCrash(obs({ exit: exit({ exit_code: 137, oom_kill_delta: null, oom_source: "UNAVAILABLE: ENOENT" }) }));
    expect(r.signals).toContain("OOM_COUNTER_UNAVAILABLE");
    expect(r.notes.join(" ")).toMatch(/counter unavailable/);
  });

  it("a CDAS kill is an injected crash point: no label, and liveness loss after it is not the target's", () => {
    const r = classifyCrash(obs({ exit: exit({ killed_by_cdas: true, signal: "SIGKILL", exit_code: null }), liveness: { checked: true, live_after: false, latency_ms: 5, request_timeout_ms: 1000 } }));
    expect(r.labels).toEqual([]);
    expect(r.signals).toContain("CDAS_KILL");
    expect(r.signals).not.toContain("LIVENESS_LOST");
  });

  it("readiness latency alone never establishes a liveness failure (starvation stays INDICATIVE)", () => {
    const slow = { checked: true, live_after: true, latency_ms: 1500, request_timeout_ms: 1000 };
    expect(ids(obs({ generator: "event_loop", liveness: slow }))).toEqual(["CRASH-006:INDICATIVE"]);
    expect(classifyCrash(obs({ generator: "event_loop", liveness: slow })).notes.join(" ")).toMatch(/latency alone does not establish a liveness failure/);
    expect(ids(obs({ generator: "event_loop", request: { error: "TIMEOUT", status: null }, liveness: { ...slow, live_after: false, exited: true } })))
      .toEqual(["CRASH-006:CORROBORATED"]);
    expect(ids(obs({ generator: "event_loop", request: { error: "TIMEOUT", status: null }, liveness: { ...slow, live_after: false } })))
      .toEqual(["CRASH-006:INDICATIVE"]);
    expect(ids(obs({ generator: "redos", request: { error: "TIMEOUT", status: null }, liveness: { checked: true, live_after: true, latency_ms: 10, request_timeout_ms: 1000 } })))
      .toEqual(["CRASH-009:INDICATIVE"]);
    expect(ids(obs({ generator: "connection_exhaustion", request: { error: "TIMEOUT", status: null }, liveness: { checked: true, live_after: false, exited: true, latency_ms: 1000, request_timeout_ms: 1000 } })))
      .toEqual(["CRASH-007:CORROBORATED"]);
    expect(ids(obs({ generator: "connection_exhaustion", request: { error: "TIMEOUT", status: null }, liveness: { checked: true, live_after: false, latency_ms: 1000, request_timeout_ms: 1000 } })))
      .toEqual(["CRASH-007:INDICATIVE"]);
    expect(ids(obs({ request: { error: "TIMEOUT", status: null }, liveness: { checked: true, live_after: false, latency_ms: 1000, request_timeout_ms: 1000 } })))
      .toEqual(["CRASH-005:INDICATIVE"]);
    expect(ids(obs({ request: { error: "TIMEOUT", status: null } }))).toEqual([]);
  });

  it("crash loop needs at least two exits over repeated sends of the same input", () => {
    expect(ids(obs({ generator: "crash_loop", exit: exit({ stderr_tail: TRACE }), repeats: { attempts: 3, exits: 3 } }))).toContain("CRASH-011:CORROBORATED");
    expect(ids(obs({ generator: "crash_loop", exit: exit(), repeats: { attempts: 3, exits: 1 } }))).not.toContain("CRASH-011:CORROBORATED");
  });
});
