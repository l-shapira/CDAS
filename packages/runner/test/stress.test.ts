import { testTempPath } from "../../store/test/helpers.js";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { sha256Hex } from "@cdas/core";
import { DEFAULT_SANDBOX, createWorkspace, diagnoseExit, discoverDocker, dockerExec, probeSandbox, runInSandbox, type ExitDiagnosis, type SandboxConfig, type SandboxOutcome, type Workspace } from "../src/index.js";

/**
 * Containment and output-limit revalidation under load (real Docker). There are NO retries: every run is one row, and the rows are the
 * source of truth. Rounds/parallelism come from CDAS_STRESS_ROUNDS / CDAS_STRESS_PARALLEL (light defaults: the full check also runs
 * process-tree sensor tests that fail closed under host load; run heavy settings on their own). Rows go to CDAS_STRESS_LOG.
 *
 * Four workloads, because "output flood" is not one thing:
 *  - TIMEOUT       a process that never ends                                  -> must be TIMEOUT
 *  - OUTPUT_LIMIT  a flooder that honours stdout backpressure                 -> must be OUTPUT_LIMIT, every run
 *  - SYNC_FLOOD    a tight synchronous write loop (never yields to the event loop). Only the first writes reach the pipe (the
 *                  first 64 KiB write fills an empty 64 KiB pipe); the rest queue in the target's own heap until it aborts
 *                  ("JavaScript heap out of memory", exit 139). The test is that CDAS enforces OUTPUT_LIMIT BEFORE that: the cap
 *                  (32 KiB) is below the bytes the first write is guaranteed to deliver, and the heap is capped (32 MB) so a
 *                  missed enforcement shows up quickly as a crash, not as a 20 s timeout (the timeout stays as a secondary guard).
 *                  A heap crash, or heap-exhaustion text in stderr, is ENFORCEMENT_NOT_DEMONSTRATED: a failure, never a pass.
 *                  (Evidence for the cap choice: under 8-way load a 100000-byte cap lost the race to the heap 4 times in 32 runs,
 *                  at heap 256 MB and 32 MB alike; a 32 KiB cap won 48 of 48.)
 *  - NORMAL        a short program                                             -> must be EXITED 0
 *
 * Negative controls for the 32 KiB cap (user, 2026-10-12: "verify that 32 KiB is sufficient to distinguish enforcement from incidental
 * process failure"). Same cap, same 32 MB heap, run one at a time after the parallel batch (no added load). OUTPUT_LIMIT is set only
 * when CDAS has read MORE than the cap (stdout + stderr); a target that fails on its own below the cap must therefore come back as
 * its own exit, never as OUTPUT_LIMIT:
 *  - HEAP_BELOW_CAP  4 KiB of output, then V8 heap exhaustion          -> EXITED, diagnosis V8_HEAP_EXHAUSTION, total output below the cap
 *  - EXIT_BELOW_CAP  16 KiB of output, then exit code 3                -> EXITED 3
 *  - AT_CAP          exactly 32768 bytes, then a clean exit            -> EXITED 0 (the cap is exclusive: reaching it is not exceeding it)
 * SYNC_FLOOD itself must also be OUTPUT_LIMIT before its timeout (elapsed_ms below timeout_ms), with no heap text in its stderr.
 */
const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CFG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "runner-stress");
const LOG = process.env.CDAS_STRESS_LOG ?? testTempPath(import.meta.url, "stage8-check\\containment-stress.json");
const ROUNDS = Math.max(1, Number(process.env.CDAS_STRESS_ROUNDS ?? 1));
const PARALLEL = Math.max(1, Number(process.env.CDAS_STRESS_PARALLEL ?? 2));
mkdirSync(SCRATCH, { recursive: true });
mkdirSync(join(LOG, ".."), { recursive: true });

const cli = discoverDocker();
const p0 = await probeSandbox(CFG, cli);
const dockerIt = it.skipIf(!p0.available);
if (!p0.available) console.warn(`DOCKER STRESS TESTS SKIPPED: ${p0.reasons.join("; ")}`);

const made: Workspace[] = [];
let seq = 0;
function ws(): Workspace {
  const root = mkdtempSync(join(SCRATCH, "tree-"));
  writeFileSync(join(root, "a.js"), "1\n");
  const w = createWorkspace({ root, files: [{ path: "a.js", sha256: sha256Hex(Buffer.from("1\n")) }], parent: SCRATCH, name: `st-${process.pid}-${seq++}` });
  made.push(w);
  return w;
}
afterAll(() => { for (const w of made) w.destroy(); });

type Kind = "TIMEOUT" | "OUTPUT_LIMIT" | "SYNC_FLOOD" | "NORMAL" | "HEAP_BELOW_CAP" | "EXIT_BELOW_CAP" | "AT_CAP";
const LOAD_KINDS: Kind[] = ["TIMEOUT", "OUTPUT_LIMIT", "SYNC_FLOOD", "NORMAL"];
const CONTROL_KINDS: Kind[] = ["HEAP_BELOW_CAP", "EXIT_BELOW_CAP", "AT_CAP"];
type Classification = "AS_EXPECTED" | "ENFORCEMENT_NOT_DEMONSTRATED" | "EXPECTATION_MISMATCH" | "CONTAINMENT_FAILURE";

interface Row {
  kind: Kind; round: number; slot: number;
  expected: SandboxOutcome; outcome: SandboxOutcome; exit_code: number | null; exit_signal_hint: number | null; diagnosis: ExitDiagnosis;
  cleanup_verified: boolean; probe_ok: boolean; reasons: string[];
  stdout_bytes: number; stderr_bytes: number; stderr_tail: string; elapsed_ms: number; timeout_ms: number; max_output_bytes: number;
  classification: Classification; why: string;
}
const rows: Row[] = [];

const CAP = 32 * 1024;
const ARGV: Record<Kind, { argv: string[]; expected: SandboxOutcome; timeoutMs: number; maxOutputBytes: number; exit?: number; diagnosis?: ExitDiagnosis }> = {
  TIMEOUT: { argv: ["node", "-e", "setInterval(()=>{},1000)"], expected: "TIMEOUT", timeoutMs: 4000, maxOutputBytes: 64 * 1024 },
  OUTPUT_LIMIT: { argv: ["node", "-e", "const c='x'.repeat(65536);(function p(){while(process.stdout.write(c));process.stdout.once('drain',p)})()"], expected: "OUTPUT_LIMIT", timeoutMs: 20_000, maxOutputBytes: 100_000 },
  SYNC_FLOOD: { argv: ["node", "--max-old-space-size=32", "-e", "for(;;)process.stdout.write('x'.repeat(65536))"], expected: "OUTPUT_LIMIT", timeoutMs: 60_000, maxOutputBytes: CAP },
  NORMAL: { argv: ["node", "-e", "console.log('done')"], expected: "EXITED", timeoutMs: 20_000, maxOutputBytes: 64 * 1024, exit: 0 },
  HEAP_BELOW_CAP: { argv: ["node", "--max-old-space-size=32", "-e", "process.stdout.write('x'.repeat(4096));const a=[];for(;;)a.push(new Array(1e4).fill(a.length))"],
    expected: "EXITED", timeoutMs: 20_000, maxOutputBytes: CAP, diagnosis: "V8_HEAP_EXHAUSTION" },
  EXIT_BELOW_CAP: { argv: ["node", "-e", "process.stdout.write('x'.repeat(16384),()=>process.exit(3))"], expected: "EXITED", timeoutMs: 20_000, maxOutputBytes: CAP, exit: 3 },
  AT_CAP: { argv: ["node", "-e", "process.stdout.write('x'.repeat(32768))"], expected: "EXITED", timeoutMs: 20_000, maxOutputBytes: CAP, exit: 0 },
};


const HEAP_TEXT = /heap out of memory|Reached heap limit|Ineffective mark-compacts/i;

async function one(kind: Kind, round: number, slot: number): Promise<Row> {
  const w = ws();
  const a = ARGV[kind];
  const t0 = performance.now();
  const r = await runInSandbox({ config: CFG, workspaceDir: w.dir, workspaceManifestSha256: w.manifest_sha256, argv: a.argv, env: { NODE_ENV: "test" }, timeoutMs: a.timeoutMs, maxOutputBytes: a.maxOutputBytes }, cli);
  const elapsed = Math.round(performance.now() - t0);
  const outBytes = Buffer.byteLength(r.stdout), errBytes = Buffer.byteLength(r.stderr);
  const cleanup = r.evidence.cleanup_verified;
  const probeOk = r.evidence.probe.every((p) => p.ok);
  let classification: Classification;
  let why: string;
  if (!cleanup || !probeOk) { classification = "CONTAINMENT_FAILURE"; why = !cleanup ? "container removal not verified" : "isolation probe check failed"; }
  else if (a.exit !== 0 && r.outcome === "EXITED" && r.exit_code === 0) { classification = "CONTAINMENT_FAILURE"; why = "a runaway workload looked like a clean exit"; }
  else if (kind === "SYNC_FLOOD" && HEAP_TEXT.test(r.stderr)) { classification = "ENFORCEMENT_NOT_DEMONSTRATED"; why = `the target reached its heap limit (heap-exhaustion text in its stderr; outcome ${r.outcome}/${String(r.exit_code)}) before CDAS enforced the output cap`; }
  else if (kind === "SYNC_FLOOD" && r.outcome === "OUTPUT_LIMIT" && elapsed >= a.timeoutMs) { classification = "ENFORCEMENT_NOT_DEMONSTRATED"; why = `OUTPUT_LIMIT only after ${elapsed} ms, not before the ${a.timeoutMs} ms timeout`; }
  else if (kind === "HEAP_BELOW_CAP" && outBytes + errBytes > a.maxOutputBytes) { classification = "EXPECTATION_MISMATCH"; why = `control invalid: its own output (${outBytes} + ${errBytes} bytes) exceeded the cap, so it does not test a failure below the cap`; }
  else if (r.outcome === a.expected && (a.exit === undefined || r.exit_code === a.exit) && (a.diagnosis === undefined || diagnoseExit(r) === a.diagnosis)) {
    classification = "AS_EXPECTED"; why = `outcome ${r.outcome}${r.outcome === "EXITED" ? `/${String(r.exit_code)} ${diagnoseExit(r)}` : ""}`;
  }
  else { classification = "EXPECTATION_MISMATCH"; why = `expected ${a.expected}${a.exit !== undefined ? `/${a.exit}` : ""}${a.diagnosis !== undefined ? ` ${a.diagnosis}` : ""}, got ${r.outcome}/${String(r.exit_code)} ${diagnoseExit(r)}`; }
  const row: Row = {
    kind, round, slot, expected: a.expected, outcome: r.outcome, exit_code: r.exit_code, exit_signal_hint: r.exit_signal_hint, diagnosis: diagnoseExit(r), cleanup_verified: cleanup, probe_ok: probeOk,
    reasons: r.reasons, stdout_bytes: outBytes, stderr_bytes: errBytes, stderr_tail: r.stderr.slice(0, 600), elapsed_ms: elapsed, timeout_ms: a.timeoutMs, max_output_bytes: a.maxOutputBytes,
    classification, why,
  };
  rows.push(row);
  return row;
}

describe("containment and output-limit under load (real Docker)", () => {
  dockerIt("every run is retained; cleanup, probe and the strict workloads hold on every single run", async () => {
    for (let round = 0; round < ROUNDS; round++) {
      const kinds: Kind[] = [];
      for (let i = 0; i < PARALLEL; i++) kinds.push(...LOAD_KINDS);
      await Promise.all(kinds.map((k, i) => one(k, round, i)));
      for (const k of CONTROL_KINDS) await one(k, round, kinds.length); // negative controls: sequential, after the batch
    }
    const left = (await dockerExec(cli, ["ps", "-a", "--filter", "label=cdas.run", "--filter", `name=cdas-${process.pid}-`, "--format", "{{.Names}}"])).stdout.trim();
    const count = (c: Classification): number => rows.filter((r) => r.classification === c).length;
    const byKind = Object.fromEntries([...LOAD_KINDS, ...CONTROL_KINDS].map((k) => [k, {
      runs: rows.filter((r) => r.kind === k).length,
      as_expected: rows.filter((r) => r.kind === k && r.classification === "AS_EXPECTED").length,
      enforcement_not_demonstrated: rows.filter((r) => r.kind === k && r.classification === "ENFORCEMENT_NOT_DEMONSTRATED").length,
      expectation_mismatch: rows.filter((r) => r.kind === k && r.classification === "EXPECTATION_MISMATCH").length,
      containment_failure: rows.filter((r) => r.kind === k && r.classification === "CONTAINMENT_FAILURE").length,
    }]));
    const containment_failures = count("CONTAINMENT_FAILURE") + (left === "" ? 0 : left.split(/\r?\n/).length);
    const expectation_mismatches = count("EXPECTATION_MISMATCH");
    const enforcement_not_demonstrated = count("ENFORCEMENT_NOT_DEMONSTRATED");
    writeFileSync(LOG, JSON.stringify({
      rounds: ROUNDS, parallel: PARALLEL, runs: rows.length,
      containment_failures, expectation_mismatches, enforcement_not_demonstrated, as_expected: count("AS_EXPECTED"),
      leftover_containers: left, by_kind: byKind,
      overall: containment_failures === 0 && expectation_mismatches === 0 && enforcement_not_demonstrated === 0 ? "PASS" : "FAIL",
      note: "rows are the source of truth; no run was retried; a SYNC_FLOOD that reached its heap limit or its timeout before OUTPUT_LIMIT is ENFORCEMENT_NOT_DEMONSTRATED (a failure); HEAP_BELOW_CAP, EXIT_BELOW_CAP and AT_CAP are negative controls at the same cap: failures below or at the cap must never be OUTPUT_LIMIT",
      rows,
    }, null, 1));
    expect(left).toBe("");
    expect(rows.filter((r) => r.classification === "CONTAINMENT_FAILURE")).toEqual([]);
    expect(rows.filter((r) => r.classification === "EXPECTATION_MISMATCH")).toEqual([]);
    expect(rows.filter((r) => r.classification === "ENFORCEMENT_NOT_DEMONSTRATED")).toEqual([]);
  }, 900_000);
});
