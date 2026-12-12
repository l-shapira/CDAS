import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import { compileAdversaryConfig, CRASH_EXIT_WATCH_MS, CRASH_FAMILIES, generateCases, runAdversary, type AdversaryResult, type CaseResult } from "../src/index.js";
import { RECOVERY_CONFIG, recoveryFixture, type RecoveryMode } from "./recoveryFixture.js";

/** Stage 9d step 5 (Docker): restart replay CRASH-012..018 against the correct, the deliberately vulnerable and the fault-injecting fixture. */
const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
const EVIDENCE = testTempPath(import.meta.url, "stage9d");
mkdirSync(SCRATCH, { recursive: true });
mkdirSync(EVIDENCE, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER STAGE 9D RECOVERY TESTS SKIPPED: ${probe.reasons.join("; ")}`);
const LONG = 900_000;

// Only the restart-replay cases (and the baselines they depend on): the Step 4 CRASH generators are covered by stage9dCrashDocker.
const cfg = compileAdversaryConfig(RECOVERY_CONFIG, ".cdas/adversary.json", null).config!;
const CASE_IDS = generateCases(cfg, { families: ["CRASH"] }).cases.filter((c) => c.recovery !== undefined).map((c) => c.case_id);

const IDS = {
  token: "CRASH:me:restart:TOKEN:me:reuse:after:logout",
  order: "CRASH:create_order:restart:COLLISION:create_order:idem:same",
  chargeIdem: "CRASH:charge:restart:COLLISION:charge:idem:same",
  hook: "CRASH:hook:restart:WEBHOOK:hook:webhook:duplicate",
  notes: "CRASH:notes_durable:recovery:durable:notes_durable",
  lock: "CRASH:lock_durable:recovery:durable:lock_durable",
  stall: "CRASH:stall_durable:recovery:durable:stall_durable",
  authz: "CRASH:demotion:recovery:authz:demotion",
  transfer: "CRASH:transfer_atomic:recovery:atomic:transfer_atomic",
  chargeAtomic: "CRASH:charge_atomic:recovery:atomic:charge_atomic",
  retry: "CRASH:charge_atomic:recovery:retry:charge_atomic",
} as const;

async function run(mode: RecoveryMode): Promise<AdversaryResult> {
  const r = await runAdversary({ root: recoveryFixture(mode), scratchParent: SCRATCH, families: CRASH_FAMILIES, case_ids: CASE_IDS });
  writeFileSync(join(EVIDENCE, `docker-recovery-${mode}.json`), JSON.stringify(r, null, 2));
  expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
  expect(r.admissible).toBe(true);
  expect(r.dependency_integrity?.status).toBe("VERIFIED_EMPTY");
  for (const c of r.cases.filter((x) => x.family === "BASELINE")) expect(c.verdict, `${c.case_id}: ${c.reasons.join("; ")}`).toBe("PASS");
  expect(r.cases.filter((c) => c.family === "CRASH").map((c) => c.case_id).sort()).toEqual([...CASE_IDS].sort());
  return r;
}
const byId = (r: AdversaryResult, id: string): CaseResult => { const c = r.cases.find((x) => x.case_id === id); expect(c, id).toBeDefined(); return c!; };
const head = (c: CaseResult): [string, string] => [c.verdict, c.reasons[0]!.split(":")[0]!.split(" (")[0]!];
const has = (c: CaseResult, code: string): boolean => c.reasons.some((x) => x.startsWith(code));

describe("Stage 9d restart replay (Docker)", () => {
  dockerIt("correct fixture: every CRASH-012..018 case PASS with the crash point fired, the restart ready and both windows recorded", async () => {
    const r = await run("correct");
    for (const id of Object.values(IDS)) {
      const c = byId(r, id);
      expect(c.verdict, `${id}: ${c.reasons.join("; ")}`).toBe("PASS");
      const ev = c.evidence.recovery!;
      expect(ev.crash_point, id).toMatchObject({ reported: true, fired: true, restart: { ready: true, exited: false, watch: { window_ms: CRASH_EXIT_WATCH_MS, exited: false } } });
      expect(ev.exit_watch_ms).toBe(CRASH_EXIT_WATCH_MS);
      expect(ev.pre_crash.every((p) => p.ok), id).toBe(true);
      expect(c.evidence.crash?.verdict_authority, id).toBe("NONE");
      // provenance: exactly one exit at this case's steps, the CDAS kill at the crash point
      expect(ev.exits.map((e) => [e.phase, e.killed_by_cdas]), id).toEqual([[ev.crash_point.point === "between_steps" ? "kill_step" : "dep_hit", true]]);
    }
    // the judged replay of every case with judged checks was re-checked and watched
    for (const id of [IDS.token, IDS.order, IDS.chargeIdem, IDS.hook, IDS.authz, IDS.retry]) {
      const c = byId(r, id);
      expect([c.evidence.live_after, c.evidence.recovery!.judged_watch], id).toEqual([true, { window_ms: CRASH_EXIT_WATCH_MS, exited: false, before_window: false, after_ms: null }]);
    }
    expect(byId(r, IDS.transfer).evidence.recovery!.crash_point).toMatchObject({ point: "dependency_hit", fired: true });
    expect(byId(r, IDS.transfer).reasons[0]).toMatch(/untouched/);
    expect(byId(r, IDS.retry).reasons[0]).toMatch(/^one effect/);
    expect(byId(r, IDS.transfer).evidence.recovery!.reference).toMatchObject({ started: true, request_status: 200 });
  }, LONG);

  dockerIt("vulnerable fixture: security state lost across the restart is FAIL for each recovery invariant", async () => {
    const r = await run("vulnerable");
    const want: [string, string][] = [
      [IDS.notes, "RECOVERY_STATE_CHANGED"], [IDS.token, "REVOKED_CREDENTIAL_ACCEPTED"], [IDS.order, "DUPLICATE_EFFECT"], [IDS.chargeIdem, "DUPLICATE_EFFECT"],
      [IDS.authz, "AUTHZ_STATE_LOST_AFTER_RESTART"], [IDS.retry, "DUPLICATE_SIDE_EFFECT_AFTER_CRASH_RETRY"], [IDS.hook, "WEBHOOK_DUPLICATE_PROCESSED"],
      [IDS.transfer, "PARTIAL_TRANSACTION_AFTER_RESTART"],
    ];
    for (const [id, code] of want) expect(head(byId(r, id)), `${id}: ${byId(r, id).reasons.join("; ")}`).toEqual(["FAIL", code]);
    // what the vulnerable code does handle stays PASS: the persisted lock/stall flags; a charge persisted before the crash equals one completed run
    for (const id of [IDS.lock, IDS.stall, IDS.chargeAtomic]) expect(byId(r, id).verdict, `${id}: ${byId(r, id).reasons.join("; ")}`).toBe("PASS");
  }, LONG);

  dockerIt("faults fixture: restart failure, restart never ready, delayed exit, readiness loss and an unreached crash point", async () => {
    const r = await run("faults");
    // restart exits on its own (stale lock file): FAIL with the restart's exit evidence
    const lock = byId(r, IDS.lock);
    expect(lock.verdict, lock.reasons.join("; ")).toBe("FAIL");
    expect(head(lock)[1]).toBe("RESTART_FAILED");
    expect(lock.evidence.recovery!.crash_point.restart).toMatchObject({ ready: false, exited: true });
    // provenance: the CDAS kill (SIGKILL, killed_by_cdas) and then the restarted instance's own exit, with its stderr marker
    const ex = lock.evidence.recovery!.exits;
    expect(ex[0]).toMatchObject({ phase: "kill_step", killed_by_cdas: true, signal: "SIGKILL" });
    expect(ex[1]).toMatchObject({ phase: "restart", killed_by_cdas: false, exit_code: 1, stderr_markers: ["Error: lock file present, another instance may be running"] });
    // restart running but never ready: INCONCLUSIVE, never FAIL (no response alone is not proof)
    const stall = byId(r, IDS.stall);
    expect(stall.verdict, stall.reasons.join("; ")).toBe("INCONCLUSIVE");
    expect(has(stall, "RESTART_NOT_READY")).toBe(true);
    expect(stall.evidence.recovery!.crash_point.restart).toMatchObject({ ready: false, exited: false });
    // a duplicate webhook answered, then an exit 300 ms later: outside the 40 ms window, inside the explicit 1000 ms window
    const hook = byId(r, IDS.hook);
    expect(head(hook), hook.reasons.join("; ")).toEqual(["FAIL", "DELAYED_EXIT_AFTER_REPLAY"]);
    expect(hook.evidence.target_exited).toBe(false);
    expect(hook.evidence.recovery!.judged_watch).toMatchObject({ window_ms: CRASH_EXIT_WATCH_MS, exited: true, before_window: false });
    expect(hook.evidence.recovery!.judged_watch!.after_ms).toBeGreaterThanOrEqual(200);
    expect(hook.evidence.recovery!.exits.find((e) => e.phase === "exit_watch")).toMatchObject({ killed_by_cdas: false, exit_code: 3 });
    // a repeated key answered, then the server stops listening while the process lives: INCONCLUSIVE, not FAIL
    const order = byId(r, IDS.order);
    expect(order.verdict, order.reasons.join("; ")).toBe("INCONCLUSIVE");
    expect(has(order, "READINESS_UNANSWERED_AFTER_REPLAY")).toBe(true);
    expect([order.evidence.live_after, order.evidence.recovery!.judged_watch!.exited]).toEqual([false, false]);
    // the transfer never calls its dependency: the crash point is never reached, so no PASS
    const t = byId(r, IDS.transfer);
    expect(head(t), t.reasons.join("; ")).toEqual(["INCONCLUSIVE", "CRASH_POINT_NOT_REACHED"]);
    expect(t.evidence.recovery!.crash_point).toMatchObject({ point: "dependency_hit", reported: true, fired: false, reason: "DEPENDENCY_NOT_CALLED" });
    // the rest behaves correctly in this mode
    for (const id of [IDS.notes, IDS.token, IDS.chargeIdem, IDS.authz, IDS.chargeAtomic, IDS.retry]) expect(byId(r, id).verdict, `${id}: ${byId(r, id).reasons.join("; ")}`).toBe("PASS");
  }, LONG);
});
