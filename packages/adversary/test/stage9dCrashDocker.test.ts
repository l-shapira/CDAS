import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import { crashFixture } from "./crashFixture.js";
import { CRASH_FAMILIES, CRASH_REPEAT_LIMIT, runAdversary, type AdversaryResult, type CaseResult } from "../src/index.js";

/** Stage 9d step 4 (Docker): CRASH cases against the correct and the deliberately vulnerable fixture. */
const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
const EVIDENCE = testTempPath(import.meta.url, "stage9d");
mkdirSync(SCRATCH, { recursive: true });
mkdirSync(EVIDENCE, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER STAGE 9D CRASH TESTS SKIPPED: ${probe.reasons.join("; ")}`);
const LONG = 600_000;

async function run(vulnerable: boolean): Promise<AdversaryResult> {
  const r = await runAdversary({ root: crashFixture(vulnerable), scratchParent: SCRATCH, families: CRASH_FAMILIES });
  writeFileSync(join(EVIDENCE, `docker-crash-${vulnerable ? "vuln" : "correct"}.json`), JSON.stringify(r, null, 2));
  expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
  expect(r.admissible).toBe(true);
  expect(r.dependency_integrity?.status).toBe("VERIFIED_EMPTY");
  for (const c of r.cases.filter((x) => x.family === "BASELINE")) expect(c.verdict, c.case_id).toBe("PASS");
  return r;
}
const crashCases = (r: AdversaryResult): CaseResult[] => r.cases.filter((c) => c.family === "CRASH");
const byId = (r: AdversaryResult, id: string): CaseResult => { const c = r.cases.find((x) => x.case_id === id); expect(c, id).toBeDefined(); return c!; };

describe("Stage 9d CRASH family (Docker)", () => {
  dockerIt("correct fixture: every CRASH case PASS, every poll answered, no exit, classifier attached with no label", async () => {
    const r = await run(false);
    const cs = crashCases(r);
    expect(cs).toHaveLength(13);
    for (const c of cs) {
      expect(c.verdict, `${c.case_id}: ${c.reasons.join("; ")}`).toBe("PASS");
      expect(c.evidence.live_after, c.case_id).toBe(true);
      expect(c.evidence.crash_case!.during!.unanswered, c.case_id).toBe(0);
      expect(c.evidence.crash_case!.repeat, c.case_id).toMatchObject({ limit: CRASH_REPEAT_LIMIT, attempts: 1, exits: 0, stopped: "NO_EXIT" });
      expect(c.evidence.crash, c.case_id).toMatchObject({ schema: "cdas.crash_evidence.v1", verdict_authority: "NONE", labels: [] });
    }
    expect(byId(r, "CRASH:merge:crash:proto:__proto__").evidence.crash_case!.pollution).toMatchObject({ in_follow: false, in_ref_follow: false, follow_statuses: [200, 200] });
    expect(byId(r, "CRASH:qty:crash:numeric:/qty:overflow_pos").evidence.status).toBe(400);
  }, LONG);

  dockerIt("vulnerable fixture: pollution leaked, crash loops capped at the limit, classifier labels as evidence only", async () => {
    const r = await run(true);
    const cs = crashCases(r);
    expect(cs).toHaveLength(13);
    for (const id of ["CRASH:merge:crash:proto:__proto__", "CRASH:merge:crash:proto:constructor"]) {
      const c = byId(r, id);
      expect([c.verdict, c.reasons[0]], id).toEqual(["FAIL", expect.stringMatching(/^PROTOTYPE_POLLUTION_LEAKED/)]);
      expect(c.evidence.crash_case!.pollution, id).toMatchObject({ in_follow: true, in_ref_follow: false, stored_copy: false });
      expect(c.evidence.crash!.labels, id).toEqual([]);
    }
    // a crash on every send: the re-send stops at the limit; one restart per re-send
    for (const id of ["CRASH:qty:crash:numeric:/qty:overflow_pos", "CRASH:qty:crash:numeric:/qty:overflow_neg", "CRASH:qty:crash:numeric:/qty:digits_30",
      "CRASH:price:crash:numeric:/price:overflow_pos", "CRASH:price:crash:numeric:/price:overflow_neg"]) {
      const c = byId(r, id);
      expect([c.verdict, c.reasons[0]], id).toEqual(["FAIL", expect.stringMatching(/^SERVER_CRASH/)]);
      const rep = c.evidence.crash_case!.repeat!;
      expect(rep, id).toMatchObject({ limit: CRASH_REPEAT_LIMIT, attempts: CRASH_REPEAT_LIMIT + 1, exits: CRASH_REPEAT_LIMIT + 1, stopped: "LIMIT" });
      expect(rep.restarts.map((x) => x.ready), id).toEqual([true, true]);
      const labels = c.evidence.crash!.labels.map((l) => `${l.id}:${l.strength}`);
      expect(labels, id).toEqual(expect.arrayContaining(["CRASH-001:CORROBORATED", "CRASH-002:OBSERVED", "CRASH-011:CORROBORATED"]));
      expect(c.evidence.crash!.verdict_authority).toBe("NONE");
    }
    // values the vulnerable code survives: no exit, no re-send
    for (const id of ["CRASH:price:crash:numeric:/price:underflow", "CRASH:price:crash:numeric:/price:digits_30"]) {
      const c = byId(r, id);
      expect(c.verdict, `${id}: ${c.reasons.join("; ")}`).toBe("PASS");
      expect(c.evidence.crash_case!.repeat, id).toMatchObject({ attempts: 1, exits: 0, stopped: "NO_EXIT" });
    }
    // pollution cases on requests that do not merge: not observed (absence is not proof)
    for (const id of ["CRASH:qty:crash:proto:__proto__", "CRASH:price:crash:proto:constructor"]) {
      const c = byId(r, id);
      expect([c.verdict, c.reasons.join(" ")], id).toEqual(["PASS", expect.stringMatching(/PROTOTYPE_POLLUTION not observed/)]);
    }
  }, LONG);
});
