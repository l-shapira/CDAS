import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_SANDBOX, probeSandbox, type SandboxConfig } from "@cdas/runner";
import { gitFixture, localFixture, type Fixture } from "./workflowFixture.js";
import { CONCURRENCY_FAMILIES, runAdversary, WORKFLOW_FAMILIES, type AdversaryResult, type MutationFamily } from "../src/index.js";

const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
/** Stage 9b evidence: every Docker result is kept for review. */
const EVIDENCE = testTempPath(import.meta.url, "stage9b");
mkdirSync(SCRATCH, { recursive: true });
mkdirSync(EVIDENCE, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER STAGE 9B TESTS SKIPPED: ${probe.reasons.join("; ")}`);
const LONG = 600_000;

async function run(kind: Fixture, vulnerable: boolean, families: readonly MutationFamily[], tag: string): Promise<AdversaryResult> {
  const r = await runAdversary({ root: localFixture(kind, vulnerable), scratchParent: SCRATCH, families });
  writeFileSync(join(EVIDENCE, `docker-${tag}.json`), JSON.stringify(r, null, 2));
  expect(r.status, r.reasons.join("; ")).toBe("PERFORMED");
  expect(r.admissible).toBe(true);
  return r;
}
const verdicts = (r: AdversaryResult): Record<string, string> =>
  Object.fromEntries(r.cases.map((c) => [c.case_id, c.verdict === "FAIL" ? `FAIL ${c.reasons[0]!.split(":")[0]}` : c.verdict]));
const only = (r: AdversaryResult, v: string): string[] => r.cases.filter((c) => c.verdict === v).map((c) => c.case_id).sort();
const caseOf = (r: AdversaryResult, id: string) => r.cases.find((c) => c.case_id === id)!;
const cls = (r: AdversaryResult, tc: string) => r.classes.find((c) => c.test_class === tc)!;

// Legitimately INCONCLUSIVE in both modes: the declared request alone cannot succeed on a fresh target (the declared order id / code
// does not exist until an earlier request creates it); the sequence and artifact cases supply the real value by capture.
const WF_INCONCLUSIVE = ["BASELINE:code_use:baseline", "BASELINE:order_pay:baseline"];

describe("Stage 9b Docker: generation -> execution -> observation -> oracle -> evidence (workflow fixture)", () => {
  dockerIt("correct service, cdas_test_workflow families: no FAIL; A's record stays intact and B gets a separate record without A's data", async () => {
    const r = await run("workflow", false, WORKFLOW_FAMILIES, "workflow-correct-wf");
    expect(only(r, "FAIL")).toEqual([]);
    expect(only(r, "INCONCLUSIVE")).toEqual(WF_INCONCLUSIVE);
    expect(only(r, "NOT_PERFORMED")).toEqual([]);
    const cross = caseOf(r, "COLLISION:project_create:unique:cross:bob:body/name");
    expect(cross.verdict).toBe("PASS");
    expect(cross.evidence.status).toBe(201);
    expect(cross.evidence.protected_value_matches).toBe(0);
    // before/after cross-scope observation from the declared all-scopes probe, and the state hashes around the judged step
    expect(cross.evidence.cross_scope).toEqual({ coverage: "all_scopes", probe: "projects", unreadable: null, first_before: 1, first_after: 1,
      other_before: 0, other_after: 1, count_before: 1, count_after: 2, altered: [], missing_pointers: [] });
    expect(cross.evidence.state_before_sha256).not.toBeNull();
    expect(cross.evidence.state_after_sha256).not.toBe(cross.evidence.state_before_sha256);
    for (const id of ["SEQUENCE:checkout:in_order", "SEQUENCE:checkout:without_first", "WORKFLOW:checkout:skip:0", "WORKFLOW:checkout:as:bob@1", "WORKFLOW:checkout:as:carol@1",
      "WORKFLOW:checkout:as:anon@1", "WORKFLOW:checkout:tamper:1:order:0", "WORKFLOW:checkout:replay:1", "COLLISION:project_create:unique:dup:body/name",
      "COLLISION:pay_create:idem:same", "COLLISION:pay_create:idem:different_payload", "BASELINE:email_code:baseline", "REUSE:email_code:second_use",
      "REUSE:email_code:after:code_revoke", "REUSE:email_code:principal:bob", "REUSE:email_code:expired"])
      expect(verdicts(r)[id], id).toBe("PASS");
    for (const tc of ["STATE_SEQUENCE", "PERMISSION", "IDEMPOTENCY"]) expect(cls(r, tc).coverage, tc).toBe("EXERCISED");
    expect(cls(r, "SECURITY").coverage).toBe("ORACLE_ONLY");
    expect(cls(r, "SECURITY").generated).toBe(0);
  }, LONG);

  dockerIt("vulnerable service, cdas_test_workflow families: an actual cross-scope overwrite and every workflow, collision and reuse defect FAIL", async () => {
    const r = await run("workflow", true, WORKFLOW_FAMILIES, "workflow-vuln-wf");
    const cross = caseOf(r, "COLLISION:project_create:unique:cross:bob:body/name");
    expect(cross.verdict).toBe("FAIL");
    expect(cross.reasons[0]).toMatch(/^CROSS_SCOPE_OVERWRITE: status 201; the first principal's record .* \(1 -> 0 in its scope\)/);
    // the overwrite is shown by the probe, not by exposure: B's response did not contain A's protected value
    expect(cross.evidence.protected_value_matches).toBe(0);
    expect(cross.evidence.cross_scope).toEqual({ coverage: "all_scopes", probe: "projects", unreadable: null, first_before: 1, first_after: 0,
      other_before: 0, other_after: 1, count_before: 1, count_after: 1, altered: [], missing_pointers: [] });
    expect(verdicts(r)).toMatchObject({
      "COLLISION:project_create:unique:dup:body/name": "FAIL DUPLICATE_UNIQUE_ACCEPTED",
      "COLLISION:pay_create:idem:different_payload": "FAIL PAYLOAD_APPLIED_UNDER_SAME_KEY",
      "SEQUENCE:checkout:without_first": "FAIL INVALID_INPUT_ACCEPTED",
      "WORKFLOW:checkout:skip:0": "FAIL WORKFLOW_STEP_SKIP_ACCEPTED",
      "WORKFLOW:checkout:as:bob@1": "FAIL WORKFLOW_HIJACK_EFFECT",
      "WORKFLOW:checkout:as:carol@1": "FAIL WORKFLOW_HIJACK_EFFECT",
      "WORKFLOW:checkout:tamper:1:order:0": "FAIL WORKFLOW_TAMPER_EFFECT",
      "WORKFLOW:checkout:replay:1": "FAIL NOT_IDEMPOTENT",
      "REUSE:email_code:second_use": "FAIL ARTIFACT_REUSE_ACCEPTED",
      "REUSE:email_code:after:code_revoke": "FAIL REVOKED_ARTIFACT_ACCEPTED",
      "REUSE:email_code:principal:bob": "FAIL ARTIFACT_OTHER_PRINCIPAL_ACCEPTED",
      "REUSE:email_code:expired": "FAIL EXPIRED_ARTIFACT_ACCEPTED",
      // not defects of this service: an unauthenticated step is still rejected; the same key with the same body answers the stored result
      "WORKFLOW:checkout:as:anon@1": "PASS",
      "COLLISION:pay_create:idem:same": "PASS",
      "SEQUENCE:checkout:in_order": "PASS",
    });
    // the vulnerable service pays an unknown order id, so only the code baseline stays INCONCLUSIVE
    expect(only(r, "INCONCLUSIVE")).toEqual(["BASELINE:code_use:baseline"]);
    expect(cls(r, "SECURITY").coverage).toBe("ORACLE_ONLY");
  }, LONG);

  dockerIt("cdas_test_concurrency families: the correct service is serializable; the vulnerable one violates the invariant, accepts duplicates and races the key", async () => {
    const ok = await run("workflow", false, CONCURRENCY_FAMILIES, "workflow-correct-cc");
    const bad = await run("workflow", true, CONCURRENCY_FAMILIES, "workflow-vuln-cc");
    const races = ["RACE:project_create:unique:concurrent:body/name", "RACE:pay_create:idem:parallel", "RACE:checkout:parallel_final", "RACE:withdraw_race:parallel"];
    for (const id of races) expect(verdicts(ok)[id], id).toBe("PASS");
    expect(only(ok, "FAIL")).toEqual([]);
    expect(cls(ok, "CONCURRENCY")).toMatchObject({ implemented: true, coverage: "EXERCISED", passed: 4 });
    // the synchronization mode of every released member is evidence (bodied requests: last_byte)
    const w = caseOf(ok, "RACE:withdraw_race:parallel").evidence.race!;
    expect(w.rounds).toHaveLength(3);
    for (const rd of w.rounds) {
      expect(rd.sync).toEqual(["last_byte", "last_byte", "last_byte", "last_byte", "last_byte"]);
      expect(rd.successes).toBe(1);
    }
    expect(w.serial_repeat_state).toBe(w.serial_states[0]);

    expect(verdicts(bad)).toMatchObject({
      "RACE:withdraw_race:parallel": "FAIL INVARIANT_VIOLATED",
      "RACE:project_create:unique:concurrent:body/name": "FAIL DUPLICATE_ACCEPTED",
      "RACE:pay_create:idem:parallel": "FAIL RACE_NOT_SERIALIZABLE",
      // paying one order N times is serializable (N serial pays leave the same state); only the declared parallel_final invariant
      // (the order paid at most once) detects it (review fix; without that invariant this case PASSed)
      "RACE:checkout:parallel_final": "FAIL INVARIANT_VIOLATED",
    });
    expect(caseOf(bad, "RACE:checkout:parallel_final").reasons[0]).toMatch(/\/items\/1\/paid = ([2-9]|[1-9]\d+) > 1$/);
    expect(caseOf(ok, "RACE:checkout:parallel_final").evidence.race!.rounds.every((rd) => rd.invariant_violations.length === 0 && rd.successes === 1)).toBe(true);
    expect(caseOf(bad, "RACE:withdraw_race:parallel").reasons[0]).toMatch(/\/alice = -\d+ < 0/);
    expect(cls(bad, "SECURITY").coverage).toBe("ORACLE_ONLY");
  }, LONG);
});

describe("Stage 9b Docker: cookie sessions (binding, CSRF, session fixation)", () => {
  dockerIt("correct service: binding, CSRF and fixation are rejected; the token-less plain baseline and its gated binding case are INCONCLUSIVE", async () => {
    const r = await run("session", false, WORKFLOW_FAMILIES, "session-correct-wf");
    expect(only(r, "FAIL")).toEqual([]);
    // Known limitation: the plain note_create baseline carries no CSRF token, so a correct server rejects it, and the binding case gated
    // by that baseline is INCONCLUSIVE too (the CSRF token cases are gated by the separate note_create#csrf baseline).
    expect(only(r, "INCONCLUSIVE")).toEqual(["BASELINE:note_create:baseline", "HIJACK:note_create:binding:bob"]);
    expect(caseOf(r, "BASELINE:note_create:baseline").evidence.status).toBe(403);
    // review fix: bob's token is shown to work in bob's own session before it is presented with alice's session
    expect(caseOf(r, "BASELINE:note_create#csrf@bob:baseline").evidence.status).toBe(201);
    for (const id of ["BASELINE:note_create#csrf:baseline", "BASELINE:note_create#csrf@bob:baseline", "HIJACK:csrf_token:binding:bob", "HIJACK:me:binding:bob", "HIJACK:fixation:session_fixation",
      "HIJACK:note_create:csrf:foreign_origin", "HIJACK:note_create:csrf:removed", "HIJACK:note_create:csrf:empty", "HIJACK:note_create:csrf:foreign_token",
      "HIJACK:note_create:csrf:binding:bob", "REUSE:note_create:csrf:after:csrf_token", "REUSE:note_create:csrf:second_use"])
      expect(verdicts(r)[id], id).toBe("PASS");
  }, LONG);

  dockerIt("vulnerable service: every binding, CSRF and fixation case FAILs, each with the control without the session rejected", async () => {
    const r = await run("session", true, WORKFLOW_FAMILIES, "session-vuln-wf");
    expect(verdicts(r)).toMatchObject({
      "HIJACK:csrf_token:binding:bob": "FAIL CREDENTIAL_BINDING_IGNORED",
      "HIJACK:me:binding:bob": "FAIL CREDENTIAL_BINDING_IGNORED",
      "HIJACK:note_create:binding:bob": "FAIL CREDENTIAL_BINDING_IGNORED",
      "HIJACK:fixation:session_fixation": "FAIL SESSION_FIXATION_ACCEPTED",
      "HIJACK:note_create:csrf:foreign_origin": "FAIL CSRF_ACCEPTED",
      "HIJACK:note_create:csrf:removed": "FAIL CSRF_TOKEN_NOT_ENFORCED",
      "HIJACK:note_create:csrf:empty": "FAIL CSRF_TOKEN_NOT_ENFORCED",
      "HIJACK:note_create:csrf:foreign_token": "FAIL CSRF_TOKEN_NOT_ENFORCED",
      "HIJACK:note_create:csrf:binding:bob": "FAIL CSRF_TOKEN_NOT_BOUND",
      "REUSE:note_create:csrf:after:csrf_token": "FAIL CSRF_TOKEN_REPLAY_ACCEPTED",
      "REUSE:note_create:csrf:second_use": "FAIL CSRF_TOKEN_REPLAY_ACCEPTED",
    });
    for (const c of r.cases.filter((x) => x.verdict === "FAIL")) expect(c.evidence.control_status, c.case_id).toBe(401);
    expect(only(r, "INCONCLUSIVE")).toEqual([]);
  }, LONG);
});

describe("Stage 9b Docker: a plain directory and a git checkout of the same files", () => {
  dockerIt("give the same cases, verdicts and evidence; only subject_hash differs", async () => {
    const plain = await runAdversary({ root: localFixture("workflow", true), scratchParent: SCRATCH, request_ids: ["project_create"], families: ["COLLISION"] });
    const repo = await runAdversary({ root: gitFixture("workflow", true), scratchParent: SCRATCH, request_ids: ["project_create"], families: ["COLLISION"] });
    expect(plain.status).toBe("PERFORMED");
    expect(repo.status).toBe("PERFORMED");
    expect(plain.cases_hash).toBe(repo.cases_hash);
    expect(repo.cases).toEqual(plain.cases);
    expect(repo.config.file_sha256).toBe(plain.config.file_sha256);
    expect(repo.subject_hash).not.toBe(plain.subject_hash);
    expect(caseOf(repo, "COLLISION:project_create:unique:cross:bob:body/name").reasons[0]).toMatch(/^CROSS_SCOPE_OVERWRITE/);
  }, LONG);
});
