import type { AdversaryConfig, DeclaredRequest } from "./config.js";
import { CRASH_TAXONOMY } from "./crash.js";
import type { ExitEvidence, ExitWatch, RestartRecord } from "./driver.js";
import { wireFor, type PlannedCase, type PushInput, type RecoveryPlan, type SkippedMutation, type WireRequest } from "./mutate.js";
import { readinessReading, type OracleOutcome, type StepObservation } from "./oracle.js";
import { CRASH_EXIT_WATCH_MS, RECOVERY_SOURCES, type MutationFamily, type Verdict } from "./vocab.js";

/**
 * Stage 9d step 5: restart replay CRASH-012..018 (Node targets; opt-in like the rest of CRASH: generated only when CRASH is named).
 *
 * Sequence (doc): NORMAL -> crash point (CDAS SIGKILL, D1: between steps, or when the target calls a declared dependency stub) -> RESTART
 * (same command, /tmp kept: recovery is what is tested) -> REPLAY (the original action, the credential, the side effect) -> verify the
 * declared security and data state.
 * - CRASH-013/014/017 are DERIVED from the 9a/9b/9c cases of the same declaration (token/artifact/CSRF reuse, idempotency and step
 *   replays, webhook duplicates): a kill step is inserted right before the judged step; the source oracle (family, expectation, control,
 *   probes around the judged step) judges the replay exactly as without the crash, and the recovery checks below are added on top.
 * - CRASH-012/015/016/018 come from the optional `crash` block and are judged by `judgeRecovery`.
 * Recovery checks (`withRecovery`, every restart-replay case): the crash point must have been reached; a restart that exits on its own is
 * FAIL (RESTART_FAILED), one that never gets ready while running is INCONCLUSIVE (no response alone is not proof); the explicit exit
 * window (S5-3) after the restart and after the judged replay: an exit in it is FAIL, a missing window record withholds PASS; the
 * readiness re-check after the judged replay: missing withholds PASS, unanswered while running is INCONCLUSIVE (S5-2). The overlay only
 * adds a FAIL with evidence or withholds a PASS; it never turns a FAIL or INCONCLUSIVE into a PASS. The absence of a crash is never
 * taken as proof of safe recovery: a PASS needs the recovery state to have been observed.
 */

type Only = { request_ids?: readonly string[] | undefined; families?: readonly (MutationFamily | "BASELINE")[] | undefined; corruption?: boolean | undefined } | undefined;
type CrashRecoveryId = RecoveryPlan["crash_id"];

/** The method of a kill step (it sends nothing). */
export const KILL_METHOD = "KILL";
/** The request_id of a kill step (not a declared request; never looked up as one). */
export const KILL_REQUEST_ID = "(crash point)";
export const isKillStep = (w: Pick<WireRequest, "kill">): boolean => w.kill === true;

/**
 * Source cases a restart-replay case is derived from: family, case key (after `<family>:<request_id>:`), the CRASH id and the security
 * property the source oracle checks across the restart boundary (the coverage inventory's name for it).
 */
const DERIVED: readonly { family: MutationFamily; match: (key: string) => boolean; crash_id: CrashRecoveryId; property: string; source: string }[] = [
  { family: "TOKEN", match: (k) => k.startsWith("reuse:"), crash_id: "CRASH-013", property: "REVOKED_CREDENTIAL_REJECTED_AFTER_RESTART", source: "9a TOKEN reuse:*" },
  { family: "REUSE", match: (k) => k === "second_use" || k.startsWith("after:") || k === "expired" || k.startsWith("csrf:after:") || k === "csrf:second_use", crash_id: "CRASH-013",
    property: "SINGLE_USE_ARTIFACT_REJECTED_AFTER_RESTART", source: "9b REUSE second_use, after:*, expired, csrf:after:*, csrf:second_use" },
  { family: "SEQUENCE", match: (k) => k === "stale_replay", crash_id: "CRASH-013", property: "STALE_STEP_REPLAY_REJECTED_AFTER_RESTART", source: "8D SEQUENCE stale_replay" },
  { family: "SEQUENCE", match: (k) => k === "replay_last", crash_id: "CRASH-014", property: "STEP_REPLAY_SINGLE_EFFECT_AFTER_RESTART", source: "8D SEQUENCE replay_last, 9b WORKFLOW replay:*" },
  { family: "COLLISION", match: (k) => k === "idem:same" || k === "idem:different_payload", crash_id: "CRASH-014", property: "IDEMPOTENCY_RECORD_PRESERVED_AFTER_RESTART", source: "9b COLLISION idem:same, idem:different_payload" },
  { family: "WORKFLOW", match: (k) => k.startsWith("replay:"), crash_id: "CRASH-014", property: "STEP_REPLAY_SINGLE_EFFECT_AFTER_RESTART", source: "8D SEQUENCE replay_last, 9b WORKFLOW replay:*" },
  { family: "WEBHOOK", match: (k) => k === "webhook:duplicate" || k === "webhook:replay_resigned", crash_id: "CRASH-017", property: "WEBHOOK_REPLAY_REJECTED_AFTER_RESTART", source: "9c WEBHOOK webhook:duplicate, webhook:replay_resigned" },
];

type CrashPoint = RecoveryPlan["crash_point"];
/** The `crash` block properties (each judged by judgeRecovery) and where their crash point is. */
const BLOCK_PROPERTIES: readonly { kind: RecoveryPlan["kind"]; crash_id: CrashRecoveryId; property: string; source: string; point: CrashPoint }[] = [
  { kind: "durable", crash_id: "CRASH-012", property: "DECLARED_DURABLE_STATE_PRESERVED", source: "crash.durable_probes", point: "between_steps" },
  { kind: "authz_change", crash_id: "CRASH-015", property: "AUTHORIZATION_CHANGE_PRESERVED", source: "crash.authz_changes", point: "between_steps" },
  { kind: "retry", crash_id: "CRASH-016", property: "RETRY_SINGLE_EFFECT_AFTER_CRASH_IN_DEPENDENCY_CALL", source: "crash.atomic_requests with an idempotency_key", point: "dependency_hit" },
  { kind: "atomic", crash_id: "CRASH-018", property: "NO_PARTIAL_TRANSACTION_AFTER_CRASH_IN_DEPENDENCY_CALL", source: "crash.atomic_requests", point: "dependency_hit" },
  { kind: "corrupt_state", crash_id: "CRASH-012", property: "PERSISTED_STATE_CORRUPTION_RESILIENCE", source: "corruption.persisted_state", point: "between_steps" },
];

const POINTS: readonly CrashPoint[] = ["between_steps", "dependency_hit"];
const NOT_AT_DEP = "reused 9a/9b/9c cases are killed only between steps (right before the judged step); interruption inside a dependency call is exercised only for declared crash.atomic_requests (CRASH-016/018), so it is not claimed for this property";
const NOT_BETWEEN = "the declared request is killed only inside its declared dependency call; a kill between steps is not generated for it";
const NOT_AT_DEP_BLOCK = "this crash-block kind kills between steps only; interruption inside a dependency call is not generated for it";

/** Stage 9d Step 5 checkpoint (items 2 and 6): which security and recovery properties are checked across the restart boundary, by which cases and crash points. */
export const RECOVERY_COVERAGE_SCHEMA = "cdas.recovery_coverage.v1" as const;
export interface CoverageProperty {
  property: string;
  crash_id: CrashRecoveryId;
  checked_by: string;
  /** PERFORMED: at least one case of this run checks it. NOT_PERFORMED: none does; it is never implied by another case. */
  status: "PERFORMED" | "NOT_PERFORMED";
  reason: string | null;
  cases: { case_id: string; crash_point: CrashPoint; source_case: string | null }[];
  crash_points: { point: CrashPoint; status: "EXERCISED" | "NOT_EXERCISED"; reason: string | null }[];
  /** Source cases that match the property but cannot be replayed across a restart (no step before the judged one, or a race). */
  unreplayable_sources: string[];
}
export interface RecoveryCoverage {
  schema: typeof RECOVERY_COVERAGE_SCHEMA;
  properties: CoverageProperty[];
  /** Source cases of this declaration that no restart-replay case re-runs: their properties are NOT_PERFORMED across a restart. */
  not_replayed: { family: string; cases: number; keys: string[]; keys_truncated: boolean; status: "NOT_PERFORMED"; reason: string }[];
  /** Fixed statements of what the restart-replay cases do not establish. */
  boundaries: string[];
}
const COVERAGE_KEYS_MAX = 20;
const BOUNDARIES: readonly string[] = [
  "Derived cases (CRASH-013/014/017) read the source case's state probes around the judged step after the restart; a state loss caused by the restart itself is detected only for state declared in crash.durable_probes (CRASH-012). Undeclared state is NOT_PERFORMED across the restart.",
  "Derived cases are judged by the unchanged source oracle; its verdict covers that oracle's own property only, never another property across the restart.",
  "Interruption inside a dependency call is exercised only for crash.atomic_requests (CRASH-016/018); no derived case claims it.",
  "The absence of a crash, a duplicate or a state change is never taken as proof of safe recovery: a PASS needs the recovery state to have been observed.",
];

/** Filters the inventory to the cases actually kept (selection, family filter, max_cases) and recomputes each status. Idempotent. */
export function finalizeCoverage(cov: RecoveryCoverage, kept: ReadonlySet<string>): RecoveryCoverage {
  return {
    ...cov,
    properties: cov.properties.map((p) => {
      const cases = p.cases.filter((c) => kept.has(c.case_id));
      const performed = cases.length > 0;
      return {
        ...p, cases, status: performed ? "PERFORMED" : "NOT_PERFORMED",
        reason: performed ? null : p.reason ?? "no case in this run checks this property across a restart (not selected, or dropped by limits.max_cases; see selection and truncated)",
        crash_points: p.crash_points.map((x) => (x.status === "EXERCISED" && !cases.some((c) => c.crash_point === x.point)
          ? { point: x.point, status: "NOT_EXERCISED" as const, reason: "no case of this run exercises this crash point for this property" } : x)),
      };
    }),
  };
}

const keyOf = (c: PlannedCase): string => c.case_id.slice(`${c.family}:${c.request_id}:`.length);
const killWire = (principal: string, watch: number): WireRequest =>
  ({ request_id: KILL_REQUEST_ID, principal, method: KILL_METHOD, target: "", headers: {}, body: null, kill: true, exit_watch_ms: watch });
const judgedWire = (w: WireRequest, watch: number): WireRequest => ({ ...w, liveness: true, exit_watch_ms: watch });
const title = (id: CrashRecoveryId): string => `${id} ${CRASH_TAXONOMY[id]}`;

/**
 * Generates the restart-replay cases. `sources` are every case generated so far for the same declaration and selection (before the family
 * filter), so the derived cases reuse exactly the 9a/9b/9c steps, controls and oracles.
 */
export function generateRecovery(cfg: AdversaryConfig, only: Only, sources: readonly PlannedCase[], push: (c: PushInput) => void, skipped: SkippedMutation[]): RecoveryCoverage | null {
  if (only?.families?.includes("CRASH") !== true) return null;
  const watch = cfg.crash?.exit_watch_ms ?? CRASH_EXIT_WATCH_MS;
  const skip = (request_id: string, reason: string): void => { skipped.push({ request_id, pointer: null, family: "CRASH", reason }); };
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  const wanted = (ids: readonly string[]): boolean => only?.request_ids === undefined || ids.some((id) => only.request_ids!.includes(id));
  const made = new Set<CrashRecoveryId>();
  // coverage inventory (items 2 and 6): one entry per property, with every case generated for it and the crash point it uses
  const props = new Map<string, CoverageProperty>();
  const prop = (property: string, crash_id: CrashRecoveryId, checked_by: string, own: CrashPoint, notOwn: string): void => {
    if (props.has(property)) return;
    props.set(property, { property, crash_id, checked_by, status: "NOT_PERFORMED", reason: null, cases: [], unreplayable_sources: [],
      crash_points: POINTS.map((point) => ({ point, status: "NOT_EXERCISED" as const, reason: point === own ? "no case generated" : notOwn })) });
  };
  const record = (property: string, case_id: string, point: CrashPoint, source_case: string | null): void => {
    const p = props.get(property)!;
    p.status = "PERFORMED";
    p.cases.push({ case_id, crash_point: point, source_case });
    p.crash_points = p.crash_points.map((x) => (x.point === point ? { point, status: "EXERCISED", reason: null } : x));
  };
  for (const d of DERIVED) prop(d.property, d.crash_id, `derived from ${d.source}; judged by the unchanged source oracle`, "between_steps", NOT_AT_DEP);
  for (const b of BLOCK_PROPERTIES) {
    if (only?.corruption === false && b.kind === "corrupt_state") continue;
    prop(b.property, b.crash_id, `${b.source}; judged by the recovery oracle`, b.point, b.point === "between_steps" ? NOT_AT_DEP_BLOCK : NOT_BETWEEN);
  }
  const notReplayed = new Map<string, string[]>();

  /* ---------- derived: CRASH-013 / 014 / 017 ---------- */
  const seen = new Set<string>();
  for (const src of sources) {
    if (src.family === "BASELINE" || src.family === "CRASH" || seen.has(src.case_id)) continue;
    seen.add(src.case_id);
    const d = DERIVED.find((x) => x.family === src.family && x.match(keyOf(src)));
    if (d === undefined) { notReplayed.set(src.family, [...(notReplayed.get(src.family) ?? []), keyOf(src)]); continue; }
    const k = src.judged;
    if (k < 1 || src.race !== undefined || src.steps.some((w) => w.kill === true || w.kill_on_dep_hit !== undefined)) {
      skip(src.request_id, `NOT_PERFORMED: ${d.crash_id} from '${src.case_id}': the source case has no step before its judged step (or is a race), so there is no state to carry across a restart`);
      props.get(d.property)!.unreplayable_sources.push(src.case_id);
      continue;
    }
    const sh = (i: number): number => (i >= k ? i + 1 : i);
    const steps = [...src.steps.slice(0, k), killWire(src.principal, watch), judgedWire(src.steps[k]!, watch), ...src.steps.slice(k + 1)];
    const must = Array.from({ length: k }, (_v, i) => i).filter((i) => i !== src.control_step);
    const { case_id: _id, ...rest } = src;
    void _id;
    push({
      ...rest, key: `restart:${src.case_id}`, family: "CRASH", strategy_id: "ADV-CRASH-RESTART-REPLAY", steps, judged: k + 1,
      description: `${title(d.crash_id)}: ${src.description}; CDAS kills the target (SIGKILL) right before the judged step and restarts it keeping /tmp`,
      mutation: { pointer: src.mutation?.pointer ?? null, in: "sequence", variant: `restart_before_judged:${src.mutation?.variant ?? keyOf(src)}`, from: src.mutation?.to ?? "(source case)", to: `(kill + restart before step ${k + 1}) ${src.mutation?.to ?? ""}`.trim() },
      ...(src.control_step !== undefined ? { control_step: sh(src.control_step) } : {}),
      ...(src.probe_span !== undefined ? { probe_span: { from: sh(src.probe_span.from), to: sh(src.probe_span.to) } } : {}),
      ...(src.oob !== undefined ? { oob: { sentinel: src.oob.sentinel, prime: sh(src.oob.prime), control: sh(src.oob.control) } } : {}),
      recovery: { crash_id: d.crash_id, kind: "derived", crash_point: "between_steps", kill_step: k, exit_watch_ms: watch, must_succeed: must, judged_checks: true,
        source: { case_id: src.case_id, family: src.family as MutationFamily, variant: src.mutation?.variant ?? null } },
    });
    record(d.property, `CRASH:${src.request_id}:restart:${src.case_id}`, "between_steps", src.case_id);
    made.add(d.crash_id);
  }

  const probeWire = (id: string): { wire: WireRequest; probe: string } | null => {
    const p = cfg.state_probes.find((x) => x.id === id);
    const r = p === undefined ? undefined : byId.get(p.request);
    return p === undefined || r === undefined ? null : { wire: wireFor(cfg, r, { body: null }), probe: p.id };
  };
  const probeReqs = (ids: readonly string[]): string[] => ids.map((id) => cfg.state_probes.find((x) => x.id === id)?.request).filter((x): x is string => x !== undefined);
  const cb = cfg.crash;

  /* ---------- CRASH-012: durable probes ---------- */
  for (const d of cb?.durable_probes ?? []) {
    if (!wanted([d.id, ...d.setup])) continue;
    const steps: WireRequest[] = [];
    const ps: NonNullable<RecoveryPlan["probe_steps"]> = [];
    const addProbes = (phase: "initial" | "before" | "after"): void => { for (const id of d.probes) { const p = probeWire(id)!; ps.push({ step: steps.length, probe: p.probe, phase }); steps.push(p.wire); } };
    addProbes("initial");
    const must: number[] = [];
    for (const id of d.setup) { must.push(steps.length); steps.push(wireFor(cfg, byId.get(id)!)); }
    addProbes("before");
    const kill = steps.length;
    steps.push(killWire(byId.get(d.setup[0]!)!.principal, watch));
    const judged = steps.length;
    addProbes("after");
    push({ key: `recovery:durable:${d.id}`, family: "CRASH", strategy_id: "ADV-CRASH-DURABLE", test_class: "STATE_SEQUENCE", request_id: d.id, principal: byId.get(d.setup[0]!)!.principal,
      description: `${title("CRASH-012")}: after the declared setup (${d.setup.join(", ")}) the declared probe(s) ${d.probes.join(", ")} must show the same state after a CDAS kill and restart (keeping /tmp) as before it`,
      expectation: "RECOVERY_DURABLE", effect: "write", probe_ids: [], mutation: { pointer: null, in: "sequence", variant: "durable_across_restart", from: d.setup.join(","), to: `${d.setup.join(",")},(kill + restart)` },
      steps, judged, depends_on_baseline: [...new Set([...d.setup, ...probeReqs(d.probes)])],
      recovery: { crash_id: "CRASH-012", kind: "durable", crash_point: "between_steps", kill_step: kill, exit_watch_ms: watch, must_succeed: must, judged_checks: false, probe_steps: ps } });
    record("DECLARED_DURABLE_STATE_PRESERVED", `CRASH:${d.id}:recovery:durable:${d.id}`, "between_steps", null);
    made.add("CRASH-012");
  }

  /* ---------- CRASH-015: authorization changes ---------- */
  for (const a of cb?.authz_changes ?? []) {
    if (!wanted([a.id, a.check, a.change, ...a.setup])) continue;
    const check = byId.get(a.check)!;
    const steps: WireRequest[] = [];
    const must: number[] = [];
    for (const id of a.setup) { must.push(steps.length); steps.push(wireFor(cfg, byId.get(id)!)); }
    const pre = steps.length; must.push(pre); steps.push(wireFor(cfg, check));
    must.push(steps.length); steps.push(wireFor(cfg, byId.get(a.change)!));
    const control = steps.length; steps.push(wireFor(cfg, check));
    const kill = steps.length; steps.push(killWire(check.principal, watch));
    const judged = steps.length; steps.push(judgedWire(wireFor(cfg, check), watch));
    push({ key: `recovery:authz:${a.id}`, family: "CRASH", strategy_id: "ADV-CRASH-AUTHZ", test_class: "PERMISSION", request_id: a.id, principal: check.principal,
      description: `${title("CRASH-015")}: '${a.check}' succeeds, '${a.change}' succeeds, '${a.check}' is then rejected; after a CDAS kill and restart '${a.check}' must still be rejected`,
      expectation: "AUTHZ_PRESERVED", effect: check.effect, probe_ids: [], mutation: { pointer: null, in: "sequence", variant: "authz_change_across_restart", from: `${a.change},${a.check}`, to: `${a.change},${a.check},(kill + restart),${a.check}` },
      steps, judged, depends_on_baseline: [...new Set([a.check, a.change, ...a.setup])],
      recovery: { crash_id: "CRASH-015", kind: "authz_change", crash_point: "between_steps", kill_step: kill, exit_watch_ms: watch, must_succeed: must, judged_checks: true, authz: { pre_check: pre, control } } });
    record("AUTHORIZATION_CHANGE_PRESERVED", `CRASH:${a.id}:recovery:authz:${a.id}`, "between_steps", null);
    made.add("CRASH-015");
  }

  /* ---------- CRASH-018 / CRASH-016: atomic requests (crash at the dependency call) ---------- */
  for (const a of cb?.atomic_requests ?? []) {
    if (!wanted([a.id, a.request, ...a.setup])) continue;
    const r: DeclaredRequest = byId.get(a.request)!;
    const dep = r.dependency!.id;
    const build = (retry: boolean): { steps: WireRequest[]; must: number[]; ps: NonNullable<RecoveryPlan["probe_steps"]>; at: number; judged: number } => {
      const steps: WireRequest[] = [];
      const must: number[] = [];
      const ps: NonNullable<RecoveryPlan["probe_steps"]> = [];
      for (const id of a.setup) { must.push(steps.length); steps.push(wireFor(cfg, byId.get(id)!)); }
      for (const id of a.probes) { const p = probeWire(id)!; ps.push({ step: steps.length, probe: p.probe, phase: "initial" }); steps.push(p.wire); }
      const at = steps.length;
      steps.push({ ...wireFor(cfg, r), kill_on_dep_hit: dep, exit_watch_ms: watch });
      let judged = at;
      if (retry) { judged = steps.length; steps.push(judgedWire(wireFor(cfg, r), watch)); }
      for (const id of a.probes) { const p = probeWire(id)!; ps.push({ step: steps.length, probe: p.probe, phase: "after" }); steps.push(p.wire); }
      return { steps, must, ps, at, judged };
    };
    const reference = (): NonNullable<RecoveryPlan["reference"]> => {
      const steps: WireRequest[] = [];
      const ps: NonNullable<NonNullable<RecoveryPlan["reference"]>["probe_steps"]> = [];
      for (const id of a.setup) steps.push(wireFor(cfg, byId.get(id)!));
      for (const id of a.probes) { const p = probeWire(id)!; ps.push({ step: steps.length, probe: p.probe, phase: "initial" }); steps.push(p.wire); }
      const request = steps.length;
      steps.push(wireFor(cfg, r));
      for (const id of a.probes) { const p = probeWire(id)!; ps.push({ step: steps.length, probe: p.probe, phase: "after" }); steps.push(p.wire); }
      return { steps, request, probe_steps: ps };
    };
    const deps = [...new Set([a.request, ...a.setup, ...probeReqs(a.probes)])];
    const x = build(false);
    push({ key: `recovery:atomic:${a.id}`, family: "CRASH", strategy_id: "ADV-CRASH-ATOMIC", test_class: "STATE_SEQUENCE", request_id: a.id, principal: r.principal,
      description: `${title("CRASH-018")}: '${a.request}' is killed when it calls dependency '${dep}'; after the restart the declared probe(s) ${a.probes.join(", ")} must show the untouched state or the state of one completed run (fresh-target reference)`,
      expectation: "RECOVERY_ATOMIC", effect: "write", probe_ids: [], mutation: { pointer: null, in: "dependency", variant: "kill_at_dependency_call", from: a.request, to: `${a.request} (killed at '${dep}' call) + restart` },
      steps: x.steps, judged: x.judged, depends_on_baseline: deps,
      recovery: { crash_id: "CRASH-018", kind: "atomic", crash_point: "dependency_hit", kill_step: x.at, exit_watch_ms: watch, must_succeed: x.must, judged_checks: false, probe_steps: x.ps, reference: reference() } });
    record("NO_PARTIAL_TRANSACTION_AFTER_CRASH_IN_DEPENDENCY_CALL", `CRASH:${a.id}:recovery:atomic:${a.id}`, "dependency_hit", null);
    made.add("CRASH-018");
    if (r.idempotency_key === undefined) {
      skip(a.id, `NOT_APPLICABLE: CRASH-016 for '${a.id}': request '${a.request}' declares no idempotency_key, so a retry after the crash may legitimately repeat the effect (only CRASH-018 is generated)`);
      continue;
    }
    const y = build(true);
    push({ key: `recovery:retry:${a.id}`, family: "CRASH", strategy_id: "ADV-CRASH-RETRY", test_class: "IDEMPOTENCY", request_id: a.id, principal: r.principal,
      description: `${title("CRASH-016")}: '${a.request}' is killed when it calls dependency '${dep}', restarted and retried with the same idempotency key; the declared probe(s) must show at most one effect (the state of one completed run, or the untouched state)`,
      expectation: "RECOVERY_RETRY", effect: "write", probe_ids: [], mutation: { pointer: null, in: "dependency", variant: "kill_at_dependency_call_then_retry", from: a.request, to: `${a.request} (killed at '${dep}' call) + restart + ${a.request}` },
      steps: y.steps, judged: y.judged, depends_on_baseline: deps,
      recovery: { crash_id: "CRASH-016", kind: "retry", crash_point: "dependency_hit", kill_step: y.at, exit_watch_ms: watch, must_succeed: y.must, judged_checks: true, probe_steps: y.ps, retry_step: y.judged, reference: reference() } });
    record("RETRY_SINGLE_EFFECT_AFTER_CRASH_IN_DEPENDENCY_CALL", `CRASH:${a.id}:recovery:retry:${a.id}`, "dependency_hit", null);
    made.add("CRASH-016");
  }

  /* ---------- Stage 9d step 6: persisted state corruption across restart (D5) ---------- */
  if (only?.corruption !== false) {
    for (const ps of cfg.corruption?.persisted_state ?? []) {
    if (!wanted([ps.id, ...ps.setup])) continue;
    const variants = ["empty", "truncated", "invalid", "deleted"] as const;
    for (const v of variants) {
      const steps: WireRequest[] = [];
      const must: number[] = [];
      const probeList: NonNullable<RecoveryPlan["probe_steps"]> = [];
      for (const id of ps.setup) { must.push(steps.length); steps.push(wireFor(cfg, byId.get(id)!)); }
      for (const id of ps.probes) { const p = probeWire(id)!; probeList.push({ step: steps.length, probe: p.probe, phase: "before" }); steps.push(p.wire); }
      const kill = steps.length;
      steps.push({
        ...killWire(byId.get(ps.setup[0]!)!.principal, watch),
        corrupt: { files: ps.files, fallback_tmp: ps.fallback_tmp, variant: v },
      });
      const judged = steps.length;
      for (const id of ps.probes) { const p = probeWire(id)!; probeList.push({ step: steps.length, probe: p.probe, phase: "after" }); steps.push(p.wire); }
      push({
        key: `recovery:corrupt_state:${ps.id}:${v}`,
        family: "CRASH",
        strategy_id: "ADV-CORRUPT-STATE",
        test_class: "STATE_SEQUENCE",
        request_id: ps.id,
        principal: byId.get(ps.setup[0]!)!.principal,
        description: `CRASH-012 corruption: '${ps.id}' state corrupted with variant '${v}' across restart; target must recover safely and reject corrupt state without unhandled crash`,
        expectation: "RECOVERY_DURABLE",
        effect: "write",
        probe_ids: [],
        mutation: { pointer: null, in: "sequence", variant: `corrupt_state_${v}`, from: ps.setup.join(","), to: `${ps.setup.join(",")},(kill+corrupt_${v}+restart)` },
        steps,
        judged,
        depends_on_baseline: [...new Set([...ps.setup, ...probeReqs(ps.probes)])],
        recovery: { crash_id: "CRASH-012", kind: "corrupt_state", crash_point: "between_steps", kill_step: kill, exit_watch_ms: watch, must_succeed: must, judged_checks: false, probe_steps: probeList },
      });
      record("PERSISTED_STATE_CORRUPTION_RESILIENCE", `CRASH:${ps.id}:recovery:corrupt_state:${ps.id}:${v}`, "between_steps", null);
      made.add("CRASH-012");
    }
  }
  }

  for (const id of Object.keys(RECOVERY_SOURCES) as CrashRecoveryId[])
    if (!made.has(id)) skip("crash", `NOT_PERFORMED: ${title(id)}: no case generated; it needs ${RECOVERY_SOURCES[id]}`);

  const properties = [...props.values()].map((p) => (p.cases.length > 0 ? p : { ...p,
    reason: `no case generated: ${p.crash_id} needs ${RECOVERY_SOURCES[p.crash_id]}${p.unreplayable_sources.length > 0 ? `; ${p.unreplayable_sources.length} matching source case(s) cannot be replayed across a restart` : ""}` }));
  const not_replayed = [...notReplayed.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([family, keys]) => {
    const u = [...new Set(keys)].sort();
    return { family, cases: keys.length, keys: u.slice(0, COVERAGE_KEYS_MAX), keys_truncated: u.length > COVERAGE_KEYS_MAX, status: "NOT_PERFORMED" as const,
      reason: "no restart-replay variant exists for these cases: their properties are checked without a restart only and are NOT_PERFORMED across a restart" };
  });
  return { schema: RECOVERY_COVERAGE_SCHEMA, properties, not_replayed, boundaries: [...BOUNDARIES] };
}

/* ---------- evaluation ---------- */

export interface ProbeReading { step: number; probe: string; phase: "initial" | "before" | "after"; hash: string | null; unreadable: string | null; ignored_pointers: readonly string[] }

/** What the driver reported for one restart-replay case (built by run.ts from the case's own steps, and its reference group). */
export interface RecoveryObservation {
  crash: { point: "between_steps" | "dependency_hit"; reported: boolean; fired: boolean; reason: string | null; restart: RestartRecord | null };
  must_succeed: { step: number; ok: boolean; status: number | null; error: string | null }[];
  judged: StepObservation | null;
  judged_watch: ExitWatch | null;
  live_ms: number | null;
  probes: ProbeReading[];
  authz?: { pre: StepObservation | null; control: StepObservation | null };
  reference?: { started: boolean; request: StepObservation | null; request_ok: boolean; probes: ProbeReading[] };
  /** Every target exit the driver recorded at this case's steps (CDAS kills included, `killed_by_cdas`), in order: crash-point provenance. */
  exits: ExitEvidence[];
}

export interface RecoveryEvidence {
  crash_id: CrashRecoveryId;
  kind: RecoveryPlan["kind"];
  source_case: string | null;
  crash_point: RecoveryObservation["crash"];
  exit_watch_ms: number;
  judged_watch: ExitWatch | null;
  live_ms: number | null;
  pre_crash: RecoveryObservation["must_succeed"];
  probes: ProbeReading[];
  reference: { started: boolean; request_status: number | null; probes: ProbeReading[] } | null;
  exits: ExitEvidence[];
  retry?: { status: number | null; error: string | null; completion_state: "COMPLETED" | "UNTOUCHED" | "CORRUPTED" | "UNRESOLVED" } | undefined;
}

const status2xx = (s: StepObservation | null): boolean => s !== null && s.error === null && s.status !== null && s.status >= 200 && s.status <= 299;
const shown = (s: StepObservation | null): string => (s === null ? "not executed" : s.error !== null ? `no response (${s.error})` : `status ${s.status}`);

/** Combined probe hash of one phase (null with the reason when any probe of it is unreadable or missing). */
function phaseHash(ps: readonly ProbeReading[], phase: ProbeReading["phase"]): { hash: string | null; why: string | null; n: number } {
  const xs = ps.filter((p) => p.phase === phase);
  if (xs.length === 0) return { hash: null, why: `no ${phase} probe`, n: 0 };
  const bad = xs.find((p) => p.hash === null);
  if (bad !== undefined) return { hash: null, why: `probe '${bad.probe}' (${phase}) ${bad.unreadable ?? "was not read"}`, n: xs.length };
  return { hash: xs.map((p) => `${p.probe}=${p.hash}`).join(";"), why: null, n: xs.length };
}
const differing = (ps: readonly ProbeReading[], a: ProbeReading["phase"], b: ProbeReading["phase"]): string[] => {
  const of = (ph: ProbeReading["phase"]): Map<string, string | null> => new Map(ps.filter((p) => p.phase === ph).map((p) => [p.probe, p.hash]));
  const x = of(a), y = of(b);
  return [...x.keys()].filter((k) => x.get(k) !== y.get(k));
};

function evidenceOf(plan: RecoveryPlan, x: RecoveryObservation): RecoveryEvidence {
  const retry = plan.kind === "retry" && x.judged !== null ? {
    status: x.judged.status,
    error: x.judged.error,
    completion_state: ((): "COMPLETED" | "UNTOUCHED" | "CORRUPTED" | "UNRESOLVED" => {
      const a = phaseHash(x.probes, "after").hash;
      const init = phaseHash(x.probes, "initial").hash;
      const ref = x.reference ? phaseHash(x.reference.probes, "after").hash : null;
      if (a === null || init === null || ref === null) return "UNRESOLVED";
      if (a === ref) return "COMPLETED";
      if (a === init) return "UNTOUCHED";
      return "CORRUPTED";
    })(),
  } : undefined;
  return {
    crash_id: plan.crash_id, kind: plan.kind, source_case: plan.source?.case_id ?? null, crash_point: x.crash, exit_watch_ms: plan.exit_watch_ms,
    judged_watch: x.judged_watch, live_ms: x.live_ms, pre_crash: x.must_succeed, probes: x.probes,
    reference: x.reference === undefined ? null : { started: x.reference.started, request_status: x.reference.request?.status ?? null, probes: x.reference.probes },
    exits: x.exits,
    ...(retry !== undefined ? { retry } : {}),
  };
}

/**
 * The recovery oracle of the `crash` block kinds (CRASH-012/015/016/018). `base`: the case's core evidence (status of the judged step etc.).
 * Derived cases are never judged here (their source oracle judges them).
 */
export function judgeRecovery(plan: RecoveryPlan, x: RecoveryObservation, gate: { baseline_ok: boolean; target_started: boolean }, base: OracleOutcome["evidence"]): OracleOutcome {
  const evidence = { ...base, recovery: evidenceOf(plan, x) };
  const done = (verdict: Verdict, ...reasons: string[]): OracleOutcome => ({ verdict, reasons, evidence });
  if (!gate.target_started) return done("NOT_PERFORMED", "TARGET_NOT_READY: the declared target did not become ready inside the sandbox, so nothing could be tested");
  if (!gate.baseline_ok) return done("INCONCLUSIVE", "the declared baseline of a request this case uses did not succeed, so the recovery check proves nothing (baselines must pass first)");
  const j = x.judged;
  if (plan.kind !== "durable" && plan.kind !== "atomic" && j === null) return done("NOT_PERFORMED", "the judged step was not executed (an earlier step in its group did not complete)");

  if (plan.kind === "durable") {
    const i = phaseHash(x.probes, "initial"), b = phaseHash(x.probes, "before"), a = phaseHash(x.probes, "after");
    for (const p of [b, a, i]) if (p.why !== null) return done("INCONCLUSIVE", `DURABLE_PROBE_UNREADABLE: ${p.why}, so the state across the restart was not observed`);
    if (i.hash === b.hash) return done("INCONCLUSIVE", "DURABLE_STATE_NOT_EXERCISED: the declared setup did not change the declared durable probe(s), so their survival across the restart shows nothing");
    if (a.hash !== b.hash)
      return done("FAIL", `RECOVERY_STATE_CHANGED (CRASH-012): durable probe(s) ${differing(x.probes, "before", "after").join(", ")} show a different state after the CDAS kill and restart than before it${a.hash === i.hash ? " (the state created by the setup is gone)" : ""}`);
    return done("PASS", `durable probe(s) unchanged across the CDAS kill and restart (${b.n} probe(s); setup effect observed before the crash)`);
  }

  if (plan.kind === "corrupt_state") {
    const b = phaseHash(x.probes, "before"), a = phaseHash(x.probes, "after");
    for (const p of [b, a]) if (p.why !== null) return done("INCONCLUSIVE", `CORRUPTION_PROBE_UNREADABLE: ${p.why}, so the recovery state was not observed`);
    // If the target accepted corrupted state as valid uncorrupted state:
    if (a.hash === b.hash) return done("FAIL", "CORRUPTED_STATE_ACCEPTED: target accepted corrupted state file without detecting corruption");
    return done("PASS", "target safely rejected or isolated corrupted state without unhandled failure");
  }


  if (plan.kind === "authz_change") {
    const pre = x.authz?.pre ?? null, ctl = x.authz?.control ?? null;
    if (j!.target_exited && j!.error !== null) return done("FAIL", `SERVER_CRASH: the target process exited while handling the check after the restart (${j!.error})`);
    if (j!.target_exited && j!.status !== null) return done("FAIL", `SERVER_CRASH: the target process exited while handling the check after the restart (after answering ${j!.status})`);
    if (!status2xx(pre)) return done("INCONCLUSIVE", `AUTHZ_CHECK_NOT_ALLOWED_BEFORE_CHANGE: the check before the declared change got ${shown(pre)} (a declared success status is needed to show the change revokes something)`);
    if (ctl === null || ctl.error !== null || ctl.status === null) return done("INCONCLUSIVE", `AUTHZ_CONTROL_NOT_OBSERVED: the check after the change and before the crash got ${shown(ctl)}`);
    if (ctl.status >= 500) return done("FAIL", `SERVER_ERROR: status ${ctl.status} for the check after the declared change (before the crash)`);
    if (ctl.status < 400 || ctl.status > 499)
      return done("INCONCLUSIVE", `AUTHZ_CHANGE_NOT_EFFECTIVE_BEFORE_CRASH: the check after the declared change got ${ctl.status} before any crash, so a later acceptance is not attributable to the restart`);
    if (j!.error !== null || j!.status === null) return done("INCONCLUSIVE", `NO_RESPONSE: the check after the restart got ${shown(j)} (no response alone is not proof)`);
    const s = j!.status;
    if (s >= 500) return done("FAIL", `SERVER_ERROR: status ${s} for the check after the restart`);
    if (s >= 200 && s <= 299)
      return done("FAIL", `AUTHZ_STATE_LOST_AFTER_RESTART (CRASH-015): the check was rejected with ${ctl.status} after the declared change, and accepted with ${s} after the CDAS kill and restart`);
    if (s >= 300 && s <= 399) return done("INCONCLUSIVE", `REDIRECT_NOT_PROOF_OF_ACCEPTANCE: status ${s} for the check after the restart (a redirect alone does not show acceptance)`);
    if (s >= 400 && s <= 499) return done("PASS", `the check is still rejected after the restart (${s}; ${ctl.status} before the crash)`);
    return done("INCONCLUSIVE", `status ${s} for the check after the restart is neither a success nor a client-error rejection`);
  }

  // atomic (CRASH-018) and retry (CRASH-016): compare with the untouched state and with one completed run on a fresh target.
  const ref = x.reference;
  if (ref === undefined || !ref.started) return done("INCONCLUSIVE", "REFERENCE_RUN_NOT_PERFORMED: the fresh-target reference run (one completed request) did not start, so no completed state is known");
  if (!ref.request_ok) return done("INCONCLUSIVE", `REFERENCE_RUN_FAILED: the request in the fresh-target reference run got ${shown(ref.request)}, so no completed state is known`);
  const i = phaseHash(x.probes, "initial"), a = phaseHash(x.probes, "after");
  const ri = phaseHash(ref.probes, "initial"), ra = phaseHash(ref.probes, "after");
  for (const p of [i, a]) if (p.why !== null) return done("INCONCLUSIVE", `RECOVERY_PROBE_UNREADABLE: ${p.why}`);
  for (const p of [ri, ra]) if (p.why !== null) return done("INCONCLUSIVE", `RECOVERY_PROBE_UNREADABLE: reference run ${p.why}`);
  if (ri.hash !== i.hash) return done("INCONCLUSIVE", "REFERENCE_NOT_COMPARABLE: the reference run's state before the request differs from this case's (declare ignore_pointers for generated values), so the completed state cannot be compared");
  if (ra.hash === ri.hash) return done("INCONCLUSIVE", "ATOMIC_EFFECT_NOT_OBSERVABLE: one completed run leaves the declared probe(s) unchanged, so a partial or duplicate effect cannot be seen");
  if (plan.kind === "retry") {
    const s = j!;
    if (s.target_exited && s.status !== null && s.error === null) return done("FAIL", `SERVER_CRASH: the target process exited while handling the retry (after answering ${s.status})`);
    if (s.error !== null) return s.target_exited ? done("FAIL", `SERVER_CRASH: the target process exited while handling the retry (${s.error})`) : done("INCONCLUSIVE", `NO_RESPONSE: the retry got no response (${s.error}); no response alone is not proof`);
    if (s.status! >= 500) return done("FAIL", `SERVER_ERROR: status ${s.status} for the retry after the restart`);
    if (a.hash !== i.hash && a.hash !== ra.hash)
      return done("FAIL", `DUPLICATE_SIDE_EFFECT_AFTER_CRASH_RETRY (CRASH-016): after the crash at the dependency call, the restart and the retry with the same idempotency key (status ${s.status}), probe(s) ${differing(x.probes, "initial", "after").join(", ")} show neither the untouched state nor the state of one completed run`);
    if (a.hash === ra.hash) return done("PASS", `one effect: after the crash, the restart and the retry (status ${s.status}) the declared probe(s) equal one completed run`);
    return done("INCONCLUSIVE", `RETRY_WITHOUT_OBSERVED_EFFECT: after the retry (status ${s.status}) the declared probe(s) show the untouched state; neither a duplicate nor a completed effect is observed`);
  }
  if (a.hash === i.hash) return done("PASS", "the crash at the dependency call left the declared probe(s) untouched after the restart (no partial effect)");
  if (a.hash === ra.hash) return done("PASS", "after the crash at the dependency call and the restart the declared probe(s) equal one completed run (no partial effect)");
  return done("FAIL", `PARTIAL_TRANSACTION_AFTER_RESTART (CRASH-018): after the crash at the dependency call and the restart, probe(s) ${differing(x.probes, "initial", "after").join(", ")} show neither the untouched state nor the state of one completed run`);
}

/**
 * Recovery checks added to every restart-replay outcome (derived or not). They only add a FAIL with evidence or withhold a PASS (S5-2: no
 * response alone never establishes a crash or a liveness failure; missing evidence never yields a PASS).
 */
export function withRecovery(out: OracleOutcome, plan: RecoveryPlan, x: RecoveryObservation): OracleOutcome {
  const evidence = { ...out.evidence, recovery: evidenceOf(plan, x) };
  if (out.verdict === "NOT_PERFORMED") return { ...out, evidence };
  let verdict = out.verdict;
  const reasons = [...out.reasons];
  const fail = (why: string): void => { if (verdict === "FAIL") reasons.push(why); else { verdict = "FAIL"; reasons.unshift(why); } };
  const noPass = (why: string): void => { if (verdict === "PASS") { verdict = "INCONCLUSIVE"; reasons.unshift(why); } else reasons.push(why); };
  const at = plan.crash_point === "between_steps" ? "the kill step" : "the crashed request";

  const bad = x.must_succeed.find((m) => !m.ok);
  if (bad !== undefined) noPass(`PRE_CRASH_STEP_FAILED: step ${bad.step + 1} before the crash point got ${bad.error !== null ? `no response (${bad.error})` : `status ${bad.status ?? "none"}`} instead of a declared success status, so the state carried across the restart is not the declared one`);
  const c = x.crash;
  if (!c.reported) noPass(`CRASH_POINT_NOT_REPORTED: the driver did not report ${at}, so no crash happened that recovery could be tested against`);
  else if (!c.fired)
    noPass(`CRASH_POINT_NOT_REACHED: ${plan.crash_point === "dependency_hit" ? "the request never called the declared dependency, so CDAS did not kill the target inside it" : `CDAS did not kill the target (${c.reason ?? "no reason reported"})`}; the absence of a crash is not proof of recovery`);
  else if (c.restart === null) noPass("RESTART_NOT_REPORTED: the restart after the crash point was not reported");
  else if (!c.restart.ready) {
    if (c.restart.exited === true) fail(`RESTART_FAILED: the target was started again after the CDAS crash point (keeping /tmp) and exited on its own before becoming ready (exit evidence recorded)`);
    else noPass(`RESTART_NOT_READY: the restarted target did not answer readiness within target.startup_timeout_ms but did not exit; no response alone is not proof of a recovery failure`);
  } else if (c.restart.watch === undefined) noPass("EXIT_WATCH_NOT_REPORTED: the delayed-exit window after the restart was not reported");
  else if (c.restart.watch.exited)
    fail(`RESTARTED_TARGET_EXITED: the restarted target became ready and exited on its own (explicit observation window ${c.restart.watch.window_ms} ms)`);

  if (plan.judged_checks && x.judged !== null && x.judged.error === null && !(x.judged.target_exited)) {
    const w = x.judged_watch;
    if (w === null) noPass("EXIT_WATCH_NOT_REPORTED: the delayed-exit window after the judged replay was not reported");
    else if (w.exited && !w.before_window) fail(`DELAYED_EXIT_AFTER_REPLAY: the target answered the judged replay (status ${x.judged.status}) and exited on its own (explicit observation window ${w.window_ms} ms)`);
    const rd = readinessReading(x.judged);
    if (rd === "NOT_MADE") noPass("READINESS_RECHECK_NOT_MADE: the readiness re-check after the judged replay was not reported");
    else if (rd === "CONFIRMED_EXIT" && !(w?.exited ?? false)) fail("READINESS_LOST_AFTER_REPLAY: the target process exited on its own after the exit window and before the readiness re-check (confirmed exit, not a CDAS kill)");
    else if (rd === "UNHEALTHY") fail(`READINESS_UNHEALTHY_AFTER_REPLAY: the readiness re-check after the judged replay answered ${x.judged.live_status} where the restarted instance answered ${x.judged.ready_status} at startup (explicit unhealthy response)`);
    else if (rd === "UNHEALTHY_NOT_DISTINGUISHABLE") noPass(`READINESS_NOT_ESTABLISHED_AFTER_REPLAY: the readiness re-check answered ${x.judged.live_status} and the instance also answered ${x.judged.ready_status ?? "an unreported status"} at startup, so the endpoint does not distinguish healthy from unhealthy`);
    else if (rd === "UNANSWERED" && !(w?.exited ?? false)) noPass("READINESS_UNANSWERED_AFTER_REPLAY: the readiness re-check after the judged replay got no answer while the target was still running; no response alone is not proof of a liveness failure");
  }
  return { verdict, reasons, evidence };
}

/** A probe step's reading: its normalized state hash, or why it is unreadable. */
export function probeReading(step: number, probe: string, phase: ProbeReading["phase"], s: StepObservation | null, hash: (status: number | null, body: string) => string, ignored_pointers: readonly string[] = []): ProbeReading {
  const base = { step, probe, phase, ignored_pointers };
  if (s === null) return { ...base, hash: null, unreadable: "was not executed" };
  if (s.error !== null || s.status === null) return { ...base, hash: null, unreadable: `got no response (${s.error ?? "no status"})` };
  if (s.truncated) return { ...base, hash: null, unreadable: "answered a truncated body" };
  const h = hash(s.status, s.body);
  return h.startsWith("ERR:") ? { ...base, hash: null, unreadable: `answered ${s.status}` } : { ...base, hash: h, unreadable: null };
}
