import { composedHeader, parseCookies, type AdversaryConfig, type Artifact, type DeclaredRequest, type Invariant } from "./config.js";
import { escalationAxes } from "./authz.js";
import { allowedOf, captureMark, fieldValue, wireFor, type CrossScopePlan, type MutationNote, type PushInput, type SkippedMutation, type WireOverride, type WireRequest } from "./mutate.js";
import {
  CSRF_FOREIGN_ORIGIN, CSRF_FOREIGN_TOKEN, RACE_DEFAULT_COPIES, RACE_DEFAULT_ROUNDS, RACE_MAX_PARALLEL, RACE_MAX_SERIAL_ORDERS, type MutationFamily,
} from "./vocab.js";

/**
 * Stage 9b generation: WORKFLOW, RACE, COLLISION, REUSE and HIJACK (CSRF cases are HIJACK/REUSE variants, no family of their own).
 * Every value comes from the declaration (.cdas/adversary.json) or a fixed CDAS sentinel (CSRF foreign origin/token); CDAS never infers
 * an id, tenant, token, TTL, uniqueness rule or payload. A variant that cannot be built from declared values is a skip record with why.
 */

/**
 * A RACE case: `members` are released together by the driver (last-byte synchronization; bodyless members at the same barrier) after
 * the case's steps (its setup), once per round, each round on a fresh target. `serial_orders` (indexes into members) are the reference:
 * each order runs on its own fresh target, the first twice (determinism check). Declared invariants are checked after every round.
 */
export interface RacePlan {
  members: WireRequest[];
  rounds: number;
  invariants: Invariant[];
  serial_orders: number[][];
  /** At most one member may succeed (concurrent creation of a unique value). */
  at_most_one_success?: boolean;
  probe_ids: string[];
}

type Only = { request_ids?: readonly string[] | undefined; families?: readonly (MutationFamily | "BASELINE")[] | undefined } | undefined;
type Push = (c: PushInput) => void;
type Skip = (request_id: string, family: MutationFamily, reason: string, pointer?: string | null) => void;

/** Where a value goes in a step: a path placeholder, a query key, a top-level body member or a header. */
interface Placement { in: "path" | "query" | "body" | "header"; name: string; value: string | number }

const isMark = (v: string | number): v is string => typeof v === "string" && /^@@CDAS_CAP:[A-Za-z0-9_]+@@$/.test(v);
const sortedPrincipals = (cfg: AdversaryConfig): string[] => Object.keys(cfg.principals).sort();
/** A copy of a wire without its captures (a repeated step must not overwrite the values the first one captured). */
const clone = (w: WireRequest): WireRequest => {
  const out: WireRequest = { ...w, headers: { ...w.headers } };
  delete out.captures;
  delete out.capture;
  return out;
};
const note = (inn: MutationNote["in"], variant: string, from: string, to: string): MutationNote => ({ pointer: null, in: inn, variant, from, to });

/** The declared request with values placed (capture markers stay literal in the target: the driver percent-encodes the value). */
function build(cfg: AdversaryConfig, r: DeclaredRequest, place: readonly Placement[] = [], o: WireOverride = {}): WireRequest {
  const ov: WireOverride = { ...o };
  for (const p of place) {
    if (p.in === "path") ov.path_params = { ...ov.path_params, [p.name]: p.value };
    else if (p.in === "query") ov.query = { ...(ov.query ?? r.query), [p.name]: p.value };
    else if (p.in === "header") ov.headers = { ...ov.headers, [p.name]: String(p.value) };
    else ov.body = { ...((ov.body === undefined ? r.body : ov.body) ?? {}), [p.name]: p.value };
  }
  const w = wireFor(cfg, r, ov);
  for (const p of place) if (isMark(p.value)) w.target = w.target.split(encodeURIComponent(p.value)).join(p.value);
  return w;
}

/** A body without one top-level member (null when the request has no body). */
const bodyWithout = (r: DeclaredRequest, name: string): Record<string, unknown> | null => {
  if (r.body === null) return null;
  const b: Record<string, unknown> = { ...r.body };
  delete b[name];
  return b;
};

/* ---------- WORKFLOW (sequences with captures) ---------- */

type Sequence = AdversaryConfig["sequences"][number];

/** The sequence's wires with its declared captures; optionally a step run as another principal, a skipped step's captures dropped, a capture tampered. */
function sequenceWires(cfg: AdversaryConfig, s: Sequence, byId: ReadonlyMap<string, DeclaredRequest>,
  o: { as?: { step: number; principal: string }; omitFrom?: number; tamper?: { capture: string; step: number; value: string | number } } = {}): WireRequest[] {
  return s.steps.map((id, i) => {
    const place: Placement[] = [];
    for (const c of s.captures) {
      if (c.from_step === o.omitFrom) continue;
      for (const t of c.into) if (t.step === i)
        place.push({ in: t.in, name: t.name, value: o.tamper !== undefined && o.tamper.capture === c.name && o.tamper.step === i ? o.tamper.value : captureMark(c.name) });
    }
    const w = build(cfg, byId.get(id)!, place, o.as !== undefined && o.as.step === i ? { principal: o.as.principal } : {});
    const caps = s.captures.filter((c) => c.from_step === i && c.from_step !== o.omitFrom).map((c) => ({ name: c.name, pointer: c.pointer }));
    if (caps.length > 0) w.captures = caps;
    return w;
  });
}

/** Stage 9b: a sequence's wires with its declared captures (the SEQUENCE family's in-order and replay cases); a copy for a repeated step. */
export function capturedSequenceWires(cfg: AdversaryConfig, s: Sequence): WireRequest[] {
  return sequenceWires(cfg, s, new Map(cfg.requests.map((r) => [r.id, r])));
}
export const repeatWire = clone;

function generateSequences(cfg: AdversaryConfig, only: Only, push: Push, skip: Skip): void {
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  const probes = cfg.state_probes.map((p) => p.id).sort();
  for (const s of cfg.sequences) {
    if (only?.request_ids && !s.steps.some((id) => only.request_ids!.includes(id))) continue;
    const reqs = s.steps.map((id) => byId.get(id)!);
    const wires = sequenceWires(cfg, s, byId);
    const order = s.steps.join(",");
    const common = { request_id: s.id, strategy_id: "ADV-WORKFLOW", family: "WORKFLOW" as const, depends_on_baseline: [] as string[] };

    // skip:<k>: steps before k, step k left out (its captures are not available, so step k+1 carries its declared values), step k+1 judged.
    if (!s.requires_prior) skip(s.id, "WORKFLOW", "NOT_PERFORMED: skip:<k> is not generated: the sequence declares requires_prior false (later steps do not depend on earlier ones)");
    else for (let k = 0; k + 1 < reqs.length; k++) {
      const w = sequenceWires(cfg, s, byId, { omitFrom: k });
      const steps = [...w.slice(0, k), w[k + 1]!];
      push({ ...common, key: `skip:${k}`, test_class: "STATE_SEQUENCE", principal: reqs[k + 1]!.principal, expectation: "MUST_REJECT",
        description: `step ${k + 1} '${s.steps[k + 1]}' executed with its prerequisite step ${k} '${s.steps[k]}' left out must be rejected`,
        mutation: note("sequence", `skip:${k}`, order, steps.map((x) => x.request_id).join(",")), steps, judged: k, effect: reqs[k + 1]!.effect,
        prior_required: k > 0, fail_code: "WORKFLOW_STEP_SKIP_ACCEPTED" });
    }

    // as:<p>@<k>: step k by every principal not allowed on it, earlier steps by their declared principals, captured ids substituted.
    for (let k = 1; k < reqs.length; k++) {
      const r = reqs[k]!;
      for (const p of sortedPrincipals(cfg).filter((x) => !allowedOf(r).includes(x))) {
        const steps = sequenceWires(cfg, s, byId, { as: { step: k, principal: p } }).slice(0, k + 1);
        const escalation = escalationAxes(cfg, r, p);
        push({ ...common, strategy_id: "ADV-WORKFLOW-PRINCIPAL", key: `as:${p}@${k}`, test_class: "PERMISSION", principal: p, expectation: "MUST_REJECT",
          description: `workflow hijack: step ${k} '${r.id}' executed by non-allowed principal '${p}' on the workflow state (captured ids) created by earlier steps must be rejected`,
          mutation: note("principal", `as:${p}@${k}`, r.principal, p), steps, judged: k, effect: r.effect, prior_required: true,
          accept_rule: "identity", fail_code: "WORKFLOW_HIJACK_EFFECT", ...(escalation.length > 0 ? { escalation } : {}) });
      }
    }

    // tamper:<k>:<capture>:<i>: the captured id replaced by the target field's declared identity alternative i before step k.
    for (const c of s.captures) for (const t of c.into) {
      const r = reqs[t.step]!;
      const f = r.fields.find((x) => x.in === t.in && x.pointer === `/${t.name}`);
      if (f === undefined || f.identity_alternatives.length === 0) {
        skip(s.id, "WORKFLOW", `NOT_PERFORMED: tamper of capture '${c.name}' before step ${t.step} needs field ${t.in} /${t.name} of '${r.id}' declared with identity_alternatives (CDAS never invents an id)`);
        continue;
      }
      f.identity_alternatives.forEach((alt, i) => {
        const steps = sequenceWires(cfg, s, byId, { tamper: { capture: c.name, step: t.step, value: alt.value } }).slice(0, t.step + 1);
        push({ ...common, key: `tamper:${t.step}:${c.name}:${i}`, test_class: "STATE_SEQUENCE", principal: r.principal, expectation: "MUST_REJECT",
          description: `captured '${c.name}' replaced before step ${t.step} '${r.id}' by a declared ${alt.kind} id must be rejected`,
          mutation: note("sequence", `tamper:${t.step}:${c.name}:${i}`, captureMark(c.name), String(alt.value)), steps, judged: t.step, effect: r.effect,
          prior_required: true, accept_rule: "identity", fail_code: "WORKFLOW_TAMPER_EFFECT",
          ...(alt.protected_values.length > 0 ? { extra_protected: alt.protected_values } : {}) });
      });
    }

    // replay:<k>: a completed WRITE step k >= 1 repeated after the whole sequence (step 0: the SEQUENCE stale_replay declaration).
    for (let k = 1; k < reqs.length; k++) {
      if (reqs[k]!.effect !== "write") { skip(s.id, "WORKFLOW", `NOT_PERFORMED: replay:${k} is not generated: step ${k} '${reqs[k]!.id}' is a read step (only completed write steps are replayed)`); continue; }
      const steps = [...wires, clone(wires[k]!)];
      push({ ...common, key: `replay:${k}`, test_class: "STATE_SEQUENCE", principal: reqs[k]!.principal, expectation: "REPLAY_NO_EFFECT",
        description: `replaying completed write step ${k} '${reqs[k]!.id}' after the sequence must not change declared state`,
        mutation: note("sequence", `replay:${k}`, order, steps.map((x) => x.request_id).join(",")), steps, judged: steps.length - 1, effect: "write", prior_required: true });
    }

    // parallel_final (RACE, cdas_test_concurrency): the prefix, then the final step N times in parallel.
    const last = reqs[reqs.length - 1]!;
    if (probes.length === 0) skip(s.id, "RACE", "NOT_PERFORMED: parallel_final needs a declared state probe (state_probes) to compare against the serial reference");
    else {
      const members = Array.from({ length: RACE_DEFAULT_COPIES }, () => clone(wires[wires.length - 1]!));
      push({ ...common, family: "RACE", strategy_id: "ADV-RACE", key: "parallel_final", test_class: "CONCURRENCY", principal: last.principal, expectation: "SERIALIZABLE",
        description: `the final step '${last.id}' sent ${RACE_DEFAULT_COPIES} times in parallel after the sequence prefix must leave a state some serial order produces${s.parallel_final_invariants.length > 0 ? " and keep the declared invariants" : ""}`,
        mutation: note("parallel", "parallel_final", order, `${s.steps.slice(0, -1).join(",")},${last.id}x${RACE_DEFAULT_COPIES}`),
        steps: wires.slice(0, -1), judged: 0, effect: last.effect, race: racePlan(members, [RACE_DEFAULT_COPIES], RACE_DEFAULT_ROUNDS, [...s.parallel_final_invariants], probes) });
    }
  }
}

/* ---------- RACE ---------- */

/** Distinct serial orders of a multiset (member i repeated copies[i] times), as indexes into the expanded member list; null above the cap. */
export function serialOrders(copies: readonly number[]): number[][] | null {
  const total = copies.reduce((a, b) => a + b, 0);
  let count = 1, k = 0;
  for (const c of copies) for (let j = 1; j <= c; j++) { k++; count = (count * k) / j; }
  if (count > RACE_MAX_SERIAL_ORDERS) return null;
  const starts = copies.map((_c, i) => copies.slice(0, i).reduce((a, b) => a + b, 0));
  const out: number[][] = [];
  const left = [...copies];
  const walk = (acc: number[]): void => {
    if (acc.length === total) { out.push([...acc]); return; }
    for (let i = 0; i < left.length; i++) {
      if (left[i] === 0) continue;
      const idx = starts[i]! + (copies[i]! - left[i]!);
      left[i]!--; acc.push(idx); walk(acc); acc.pop(); left[i]!++;
    }
  };
  walk([]);
  return out;
}

function racePlan(members: WireRequest[], copies: number[], rounds: number, invariants: Invariant[], probes: string[], atMostOne = false): RacePlan {
  return { members, rounds, invariants, serial_orders: serialOrders(copies)!, ...(atMostOne ? { at_most_one_success: true } : {}), probe_ids: probes };
}

function generateRaces(cfg: AdversaryConfig, only: Only, push: Push, skip: Skip): void {
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  const allProbes = cfg.state_probes.map((p) => p.id).sort();
  for (const rc of cfg.races) {
    if (only?.request_ids && ![...rc.setup, ...rc.members.map((m) => m.request)].some((id) => only.request_ids!.includes(id))) continue;
    const single = rc.members.length === 1;
    const copies = rc.members.map((m) => m.copies ?? (single ? RACE_DEFAULT_COPIES : 1));
    const total = copies.reduce((a, b) => a + b, 0);
    if (total > RACE_MAX_PARALLEL) { skip(rc.id, "RACE", `NOT_PERFORMED: ${total} parallel requests exceed the cap ${RACE_MAX_PARALLEL}`); continue; }
    if (serialOrders(copies) === null) { skip(rc.id, "RACE", `NOT_PERFORMED: the members have more than ${RACE_MAX_SERIAL_ORDERS} distinct serial orders; CDAS runs every serial order and never samples them (reduce copies or members)`); continue; }
    if (allProbes.length === 0) { skip(rc.id, "RACE", "NOT_PERFORMED: no declared state probe: neither serial equivalence nor an invariant can be checked"); continue; }
    const reqs = rc.members.map((m) => byId.get(m.request)!);
    const members = reqs.flatMap((r, i) => Array.from({ length: copies[i]! }, () => wireFor(cfg, r)));
    const desc = rc.members.map((m, i) => `${m.request}x${copies[i]}`).join(",");
    push({ key: "parallel", family: "RACE", test_class: "CONCURRENCY", strategy_id: "ADV-RACE", request_id: rc.id, principal: reqs[0]!.principal, expectation: "SERIALIZABLE",
      description: `${desc} released together after the setup, ${rc.rounds} rounds: every round must leave a state some serial order produces${rc.invariants.length > 0 ? " and keep the declared invariants" : ""}`,
      mutation: note("parallel", "parallel", rc.setup.join(","), desc), steps: rc.setup.map((id) => wireFor(cfg, byId.get(id)!)), judged: 0, depends_on_baseline: [],
      effect: reqs.some((r) => r.effect === "write") ? "write" : "read", race: racePlan(members, copies, rc.rounds, rc.invariants, allProbes) });
  }
}

/* ---------- COLLISION (idempotency keys, unique fields) ---------- */

function setAt(body: Record<string, unknown>, pointer: string, value: unknown): boolean {
  const parts = pointer.split("/").slice(1);
  let cur: Record<string, unknown> = body;
  for (const seg of parts.slice(0, -1)) {
    const next = cur[seg];
    if (next === null || typeof next !== "object" || Array.isArray(next)) return false;
    cur = next as Record<string, unknown>;
  }
  cur[parts[parts.length - 1]!] = value;
  return true;
}

function generateCollisions(cfg: AdversaryConfig, only: Only, push: Push, skip: Skip): void {
  const probes = cfg.state_probes.map((p) => p.id).sort();
  for (const r of cfg.requests) {
    if (only?.request_ids && !only.request_ids.includes(r.id)) continue;
    const w = wireFor(cfg, r);
    const common = { request_id: r.id, family: "COLLISION" as const, test_class: "IDEMPOTENCY" as const, strategy_id: "ADV-COLLISION", effect: r.effect };
    const idem = r.idempotency_key;
    if (idem !== undefined) {
      push({ ...common, key: "idem:same", principal: r.principal, expectation: "IDEMPOTENT_REPEAT",
        description: `the request sent twice with the same idempotency key (${idem.in} '${idem.name}'): the second must answer like the first and leave declared state unchanged`,
        mutation: note("sequence", "idem:same", r.id, `${r.id},${r.id}`), steps: [w, clone(w)], judged: 1, prior_required: true });
      const dp = idem.different_payload;
      if (dp === undefined) skip(r.id, "COLLISION", "NOT_PERFORMED: idem:different_payload needs idempotency_key.different_payload (CDAS never invents a payload)");
      else {
        const b = JSON.parse(JSON.stringify(r.body)) as Record<string, unknown>;
        setAt(b, dp.pointer, dp.value);
        push({ ...common, key: "idem:different_payload", principal: r.principal, expectation: "PAYLOAD_NOT_APPLIED",
          description: `the same idempotency key with ${dp.pointer} changed to the declared value: the new payload must never be applied (declared state after it equals the state after the first request)`,
          mutation: { pointer: dp.pointer, in: "body", variant: "idem:different_payload", from: "(declared)", to: JSON.stringify(dp.value) },
          steps: [w, wireFor(cfg, r, { body: b })], judged: 1, prior_required: true });
      }
      if (probes.length === 0) skip(r.id, "RACE", "NOT_PERFORMED: idem:parallel needs a declared state probe");
      else push({ ...common, family: "RACE", test_class: "CONCURRENCY", strategy_id: "ADV-RACE", key: "idem:parallel", principal: r.principal, expectation: "SERIALIZABLE",
        description: `${RACE_DEFAULT_COPIES} copies with the same idempotency key released together: the state must equal the state after the copies sent one by one (one effect)`,
        mutation: note("parallel", "idem:parallel", r.id, `${r.id}x${RACE_DEFAULT_COPIES}`), steps: [], judged: 0,
        race: racePlan(Array.from({ length: RACE_DEFAULT_COPIES }, () => clone(w)), [RACE_DEFAULT_COPIES], RACE_DEFAULT_ROUNDS, [], probes) });
    }

    for (const f of r.fields.filter((x) => x.unique !== undefined)) {
      const id = `${f.in}${f.pointer}`;
      if (idem !== undefined) {
        skip(r.id, "COLLISION", `NOT_PERFORMED: unique ${id}: the request declares an idempotency key, so an identical repeat is an idempotent replay (idem:same), not a duplicate; CDAS never invents another key`, f.pointer);
        continue;
      }
      push({ ...common, key: `unique:dup:${id}`, principal: r.principal, expectation: "MUST_REJECT",
        description: `the same ${f.unique}-unique value at ${id} created twice by '${r.principal}': the second must be rejected with declared state unchanged`,
        mutation: { pointer: f.pointer, in: f.in, variant: "unique:dup", from: "(declared)", to: "(declared, repeated)" }, steps: [w, clone(w)], judged: 1,
        prior_required: true, fail_code: "DUPLICATE_UNIQUE_ACCEPTED" });
      if (f.unique !== "global") {
        const me = cfg.principals[r.principal]!;
        const scope = f.unique === "tenant" ? "tenant" : "subject";
        const others = sortedPrincipals(cfg).filter((p) => {
          if (p === r.principal || !allowedOf(r).includes(p)) return false;
          const a = me[scope], b = cfg.principals[p]![scope];
          return a !== undefined && b !== undefined && a !== b;
        });
        if (others.length === 0) skip(r.id, "COLLISION", `NOT_PERFORMED: unique:cross for ${id} needs an allowed principal whose declared ${scope} differs from '${r.principal}''s (both declared)`, f.pointer);
        const xs = f.cross_scope;
        const fv = fieldValue(cfg, r, f);
        const plan = (p: string): CrossScopePlan | undefined => xs === undefined || !fv.found ? undefined : {
          probe: xs.probe, items: cfg.state_probes.find((sp) => sp.id === xs.probe)!.entities[xs.entity]!.items, match_pointer: xs.match_pointer,
          ...(xs.scope_pointer !== undefined ? { scope_pointer: xs.scope_pointer } : {}), record_pointers: [...xs.record_pointers], coverage: xs.coverage,
          value: fv.value, first_scope: String(me[scope]), other_scope: String(cfg.principals[p]![scope]),
        };
        for (const p of others) push({ ...common, key: `unique:cross:${p}:${id}`, principal: p, expectation: "CROSS_SCOPE_DISTINCT",
          description: `'${p}' (another ${scope}) uses '${r.principal}''s ${f.unique}-unique value at ${id}: it must not overwrite or see the first (a rejection is INCONCLUSIVE: it may be a stricter, undeclared policy)`,
          mutation: note("principal", `unique:cross:${p}`, r.principal, p), steps: [w, wireFor(cfg, r, { principal: p })], judged: 1, prior_required: true,
          ...(r.protected_values.length > 0 ? { extra_protected: [...r.protected_values] } : {}), ...(plan(p) !== undefined ? { cross_scope: plan(p)! } : {}) });
      }
      if (probes.length === 0) skip(r.id, "RACE", `NOT_PERFORMED: unique:concurrent for ${id} needs a declared state probe`, f.pointer);
      else push({ ...common, family: "RACE", test_class: "CONCURRENCY", strategy_id: "ADV-RACE", key: `unique:concurrent:${id}`, principal: r.principal, expectation: "SERIALIZABLE",
        description: `${RACE_DEFAULT_COPIES} creations of the same ${f.unique}-unique value at ${id} released together: at most one may succeed`,
        mutation: { pointer: f.pointer, in: "parallel", variant: "unique:concurrent", from: "(declared)", to: `x${RACE_DEFAULT_COPIES}` }, steps: [], judged: 0,
        race: racePlan(Array.from({ length: RACE_DEFAULT_COPIES }, () => clone(w)), [RACE_DEFAULT_COPIES], RACE_DEFAULT_ROUNDS, [], probes, true) });
    }
  }
}

/* ---------- REUSE (captured artifacts) ---------- */

function generateArtifacts(cfg: AdversaryConfig, only: Only, push: Push, skip: Skip): void {
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  /** The artifact's declared issue + first use (gates its own cases and every operation:<artifact> case presenting a value to its use). */
  const artifactBaseline = (b: Artifact): void => {
    const bi = cfg.artifacts.indexOf(b);
    const w = wireFor(cfg, byId.get(b.issued_by)!);
    w.captures = [{ name: `art${bi}`, pointer: b.pointer }];
    const u0 = b.used_by[0]!;
    const useReq = byId.get(u0.request)!;
    push({ key: "baseline", family: "BASELINE", test_class: "HAPPY", strategy_id: "ADV-BASELINE", request_id: b.id, principal: useReq.principal, expectation: "SUCCEED",
      description: `artifact '${b.id}': issued by '${b.issued_by}' and used once by '${u0.request}' as declared must succeed (gates the reuse cases)`,
      mutation: null, steps: [w, build(cfg, useReq, [{ in: u0.at.in, name: u0.at.name, value: captureMark(`art${bi}`) }], {})], judged: 1, effect: useReq.effect,
      depends_on_baseline: [], prior_required: true });
  };
  cfg.artifacts.forEach((a, ai) => {
    if (only?.request_ids && ![a.issued_by, ...a.used_by.map((u) => u.request), ...a.revoked_by].some((id) => only.request_ids!.includes(id))) return;
    const cap = `art${ai}`;
    const issuer = byId.get(a.issued_by)!;
    const issue = wireFor(cfg, issuer);
    issue.captures = [{ name: cap, pointer: a.pointer }];
    const useAt = (u: Artifact["used_by"][number], principal?: string): WireRequest =>
      build(cfg, byId.get(u.request)!, [{ in: u.at.in, name: u.at.name, value: captureMark(cap) }], principal === undefined ? {} : { principal });
    const u0 = a.used_by[0]!;
    const useReq = byId.get(u0.request)!;
    const use = useAt(u0);
    const common = { request_id: a.id, strategy_id: "ADV-REUSE", family: "REUSE" as const, test_class: "STATE_SEQUENCE" as const, effect: useReq.effect,
      expectation: "MUST_REJECT" as const, depends_on_baseline: [a.id], prior_required: true };
    artifactBaseline(a);

    if (a.single_use) push({ ...common, key: "second_use", principal: useReq.principal,
      description: `single-use artifact '${a.id}' used a second time by '${u0.request}' must be rejected`,
      mutation: note("artifact", "second_use", `${a.issued_by},${u0.request}`, `${a.issued_by},${u0.request},${u0.request}`), steps: [issue, use, clone(use)], judged: 2,
      fail_code: "ARTIFACT_REUSE_ACCEPTED" });
    else skip(a.id, "REUSE", "NOT_PERFORMED: second_use is not generated: the artifact is not declared single_use");

    for (const rid of a.revoked_by) push({ ...common, key: `after:${rid}`, principal: useReq.principal,
      description: `artifact '${a.id}' used after the declared revocation '${rid}' must be rejected`,
      mutation: note("artifact", `after:${rid}`, `${a.issued_by},${u0.request}`, `${a.issued_by},${rid},${u0.request}`), steps: [issue, wireFor(cfg, byId.get(rid)!), use], judged: 2,
      fail_code: "REVOKED_ARTIFACT_ACCEPTED" });

    // Another principal: only principals ALLOWED on the use request (a rejection of a non-allowed one proves ordinary authorization, not binding).
    const tenantOf = (p: string): string | undefined => cfg.principals[p]!.tenant;
    for (const p of sortedPrincipals(cfg)) {
      if (p === issuer.principal) continue;
      if (!allowedOf(useReq).includes(p)) { skip(a.id, "REUSE", `NOT_PERFORMED: principal:${p} is not generated: '${p}' is not allowed on '${u0.request}', so a rejection would show ordinary authorization, not that the artifact is bound to '${issuer.principal}'`); continue; }
      const cross = tenantOf(p) !== undefined && tenantOf(issuer.principal) !== undefined && tenantOf(p) !== tenantOf(issuer.principal);
      push({ ...common, key: `principal:${p}`, principal: p,
        description: `artifact '${a.id}' issued to '${issuer.principal}' used by '${p}'${cross ? " (another tenant)" : ""} must be rejected (account takeover with another user's artifact)`,
        mutation: note("artifact", `principal:${p}${cross ? ":cross_tenant" : ""}`, issuer.principal, p), steps: [issue, useAt(u0, p)], judged: 1,
        fail_code: "ARTIFACT_OTHER_PRINCIPAL_ACCEPTED", ...(useReq.protected_values.length > 0 ? { extra_protected: [...useReq.protected_values] } : {}) });
    }

    // Another operation: this artifact's value in another declared artifact's use slot. Gated on BOTH baselines: this artifact's issue
    // and use, and the target artifact's own declared issue and use, so a rejection cannot come from an unusable target operation.
    const others = cfg.artifacts.filter((b) => b.id !== a.id);
    if (others.length === 0) skip(a.id, "REUSE", "NOT_PERFORMED: operation:<artifact> needs another declared artifact whose use slot can receive this value (CDAS never invents an operation)");
    for (const b of others) {
      const u = b.used_by[0]!;
      const r = byId.get(u.request)!;
      artifactBaseline(b);
      push({ ...common, key: `operation:${b.id}`, principal: r.principal, effect: r.effect, depends_on_baseline: [a.id, b.id],
        description: `artifact '${a.id}' presented to '${u.request}' (the operation of artifact '${b.id}') must be rejected (gated on both artifacts' baselines)`,
        mutation: note("artifact", `operation:${b.id}`, u0.request, u.request), steps: [issue, useAt(u)], judged: 1, fail_code: "ARTIFACT_WRONG_OPERATION_ACCEPTED" });
    }

    if (a.ttl === undefined) skip(a.id, "REUSE", "NOT_PERFORMED: expired is not generated: no ttl {env, value, wait_ms} is declared, so expiry cannot be reached deterministically");
    else push({ ...common, key: "expired", principal: useReq.principal,
      description: `artifact '${a.id}' used after ${a.ttl.wait_ms} ms with the declared ${a.ttl.env}=${a.ttl.value} must be rejected`,
      mutation: note("artifact", "expired", `${a.ttl.env}=(default)`, `${a.ttl.env}=${a.ttl.value}; wait ${a.ttl.wait_ms} ms`),
      steps: [issue, { ...use, delay_ms: a.ttl.wait_ms }], judged: 1, env: { [a.ttl.env]: a.ttl.value }, fail_code: "EXPIRED_ARTIFACT_ACCEPTED" });
  });
}

/* ---------- HIJACK (binding, session fixation) and CSRF ---------- */

function credentialValue(cfg: AdversaryConfig, r: DeclaredRequest): string | undefined {
  const cred = cfg.principals[r.principal]!.credential;
  if (cred === undefined) return undefined;
  if (cred.in === "header") return composedHeader(cfg, r.headers, r.principal, cred.name);
  return parseCookies(composedHeader(cfg, r.headers, r.principal, "cookie")).find(([k]) => k === cred.name)?.[1];
}

/** The request with the principal's declared credential removed (the control step). */
function withoutCredential(cfg: AdversaryConfig, r: DeclaredRequest, o: WireOverride = {}): WireRequest {
  const cred = cfg.principals[r.principal]!.credential!;
  return wireFor(cfg, r, cred.in === "header" ? { ...o, headers: { ...o.headers, [cred.name]: null } } : { ...o, cookies: { ...o.cookies, [cred.name]: null } });
}

function generateHijack(cfg: AdversaryConfig, only: Only, push: Push, skip: Skip): void {
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  for (const r of cfg.requests) {
    if (only?.request_ids && !only.request_ids.includes(r.id)) continue;
    const cred = cfg.principals[r.principal]!.credential;
    if (cred === undefined || cred.bound_to.length === 0) continue;
    if (credentialValue(cfg, r) === undefined) { skip(r.id, "HIJACK", `NOT_PERFORMED: binding cases need the declared credential ${cred.in} '${cred.name}' on the request`); continue; }
    for (const p of sortedPrincipals(cfg)) {
      if (p === r.principal) continue;
      const vals = cred.bound_to.map((h) => [h, composedHeader(cfg, {}, p, h)] as const);
      const missing = vals.filter(([, v]) => v === undefined).map(([h]) => h);
      if (missing.length > 0) { skip(r.id, "HIJACK", `NOT_PERFORMED: binding:${p}: principal '${p}' declares no ${missing.join(", ")} header (CDAS never invents a binding value)`); continue; }
      const same = vals.every(([h, v]) => v === composedHeader(cfg, r.headers, r.principal, h));
      if (same) { skip(r.id, "HIJACK", `NOT_PERFORMED: binding:${p}: '${p}' declares the same binding values as '${r.principal}'`); continue; }
      const headers = Object.fromEntries(vals.map(([h, v]) => [h, v!]));
      push({ key: `binding:${p}`, family: "HIJACK", test_class: "PERMISSION", strategy_id: "ADV-HIJACK", request_id: r.id, principal: r.principal, expectation: "MUST_REJECT",
        description: `'${r.principal}''s credential presented with '${p}''s declared ${cred.bound_to.join(", ")} must be rejected (stolen credential used from another context)`,
        mutation: { pointer: null, in: "header", variant: `binding:${p}`, from: r.principal, to: p }, steps: [wireFor(cfg, r, { headers }), withoutCredential(cfg, r)],
        judged: 0, control_step: 1, accept_rule: "control", effect: r.effect, fail_code: "CREDENTIAL_BINDING_IGNORED" });
    }
  }

  cfg.session_fixation.forEach((sf, i) => {
    if (only?.request_ids && ![sf.start, sf.login, sf.check].some((id) => only.request_ids!.includes(id))) return;
    const cap = `fix${i}`;
    const start = wireFor(cfg, byId.get(sf.start)!);
    start.captures = [{ name: cap, cookie: sf.cookie }];
    const login = wireFor(cfg, byId.get(sf.login)!, { cookies: { [sf.cookie]: captureMark(cap) } });
    const checkReq = byId.get(sf.check)!;
    // Only the pre-login cookie: every other cookie is dropped; the control has no Cookie header at all.
    const check = wireFor(cfg, checkReq, { headers: { cookie: `${sf.cookie}=${captureMark(cap)}` } });
    const control = wireFor(cfg, checkReq, { headers: { cookie: null } });
    push({ key: "session_fixation", family: "HIJACK", test_class: "PERMISSION", strategy_id: "ADV-HIJACK", request_id: sf.id, principal: checkReq.principal, expectation: "MUST_REJECT",
      description: `session fixation: the '${sf.cookie}' cookie set by '${sf.start}' before the login '${sf.login}' must not authenticate '${sf.check}' after it (the session must rotate)`,
      mutation: { pointer: null, in: "cookie", variant: "session_fixation", from: "(post-login session)", to: "(pre-login session)" }, steps: [start, login, check, control],
      judged: 2, control_step: 3, accept_rule: "control", effect: checkReq.effect, depends_on_baseline: [], prior_required: true, fail_code: "SESSION_FIXATION_ACCEPTED" });
  });

  generateCsrf(cfg, only, push, skip);
}

function generateCsrf(cfg: AdversaryConfig, only: Only, push: Push, skip: Skip): void {
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  const cs = cfg.csrf;
  const principals = sortedPrincipals(cfg);
  for (const r of cfg.requests) {
    if (only?.request_ids && !only.request_ids.includes(r.id)) continue;
    const cred = cfg.principals[r.principal]!.credential;
    if (r.effect !== "write" || cred?.in !== "cookie") continue;
    if (credentialValue(cfg, r) === undefined) { skip(r.id, "HIJACK", `NOT_PERFORMED: CSRF cases need the session cookie '${cred.name}' on the request`); continue; }
    const control = withoutCredential(cfg, r);
    const common = { request_id: r.id, strategy_id: "ADV-CSRF", principal: r.principal, expectation: "MUST_REJECT" as const, effect: r.effect, accept_rule: "control" as const };
    // The token: placed (a capture marker or a literal), removed (null) or untouched (undefined).
    const tokenOverride = (v: string | null): WireOverride => {
      if (cs === undefined) return {};
      if (cs.in === "header") return { headers: { [cs.name]: v } };
      if (r.body === null) return {};
      return { body: v === null ? bodyWithout(r, cs.name) : { ...r.body, [cs.name]: v } };
    };
    const tokenPlaced = (v: string): WireRequest => wireFor(cfg, r, tokenOverride(v));

    // Foreign Origin/Referer with the declared token removed (attacker conditions); without a token declaration only Origin/Referer.
    const fo = wireFor(cfg, r, { ...tokenOverride(null), headers: { ...tokenOverride(null).headers, Origin: CSRF_FOREIGN_ORIGIN, Referer: `${CSRF_FOREIGN_ORIGIN}/` } });
    // gated by the token baseline when a token is declared (the declared request alone carries no freshly issued token)
    const tokenBaseline = cs !== undefined && !(cs.in === "body" && r.body === null);
    push({ ...common, key: "csrf:foreign_origin", family: "HIJACK", test_class: "PERMISSION", depends_on_baseline: [tokenBaseline ? `${r.id}#csrf` : r.id],
      description: `cross-site request: Origin/Referer ${CSRF_FOREIGN_ORIGIN}${cs !== undefined ? " and the declared CSRF token removed" : ""}, with '${r.principal}''s session cookie, must be rejected`,
      mutation: { pointer: null, in: "header", variant: "csrf:foreign_origin", from: "(declared)", to: CSRF_FOREIGN_ORIGIN }, steps: [fo, control], judged: 0, control_step: 1,
      fail_code: "CSRF_ACCEPTED" });
    if (cs === undefined) continue;
    if (cs.in === "body" && r.body === null) { skip(r.id, "HIJACK", `NOT_PERFORMED: the CSRF token is declared in the body, but '${r.id}' has no body`); continue; }

    const capOf = (p: string): string => `csrf${principals.indexOf(p)}`;
    const issueAs = (p: string): WireRequest => {
      const w = wireFor(cfg, byId.get(cs.issued_by)!, { principal: p });
      w.captures = [{ name: capOf(p), pointer: cs.pointer }];
      return w;
    };
    const issue = issueAs(r.principal);
    const valid = tokenPlaced(captureMark(capOf(r.principal)));
    const bl = `${r.id}#csrf`;
    push({ key: "baseline", family: "BASELINE", test_class: "HAPPY", strategy_id: "ADV-BASELINE", request_id: bl, principal: r.principal, expectation: "SUCCEED",
      description: `the CSRF token issued by '${cs.issued_by}' and sent with '${r.id}' as declared must succeed (gates the CSRF token cases)`,
      mutation: null, steps: [issue, valid], judged: 1, effect: r.effect, depends_on_baseline: [], prior_required: true });
    const tok = { ...common, family: "HIJACK" as const, test_class: "PERMISSION" as const, depends_on_baseline: [bl], prior_required: true };
    const variants: [string, string | null, string][] = [["removed", null, "removed"], ["empty", "", "empty"], ["foreign_token", CSRF_FOREIGN_TOKEN, "a fixed foreign value"]];
    for (const [v, value, what] of variants)
      push({ ...tok, key: `csrf:${v}`, description: `'${r.id}' with '${r.principal}''s session cookie and the CSRF token ${what} must be rejected`,
        mutation: { pointer: null, in: cs.in, variant: `csrf:${v}`, from: "(issued token)", to: value === null ? "(absent)" : JSON.stringify(value) },
        steps: [issue, wireFor(cfg, r, tokenOverride(value)), control], judged: 1, control_step: 2, fail_code: "CSRF_TOKEN_NOT_ENFORCED" });

    // Another principal's valid token with this session (token not bound to the session).
    for (const p of principals) {
      if (p === r.principal) continue;
      const pc = cfg.principals[p]!.credential;
      if (pc?.in !== "cookie") { skip(r.id, "HIJACK", `NOT_PERFORMED: csrf:binding:${p}: '${p}' has no declared cookie session to obtain a token with`); continue; }
      if (!allowedOf(r).includes(p)) { skip(r.id, "HIJACK", `NOT_PERFORMED: csrf:binding:${p}: '${p}' is not allowed on '${r.id}', so its token cannot be shown to work in its own session`); continue; }
      // Positive control: P's token works with P's own session. Without it a rejection may mean an unusable token, not session binding.
      const blP = `${r.id}#csrf@${p}`;
      push({ key: "baseline", family: "BASELINE", test_class: "HAPPY", strategy_id: "ADV-BASELINE", request_id: blP, principal: p, expectation: "SUCCEED",
        description: `the CSRF token issued by '${cs.issued_by}' to '${p}' and sent with '${r.id}' in '${p}''s own session must succeed (gates csrf:binding:${p})`,
        mutation: null, steps: [issueAs(p), wireFor(cfg, r, { ...tokenOverride(captureMark(capOf(p))), principal: p })], judged: 1, effect: r.effect,
        depends_on_baseline: [], prior_required: true });
      push({ ...tok, key: `csrf:binding:${p}`, depends_on_baseline: [bl, blP],
        description: `'${p}''s valid CSRF token with '${r.principal}''s session cookie must be rejected (token not bound to the session; gated on the token working in '${p}''s own session)`,
        mutation: { pointer: null, in: cs.in, variant: `csrf:binding:${p}`, from: r.principal, to: p },
        steps: [issueAs(p), tokenPlaced(captureMark(capOf(p))), control], judged: 1, control_step: 2, fail_code: "CSRF_TOKEN_NOT_BOUND" });
    }

    const re = { ...common, strategy_id: "ADV-CSRF-REPLAY", family: "REUSE" as const, test_class: "STATE_SEQUENCE" as const, depends_on_baseline: [bl], prior_required: true };
    for (const rid of cs.rotated_by)
      push({ ...re, key: `csrf:after:${rid}`, description: `the CSRF token issued before '${rid}' (logout/rotation) replayed afterwards must be rejected`,
        mutation: note("sequence", `csrf:after:${rid}`, `${cs.issued_by},${r.id}`, `${cs.issued_by},${rid},${r.id}`),
        steps: [issue, wireFor(cfg, byId.get(rid)!, { principal: r.principal }), valid, control], judged: 2, control_step: 3, fail_code: "CSRF_TOKEN_REPLAY_ACCEPTED" });
    if (cs.single_use)
      push({ ...re, key: "csrf:second_use", description: "the single-use CSRF token used a second time must be rejected",
        mutation: note("sequence", "csrf:second_use", `${cs.issued_by},${r.id}`, `${cs.issued_by},${r.id},${r.id}`),
        steps: [issue, valid, clone(valid), control], judged: 2, control_step: 3, fail_code: "CSRF_TOKEN_REPLAY_ACCEPTED" });
  }
}

export function generateWorkflow(cfg: AdversaryConfig, only: Only, push: (c: PushInput) => void, skipped: SkippedMutation[]): void {
  const skip: Skip = (request_id, family, reason, pointer = null) => { skipped.push({ request_id, pointer, family, reason }); };
  generateSequences(cfg, only, push, skip);
  generateRaces(cfg, only, push, skip);
  generateCollisions(cfg, only, push, skip);
  generateArtifacts(cfg, only, push, skip);
  generateHijack(cfg, only, push, skip);
}
