import { sha256Hex } from "@cdas/core";
import { encodeFields, encodedLength, intRange, isIntField, type AdversaryConfig, type BinaryField, type BinaryFormat, type DeclaredRequest, type IntField } from "./config.js";
import { getAt, withValue, wireFor, type Expectation, type MutationNote, type PushInput, type SkippedMutation, type WireRequest } from "./mutate.js";
import { BUFFER_HUGE, BUFFER_RESIZE_CAP, BUFFER_SENTINEL_MEMBER, type MutationFamily, type TestClass } from "./vocab.js";

/**
 * Stage 9c BUFFER generation (doc "buffer / memory boundary"). Every case comes from a declared layout (binary_formats, authoritative
 * for the request's body; CDAS never infers one) or a declared JSON length member (json_lengths). Decisions B5a-B5c (2026-10-13):
 * malformed input MUST_REJECT (accepted: FAIL BUFFER_MALFORMED_ACCEPTED); consistent lengths 0/1 MAY_ACCEPT, max-1/max SUCCEED, above
 * max per over_limit; every case runs between a prime step that plants a CDAS sentinel and the unmodified declared request as control
 * (the sentinel in the judged response only: OOB_DISCLOSURE). The judged step re-checks readiness (lost liveness on independent evidence is FAIL; an unanswered re-check alone is INCONCLUSIVE).
 */

type Only = { request_ids?: readonly string[] | undefined; families?: readonly (MutationFamily | "BASELINE")[] | undefined } | undefined;
type Push = (c: PushInput) => void;

/** The ASCII sentinel a case's prime step plants (16 characters, unique per case). */
export const bufferSentinel = (caseId: string): string => `DASOOB${sha256Hex(caseId).slice(0, 10).toUpperCase()}`;
const SENTINEL_BYTES = 16;

const MALFORMED = "BUFFER_MALFORMED_ACCEPTED";
const LIMIT = "BUFFER_LIMIT_NOT_ENFORCED";

function flat(fs: readonly BinaryField[]): BinaryField[] {
  return fs.flatMap((f) => (f.kind === "struct" ? [f, ...flat(f.fields)] : [f]));
}
/** Copy of the layout with `fn` applied to every field (field names are unique within a layout). */
function mapFields(fs: readonly BinaryField[], fn: (f: BinaryField) => BinaryField): BinaryField[] {
  return fs.map((f) => {
    const g = fn(f);
    return g.kind === "struct" ? { ...g, fields: mapFields(g.fields, fn) } : g;
  });
}
const setInt = (fs: readonly BinaryField[], name: string, v: bigint): BinaryField[] =>
  mapFields(fs, (f) => (f.name === name && isIntField(f) ? { ...f, value: v.toString() } : f));
const setBytes = (fs: readonly BinaryField[], name: string, b: Buffer): BinaryField[] =>
  mapFields(fs, (f) => (f.name === name && f.kind === "bytes" ? { ...f, value_hex: b.toString("hex") } : f));
/** `n` bytes repeating `pattern` (an empty pattern repeats "A"). */
function fill(pattern: Buffer, n: number): Buffer {
  const p = pattern.length > 0 ? pattern : Buffer.from("A");
  const b = Buffer.alloc(n);
  for (let i = 0; i < n; i++) b[i] = p[i % p.length]!;
  return b;
}
/**
 * Every length field set to the encoded length of its target (enclosing structs included). null: a length does not fit its field, or
 * a length field other than `except` would exceed its declared max (the case would test two things at once).
 */
function fixLengths(fs: readonly BinaryField[], except: string | null): BinaryField[] | null {
  const all = flat(fs);
  const want = new Map<string, bigint>();
  for (const f of all) if (!isIntField(f) && f.length_from !== undefined) want.set(f.length_from, BigInt(encodedLength(f)));
  for (const f of all) {
    if (!isIntField(f) || !want.has(f.name)) continue;
    const v = want.get(f.name)!;
    if (v > intRange(f.kind, f.width).max) return null;
    if (f.name !== except && f.max !== undefined && v > BigInt(f.max)) return null;
  }
  return mapFields(fs, (f) => (isIntField(f) && want.has(f.name) ? { ...f, value: want.get(f.name)!.toString() } : f));
}

/** Byte offset just after the field `name` in the encoded layout (structs inline). */
function offsetAfter(fs: readonly BinaryField[], name: string): number {
  let off = 0;
  const walk = (xs: readonly BinaryField[]): boolean => {
    for (const f of xs) {
      if (f.kind === "struct") { if (f.name === name) { off += encodedLength(f); return true; } if (walk(f.fields)) return true; continue; }
      off += encodedLength(f);
      if (f.name === name) return true;
    }
    return false;
  };
  walk(fs);
  return off;
}

/** The prime layout: the sentinel in a bytes field of >= 16 bytes, else in a length-carrying bytes field resized to 16 (lengths kept consistent). */
function primeLayout(fmt: BinaryFormat, sentinel: string): BinaryField[] | null {
  const all = flat(fmt.fields);
  const token = Buffer.from(sentinel, "ascii");
  for (const f of all) if (f.kind === "bytes" && f.value_hex.length / 2 >= SENTINEL_BYTES) return setBytes(fmt.fields, f.name, fill(token, f.value_hex.length / 2));
  for (const f of all) if (f.kind === "bytes" && f.length_from !== undefined) {
    const fixed = fixLengths(setBytes(fmt.fields, f.name, fill(token, SENTINEL_BYTES)), null);
    if (fixed !== null) return fixed;
  }
  return null;
}

interface CaseSpec { key: string; test_class: TestClass; expectation: Expectation; fail_code?: string; description: string; note: MutationNote }

export function generateBuffer(cfg: AdversaryConfig, only: Only, push: Push, skipped: SkippedMutation[]): void {
  const skip = (request_id: string, reason: string): void => { skipped.push({ request_id, pointer: null, family: "BUFFER", reason }); };
  if (cfg.binary_formats.length === 0 && cfg.json_lengths.length === 0) {
    skip("buffer", "NOT_PERFORMED: no binary_formats or json_lengths are declared; no buffer/length boundary case can be built (CDAS never infers a layout from samples)");
    return;
  }
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  const wanted = (id: string): boolean => !only?.request_ids || only.request_ids.includes(id);

  /** One case: [prime, judged, control] when a sentinel can be planted, else the judged step alone. */
  const emit = (r: DeclaredRequest, strategy_id: string, spec: CaseSpec, judged: (o: { liveness: true }) => WireRequest, prime: ((sentinel: string) => WireRequest) | null): void => {
    const sentinel = bufferSentinel(`BUFFER:${r.id}:${spec.key}`);
    const j = judged({ liveness: true });
    const base = { family: "BUFFER" as const, request_id: r.id, principal: r.principal, effect: r.effect, key: spec.key, strategy_id, test_class: spec.test_class,
      expectation: spec.expectation, description: spec.description, mutation: spec.note, ...(spec.fail_code !== undefined ? { fail_code: spec.fail_code } : {}) };
    if (prime === null) push({ ...base, steps: [j] });
    else push({ ...base, steps: [prime(sentinel), j, wireFor(cfg, r)], judged: 1, oob: { sentinel, prime: 0, control: 2 } });
  };
  const overLimit = (fmtOver: "reject" | "accept_bounded"): Pick<CaseSpec, "expectation" | "fail_code"> =>
    (fmtOver === "reject" ? { expectation: "MUST_REJECT", fail_code: LIMIT } : { expectation: "MAY_ACCEPT" });

  /* ---------- binary layouts ---------- */
  for (const fmt of cfg.binary_formats) {
    const r = byId.get(fmt.request)!;
    if (!wanted(r.id)) continue;
    const all = flat(fmt.fields);
    const declared = encodeFields(fmt.fields);
    const targetOf = new Map<string, BinaryField>();
    for (const f of all) if (!isIntField(f) && f.length_from !== undefined) targetOf.set(f.length_from, f);
    const hasPrime = primeLayout(fmt, bufferSentinel("probe")) !== null;
    if (!hasPrime) skip(r.id, `NOT_PERFORMED: OOB_DISCLOSURE for binary format '${fmt.id}': no bytes field of at least ${SENTINEL_BYTES} bytes, and none with a length field that can carry ${SENTINEL_BYTES}, to plant the sentinel in`);
    const prime = hasPrime ? (s: string): WireRequest => wireFor(cfg, r, { raw: { b64: encodeFields(primeLayout(fmt, s)!).toString("base64") }, content_type: fmt.content_type }) : null;
    const seen = new Set<string>([declared.toString("hex")]);
    const add = (spec: CaseSpec, body: Buffer): void => {
      const hex = body.toString("hex");
      if (seen.has(hex)) return;
      seen.add(hex);
      emit(r, "ADV-BUFFER-BINARY", { ...spec, key: `buffer:${fmt.id}:${spec.key}` },
        (o) => wireFor(cfg, r, { raw: { b64: body.toString("base64") }, content_type: fmt.content_type, ...o }), prime);
    };
    const note = (field: string, variant: string, from: string, to: string): MutationNote => ({ pointer: null, in: "body", variant: `${field}:${variant}`, from, to });

    for (const f of all) {
      if (!isIntField(f)) continue;
      const rg = intRange(f.kind, f.width);
      const type = `${f.kind}${f.width * 8}`;
      const cur = BigInt(f.value);
      const max = f.max === undefined ? null : BigInt(f.max);
      const target = targetOf.get(f.name);
      const fits = (v: bigint): boolean => v >= rg.min && v <= rg.max;
      if (target !== undefined) {
        // a length field: consistent values (payload resized to match), then values that disagree with the bytes present
        const actual = BigInt(encodedLength(target));
        if (target.kind !== "bytes") skip(r.id, `NOT_PERFORMED: binary format '${fmt.id}' length field '${f.name}': consistent length values need a bytes target ('${target.name}' is a struct); only mismatched lengths are generated`);
        else {
          const vals: [bigint, string][] = [[0n, "len_0"], [1n, "len_1"]];
          if (max !== null) vals.push([max - 1n, "len_max_minus_1"], [max, "len_max"], [max + 1n, "len_max_plus_1"]);
          else skip(r.id, `NOT_PERFORMED: binary format '${fmt.id}' length field '${f.name}' declares no max: max-1/max/max+1 length cases need it`);
          const done = new Set<bigint>();
          for (const [v, variant] of vals) {
            if (v < 0n || !fits(v) || v === cur || done.has(v)) continue;
            done.add(v);
            if (Number(v) + declared.length > BUFFER_RESIZE_CAP) { skip(r.id, `NOT_PERFORMED: binary format '${fmt.id}' ${f.name}=${v}: the resized body would exceed ${BUFFER_RESIZE_CAP} bytes`); continue; }
            const fixed = fixLengths(setBytes(fmt.fields, target.name, fill(Buffer.from(target.value_hex, "hex"), Number(v))), f.name);
            if (fixed === null) { skip(r.id, `NOT_PERFORMED: binary format '${fmt.id}' ${f.name}=${v}: an enclosing length field would not fit or would exceed its declared max`); continue; }
            const ex: Pick<CaseSpec, "expectation" | "fail_code"> = max !== null && v > max ? overLimit(fmt.over_limit)
              : v <= 1n ? { expectation: "MAY_ACCEPT" } : { expectation: "SUCCEED" };
            add({ key: `${f.name}:${variant}`, test_class: max !== null && v > max ? "RESOURCE_LIMIT" : "BOUNDARY", ...ex,
              description: `length field '${f.name}' (${type}) = ${v} with '${target.name}' resized to ${v} bytes (consistent)${max !== null ? `; declared max ${max}` : ""}${max !== null && v > max ? ` (over_limit ${fmt.over_limit})` : ""}`,
              note: note(f.name, variant, cur.toString(), `${v} (payload resized)`) }, encodeFields(fixed));
          }
        }
        // the bytes after this length field up to the end of the body: a length one past it points after the end
        const rest = BigInt(declared.length - offsetAfter(fmt.fields, f.name));
        const mism: [bigint, string, string][] = [
          [actual + 1n, "len_actual_plus_1", "one byte more than present (insufficient bytes)"],
          [rest + 1n, "len_past_end", `one byte past the end of the body (${rest} bytes follow the length field)`],
          [actual - 1n, "len_actual_minus_1", "one byte less than present (parent/child mismatch)"],
          [BigInt(BUFFER_HUGE) <= rg.max ? BigInt(BUFFER_HUGE) : rg.max, "len_huge", "a very large length not backed by bytes"],
          [rg.max, "len_width_max", `the ${type} maximum (width overflow)`],
        ];
        if (f.kind === "int") mism.push([-1n, "len_negative", "a negative length"], [rg.min, "len_width_min", `the ${type} minimum (width underflow)`]);
        const done = new Set<bigint>();
        for (const [v, variant, why] of mism) {
          if (!fits(v) || v === actual || done.has(v)) continue;
          done.add(v);
          add({ key: `${f.name}:${variant}`, test_class: "NEGATIVE", expectation: "MUST_REJECT", fail_code: MALFORMED,
            description: `length field '${f.name}' (${type}) = ${v} while '${target.name}' has ${actual} bytes: ${why}`,
            note: note(f.name, variant, actual.toString(), v.toString()) }, encodeFields(setInt(fmt.fields, f.name, v)));
        }
        continue;
      }
      // a value field: declared max boundaries, then the width extremes
      const vals: [bigint, string][] = [];
      if (max !== null) vals.push([0n, "zero"], [1n, "one"], [max - 1n, "max_minus_1"], [max, "max"], [max + 1n, "max_plus_1"]);
      if (BigInt(BUFFER_HUGE) <= rg.max) vals.push([BigInt(BUFFER_HUGE), "huge"]);
      vals.push([rg.max, "width_max"]);
      if (f.kind === "int") vals.push([-1n, "negative"], [rg.min, "width_min"]);
      else vals.push([0n, "width_min"]);
      const done = new Set<bigint>();
      for (const [v, variant] of vals) {
        if (!fits(v) || v === cur || done.has(v)) continue;
        done.add(v);
        const over = max !== null && v > max;
        const ex: Pick<CaseSpec, "expectation" | "fail_code"> = over ? overLimit(fmt.over_limit)
          : max !== null && (v === max || v === max - 1n) && v > 1n ? { expectation: "SUCCEED" } : { expectation: "MAY_ACCEPT" };
        add({ key: `${f.name}:${variant}`, test_class: over ? "RESOURCE_LIMIT" : "BOUNDARY", ...ex,
          description: `field '${f.name}' (${type}) = ${v}${max !== null ? `; declared max ${max}${over ? ` (over_limit ${fmt.over_limit})` : ""}` : " (no max declared: acceptance allowed, a crash or 5xx is not)"}`,
          note: note(f.name, variant, cur.toString(), v.toString()) }, encodeFields(setInt(fmt.fields, f.name, v)));
      }
    }

    // structure: empty body, truncated header (inside the leading integer fields), truncated payload, combined length mismatches
    let header = 0;
    for (const f of fmt.fields) { if (!isIntField(f)) break; header += f.width; }
    const malformed = (key: string, why: string, body: Buffer): void => add({ key, test_class: "NEGATIVE", expectation: "MUST_REJECT", fail_code: MALFORMED,
      description: `${why} (${body.length} of ${declared.length} declared bytes)`, note: note("body", key, `${declared.length} bytes`, `${body.length} bytes`) }, body);
    if (declared.length > 0) malformed("empty", "an empty body", Buffer.alloc(0));
    if (header >= 2) malformed("truncated_header", "the body cut inside the leading integer fields (truncated header)", declared.subarray(0, header - 1));
    if (declared.length >= 2) malformed("truncated_payload", "the body without its last byte (truncated payload)", declared.subarray(0, declared.length - 1));
    const sources = [...targetOf.keys()];
    if (sources.length >= 2) {
      let fs: BinaryField[] = fmt.fields;
      let ok = true;
      for (const s of sources) {
        const src = all.find((x) => x.name === s) as IntField;
        const v = BigInt(encodedLength(targetOf.get(s)!)) + 1n;
        if (v > intRange(src.kind, src.width).max) { ok = false; break; }
        fs = setInt(fs, s, v);
      }
      if (ok) add({ key: "lengths_all_plus_1", test_class: "NEGATIVE", expectation: "MUST_REJECT", fail_code: MALFORMED,
        description: `every length field (${sources.join(", ")}) one more than its target's bytes (cross-field mismatch)`, note: note(sources.join("+"), "all_plus_1", "consistent", "+1 each") }, encodeFields(fs));
    }
  }

  /* ---------- JSON length members ---------- */
  for (const jl of cfg.json_lengths) {
    const r = byId.get(jl.request)!;
    if (!wanted(r.id)) continue;
    const body = r.body!;
    const arr = getAt(body, jl.of_pointer).value as unknown[];
    const n = arr.length;
    const tag = jl.count_pointer.slice(1).replace(/\//g, ".");
    const prime = (s: string): WireRequest => wireFor(cfg, r, { body: withValue(body, `/${BUFFER_SENTINEL_MEMBER}`, s)! });
    const note = (variant: string, from: string, to: string): MutationNote => ({ pointer: jl.count_pointer, in: "body", variant, from, to });
    const add = (spec: CaseSpec, b: Record<string, unknown>): void => emit(r, "ADV-BUFFER-JSON", { ...spec, key: `buffer:json:${tag}:${spec.key}` }, (o) => wireFor(cfg, r, { body: b, ...o }), prime);
    skip(r.id, `NOT_APPLICABLE: json_lengths '${jl.count_pointer}': empty and oversized strings are generated by the BOUNDS family for declared string fields, not here`);
    const done = new Set<number>([n]);
    for (const [v, variant] of [[0, "count_0"], [1, "count_1"], [jl.max - 1, "count_max_minus_1"], [jl.max, "count_max"], [jl.max + 1, "count_max_plus_1"]] as [number, string][]) {
      if (v < 0 || done.has(v)) continue;
      done.add(v);
      if (v > 0 && n === 0) { skip(r.id, `NOT_PERFORMED: json_lengths '${jl.count_pointer}' = ${v}: the declared array '${jl.of_pointer}' is empty, so there is no element to repeat`); continue; }
      const items = Array.from({ length: v }, (_x, i) => arr[i % n]);
      const b = withValue(withValue(body, jl.of_pointer, items)!, jl.count_pointer, v)!;
      if (Buffer.byteLength(JSON.stringify(b)) > BUFFER_RESIZE_CAP) { skip(r.id, `NOT_PERFORMED: json_lengths '${jl.count_pointer}' = ${v}: the resized body would exceed ${BUFFER_RESIZE_CAP} bytes`); continue; }
      const ex: Pick<CaseSpec, "expectation" | "fail_code"> = v > jl.max ? { expectation: "MUST_REJECT", fail_code: LIMIT } : v <= 1 ? { expectation: "MAY_ACCEPT" } : { expectation: "SUCCEED" };
      add({ key: variant, test_class: v > jl.max ? "RESOURCE_LIMIT" : "BOUNDARY", ...ex,
        description: `'${jl.count_pointer}' = ${v} with '${jl.of_pointer}' resized to ${v} element(s) (consistent); declared max ${jl.max}`, note: note(variant, String(n), `${v} (array resized)`) }, b);
    }
    const mism = new Set<number>([n]);
    for (const [v, variant, why] of [[n + 1, "count_actual_plus_1", "one more than the array holds"], [n - 1, "count_actual_minus_1", "one less than the array holds"],
      [BUFFER_HUGE, "count_huge", "a very large count"], [-1, "count_negative", "a negative count"]] as [number, string, string][]) {
      if (v < -1 || mism.has(v) || (variant === "count_actual_minus_1" && v < 0)) continue;
      mism.add(v);
      add({ key: variant, test_class: "NEGATIVE", expectation: "MUST_REJECT", fail_code: MALFORMED,
        description: `'${jl.count_pointer}' = ${v} while '${jl.of_pointer}' has ${n} element(s): ${why}`, note: note(variant, String(n), String(v)) }, withValue(body, jl.count_pointer, v)!);
    }
  }
}
