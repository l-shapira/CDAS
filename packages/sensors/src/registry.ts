import { DEFAULT_LIMITS, enforceLimit, hashJson, type Limits } from "@cdas/core";
import type { ProcessResult } from "./runner.js";
import {
  InProcessSensorManifestSchema, SensorManifestSchema,
  type AnySensorManifest, type InProcessSensorManifest, type Observation, type SensorManifest,
} from "./schemas.js";

export interface InterpretInput {
  root: string;
  targets: readonly string[];
  /** Root-relative paths of every file in the bound subject. */
  boundFiles: ReadonlySet<string>;
  /** Real path of the resolved tool package (files the tool ships with are not scope violations). */
  toolRealDir: string;
  /** The timeout actually applied (for reason text). */
  timeoutMs: number;
  failOn: SensorManifest["fail_on"];
}

/**
 * What an adapter extracted from one process run.
 * `trust`: the output cannot be relied on (timeout, crash, malformed, inconsistent exit code, scope breach).
 * `coverage`: the output is sound but some targets were not analyzed.
 */
export interface Interpretation {
  trust: string[];
  coverage: string[];
  observations: Observation[];
}

export interface SensorAdapter {
  readonly sensor_id: string;
  /** Whether targets may be split across several runs (argv length limits). */
  readonly batchable: boolean;
  /** Every policy-relevant option is explicit here, so it is recorded in the invocation argv. */
  args(m: SensorManifest, config: string, targets: readonly string[]): string[];
  interpret(exec: ProcessResult, input: InterpretInput): Interpretation;
}

/** A bound file read for an in-process analyzer: the bytes are hashed and must match the bound subject. */
export type BoundRead = { ok: true; text: string; sha256: string } | { ok: false; reason: string };

export interface InProcessAnalyzerInput {
  /** Bound files matching the manifest's applies_to (sorted); the analyzer selects its units from these. */
  candidates: readonly string[];
  subject_hash: string;
  /** Hash of the whole binding (bindingHash), for analyzers that record what they were bound to. */
  binding_hash: string;
  /** Reads a bound file; content that differs from the bound subject is refused, never analyzed. */
  read(path: string): BoundRead;
  /** Cancellation: an analyzer stops between units once aborted. */
  signal: AbortSignal;
  limits: Limits;
}

export type InProcessAnalysis =
  | { kind: "NOT_APPLICABLE"; reasons: string[] }
  /** The analyzer could not run at all (e.g. a pinned component failed to load). */
  | { kind: "NOT_PERFORMED"; reasons: string[]; identity: Record<string, string> }
  | {
      kind: "ANALYZED";
      targets: string[];
      identity: Record<string, string>;
      /** The output cannot be relied on (INCONCLUSIVE). */
      trust: string[];
      /** Sound output, but some units or properties were not analyzed (INCONCLUSIVE). */
      coverage: string[];
      observations: Observation[];
    };

/**
 * A CDAS-owned analyzer run inside CDAS (pyinstalls.txt §1). Instances come only from CDAS code; a manifest can only
 * name one by `execution.analyzer`, so untrusted configuration cannot inject a function.
 */
export interface InProcessAnalyzer {
  readonly analyzer_id: string;
  readonly version: string;
  /** Units the analyzer would analyze, from paths and file heads only (used for applicability). */
  select(candidates: readonly string[], readHead: (path: string) => string | null): string[];
  analyze(input: InProcessAnalyzerInput): Promise<InProcessAnalysis>;
}

export class SensorRegistryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SensorRegistryError";
  }
}

export type RegistryPair = { manifest: unknown; adapter: SensorAdapter } | { manifest: unknown; analyzer: InProcessAnalyzer };
type Entry =
  | { kind: "PROCESS"; manifest: SensorManifest; adapter: SensorAdapter }
  | { kind: "IN_PROCESS"; manifest: InProcessSensorManifest; analyzer: InProcessAnalyzer };

/** Fixed set of validated manifests, each paired with exactly one adapter or analyzer. Unknown ids are errors, never skipped. */
export class SensorRegistry {
  private readonly entries = new Map<string, Entry>();

  constructor(pairs: readonly RegistryPair[], readonly limits: Limits = DEFAULT_LIMITS) {
    for (const p of pairs) {
      let entry: Entry;
      if ("adapter" in p) {
        const parsed = SensorManifestSchema.safeParse(p.manifest);
        if (!parsed.success) throw new SensorRegistryError(`invalid sensor manifest: ${parsed.error.message}`);
        const m = parsed.data;
        if (m.sensor_id !== p.adapter.sensor_id)
          throw new SensorRegistryError(`manifest ${m.sensor_id} paired with adapter ${p.adapter.sensor_id}`);
        enforceLimit(limits, "maxEvidenceFileBytes", m.max_output_bytes, `sensor ${m.sensor_id} max_output_bytes`);
        entry = { kind: "PROCESS", manifest: m, adapter: p.adapter };
      } else {
        const parsed = InProcessSensorManifestSchema.safeParse(p.manifest);
        if (!parsed.success) throw new SensorRegistryError(`invalid in-process sensor manifest: ${parsed.error.message}`);
        const m = parsed.data;
        if (m.execution.analyzer !== p.analyzer.analyzer_id)
          throw new SensorRegistryError(`manifest ${m.sensor_id} names analyzer ${m.execution.analyzer} but is paired with analyzer ${p.analyzer.analyzer_id}`);
        entry = { kind: "IN_PROCESS", manifest: m, analyzer: p.analyzer };
      }
      const m = entry.manifest;
      if (this.entries.has(m.sensor_id)) throw new SensorRegistryError(`duplicate sensor id ${m.sensor_id}`);
      enforceLimit(limits, "maxScopePatterns", m.applies_to.include.length + m.applies_to.exclude.length, `sensor ${m.sensor_id} applies_to`);
      this.entries.set(m.sensor_id, entry);
    }
  }

  ids(): string[] {
    return [...this.entries.keys()].sort();
  }

  kind(id: string): Entry["kind"] {
    return this.entry(id).kind;
  }

  /** The manifest of a process sensor. An in-process sensor has no tool or configuration: asking for one is an error. */
  manifest(id: string): SensorManifest {
    const e = this.entry(id);
    if (e.kind !== "PROCESS") throw new SensorRegistryError(`sensor ${id} is ${e.kind}; it has no process manifest`);
    return e.manifest;
  }

  /** Fields common to every sensor kind (id, version, rule ids, applies_to, modes, required, fail_on). */
  describe(id: string): AnySensorManifest {
    return this.entry(id).manifest;
  }

  inProcess(id: string): { manifest: InProcessSensorManifest; analyzer: InProcessAnalyzer } {
    const e = this.entry(id);
    if (e.kind !== "IN_PROCESS") throw new SensorRegistryError(`sensor ${id} is ${e.kind}, not IN_PROCESS`);
    return { manifest: e.manifest, analyzer: e.analyzer };
  }

  adapter(id: string): SensorAdapter {
    const e = this.entry(id);
    if (e.kind !== "PROCESS") throw new SensorRegistryError(`sensor ${id} is ${e.kind}; it has no process adapter`);
    return e.adapter;
  }

  manifestHash(id: string): string {
    return hashJson(this.describe(id));
  }

  /** Bind into `components.rule_set` so a manifest change invalidates evidence. */
  hash(): string {
    return hashJson(this.ids().map((id) => this.describe(id)));
  }

  private entry(id: string) {
    const e = this.entries.get(id);
    if (e === undefined) throw new SensorRegistryError(`unknown sensor id ${id}`);
    return e;
  }
}
