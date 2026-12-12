import { describe, expect, it } from "vitest";
import { hashJson } from "@cdas/core";
import { runDataflow } from "../src/index.js";
import { decl, envelope, file } from "./decl.js";
import { repoOf6 } from "./fixtures.js";

/**
 * Stage 9c regression guard: the request tracer was extracted from analyzeDataflow into a shared factory
 * (makeRequestTracer). The full cdas.dataflow.v1 artifact was first verified byte-identical against hashes recorded from
 * the unmodified Stage 6 code. The pinned values are the artifact BODY (everything but `binding`) and the subject hash:
 * `binding.binding_hash` carries the rule-set component, which includes the SHA-256 of the C# helper DLL, and that DLL
 * is not byte-reproducible across rebuilds (verified: two builds of the same helper source give different binding
 * hashes and identical bodies).
 */
const declsFor = (path: string, symbols: string[]): string => file(...symbols.map((s) => decl({
  declaration_id: `ENV-${s.replace(/[^A-Za-z]/g, "").toUpperCase()}`,
  selector: { kind: "symbol", path, symbol: s },
  type_mappings: {},
  envelope: envelope({ envelope_id: `ENVV-${s.replace(/[^A-Za-z]/g, "").toUpperCase()}`, applies_to: [{ field: s, sink: null }] }),
})));

const CASES: Record<string, () => string> = {
  "node-flow": () => repoOf6("node-flow"),
  "node-flow+envelopes": () => repoOf6("node-flow", { ".cdas/envelopes.json": declsFor("src/pay.ts", [
    "payOk/amount", "payMissing/amount", "payFallsThrough/amount", "payUpperOnly/amount", "payLoose/amount", "payApproved/amount",
    "payViaGuardFunction/amount", "payFromDb/price", "payWrapped/total", "payWrappedMissing/total", "chargeIt(cents)",
  ]) }),
  "node-flow-edge+envelopes": () => repoOf6("node-flow-edge", { ".cdas/envelopes.json": declsFor("src/edge.ts", [
    "enclosing/amount", "elseBranch/amount", "mutated/amount", "scaled/amount", "validated/amount", "header/safe", "imported/amount",
    "asserted/amount", "destructured/amount", "several/base",
  ]) }),
  "node-message": () => repoOf6("node-message"),
};

const GOLDEN: Record<string, { body: string; subject: string }> = {
  "node-flow": { body: "f89773a7225960906f9da6d9852ed9bb1da3097da1fad0163af8a84372b275a8", subject: "9f253c8fe63c3debb508d2c08d3ae388f9863ca95633cca85e05b55e1b2d025b" },
  "node-flow+envelopes": { body: "f42519511e784015ea5aa1f54484a46dbf3d842ac474b5978dd919e443c67469", subject: "931a03a8f8abab8658512adb64c0377ae330e27716b60127fdd3bf073c894a6a" },
  "node-flow-edge+envelopes": { body: "99fa9ef9cfd471e2f42dc19da96add7df7e10679cda5d366a02c01ee6b78020b", subject: "866bc23923c78bcb592ed366095500363d4f6b8dcf47e6b6061f536ada600814" },
  "node-message": { body: "0be61e9cf8b53923da766761449dc5e0024b1093bb54002ea90ce4f80cc077f9", subject: "d3a46cf6400cd89f381c3306be04dbac954f85a5e7eb720b9989bb3b59966d06" },
};

describe("Stage 9c dataflow regression (tracer extraction leaves the Stage 6 artifact unchanged)", () => {
  for (const [name, make] of Object.entries(CASES)) {
    it(name, () => {
      const df = runDataflow(make()).dataflow;
      expect({ body: hashJson({ ...df, binding: null }), subject: df.binding.subject_hash }).toEqual(GOLDEN[name]);
    }, 60000);
  }
});
