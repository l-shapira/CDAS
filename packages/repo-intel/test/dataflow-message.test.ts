import { describe, expect, it } from "vitest";
import { buildAttackGraph, runDataflow } from "../src/index.js";
import { repoOf6 } from "./fixtures.js";

describe("Stage 6: message-consumer (MESSAGE) origins (fixture node-message)", () => {
  const r = runDataflow(repoOf6("node-message"));
  const df = r.dataflow;
  const consumers = r.capture.node.consumers;
  const byQueue = (q: string) => consumers.find((c) => c.source === q)!;
  const originsOf = (q: string) => df.flows.flatMap((f) => f.origins.map((o) => ({ f, o }))).filter((x) => x.o.consumer_ids.includes(byQueue(q).consumer_id));

  it("discovers both consumers", () => {
    expect(consumers.map((c) => c.source).sort()).toEqual(["charges", "settlements"]);
  });

  it("traces a message value to the charge sink as a MESSAGE origin with consumer identity and source location", () => {
    const [x] = originsOf("charges");
    expect(x).toBeDefined();
    expect(x!.o).toMatchObject({ kind: "MESSAGE", channel: "message", property: "data.amount", endpoint_ids: [], consumer_ids: [byQueue("charges").consumer_id] });
    expect(x!.o.reachability).toBe("RESOLVED_FROM_ENTRY");
    expect(x!.o.steps[0]).toMatchObject({ role: "source" });
    expect(x!.o.steps[0]!.location).toMatchObject({ path: "src/worker.ts", line: 8 });
    expect(x!.f.sink.callee).toMatch(/charges\.create/);
    expect(x!.o.steps.at(-2)!.role).toBe("sink");
    expect(x!.o.transposition).toBeNull();
  });

  it("an unguarded message value is a guard finding (no declared envelope is reported, never a pass)", () => {
    const [x] = originsOf("charges");
    expect(x!.o.guard).not.toBeNull();
    expect(["MISSING", "NO_ENVELOPE"]).toContain(x!.o.guard!.verdict);
    expect(df.rules.some((q) => (q.status as string) === "PASS")).toBe(false);
  });

  it("reports an identifier-like message property feeding an amount field as an INCONCLUSIVE name-based observation", () => {
    const [x] = originsOf("settlements");
    expect(x!.o).toMatchObject({ kind: "MESSAGE", property: "data.accountId" });
    expect(x!.o.transposition).toMatchObject({ source_property: "data.accountId", basis: "NAME_BASED_STATIC" });
    const t = df.rules.filter((q) => q.rule_id === "CDAS-FLOW-FIELD-TRANSPOSITION");
    expect(t.length).toBe(1);
    expect(t[0]).toMatchObject({ status: "INCONCLUSIVE", evidence_basis: "NAME_BASED_STATIC", origin_id: x!.o.origin_id });
  });

  it("attack graph: a MESSAGE path starts at its specific consumer and runs consumer → source → … → sink → side effect", () => {
    const g = buildAttackGraph(df, r.capture.node.endpoints, consumers);
    const nodes = new Map(g.nodes.map((n) => [n.node_id, n]));
    for (const q of ["charges", "settlements"]) {
      const c = byQueue(q);
      const [x] = originsOf(q);
      const p = g.paths.find((pp) => pp.origin_id === x!.o.origin_id)!;
      expect(p).toBeDefined();
      expect(p.entry).toBe(c.consumer_id);
      expect(p.entry_kind).toBe("CONSUMER");
      // path nodes in order, joined by consecutive edges of this path
      const seq = p.node_ids.map((id) => nodes.get(id)!);
      expect(seq[0]).toMatchObject({ type: "entry", evidence: "STATIC_FACT" });
      expect(seq[0]!.label).toContain(q);
      expect(seq[0]!.location).toMatchObject({ path: c.registration.path, line: c.registration.line });
      expect(seq[1]).toMatchObject({ type: "source" });
      expect(seq.at(-2)!.type).toBe("sink");
      expect(seq.at(-1)!.type).toBe("side-effect");
      const edges = g.edges.filter((e) => e.path_id === p.path_id).sort((a, b) => a.order - b.order);
      expect(edges.map((e) => [e.from, e.to])).toEqual(p.node_ids.slice(1).map((id, i) => [p.node_ids[i], id]));
    }
    // the two consumers are distinct entries; each lists its own flow
    const ce = g.consumer_entries!;
    expect(ce.map((c) => c.consumer_id)).toEqual([byQueue("charges").consumer_id, byQueue("settlements").consumer_id].sort());
    expect(ce.every((c) => c.flows === 1)).toBe(true);
    // no MESSAGE-origin path is entry-less (constants like currency "usd" legitimately have no entry)
    const messageOrigins = new Set(df.flows.flatMap((f) => f.origins).filter((o) => o.kind === "MESSAGE").map((o) => o.origin_id));
    const msgPaths = g.paths.filter((pp) => messageOrigins.has(pp.origin_id));
    expect(msgPaths.length).toBe(2);
    expect(msgPaths.every((pp) => pp.entry !== null && pp.entry_kind === "CONSUMER")).toBe(true);
  });

  it("attack graph: HTTP endpoint paths are unchanged (no entry_kind, no consumer_entries, entry is the endpoint id)", () => {
    const http = runDataflow(repoOf6("node-flow"));
    const g = buildAttackGraph(http.dataflow, http.capture.node.endpoints, []);
    expect(g.consumer_entries).toBeUndefined();
    const withEp = g.paths.filter((p) => p.entry !== null);
    expect(withEp.length).toBeGreaterThan(0);
    expect(withEp.every((p) => p.entry_kind === undefined)).toBe(true);
    const ids = new Set(http.capture.node.endpoints.map((e) => e.endpoint_id));
    expect(withEp.every((p) => ids.has(p.entry!))).toBe(true);
    // supplying the (empty-for-this-repo) consumer list changes nothing
    const g2 = buildAttackGraph(http.dataflow, http.capture.node.endpoints, http.capture.node.consumers);
    expect(JSON.stringify(g2)).toBe(JSON.stringify(g));
  });
});
