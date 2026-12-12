import { describe, expect, it } from "vitest";
import { evaluateFindingChain } from "../src/chain.js";
import { createFinding, type Finding } from "@cdas/findings";

function mockFinding(id: string, state: Finding["state"], target: string): Finding {
  return createFinding(
    {
      finding_id: id,
      rule_id: "RULE-TEST",
      category: "security",
      class: "security",
      severity: { value: "high", origin: "rule", reason: null },
      locations: [{ path: target, line: 1, column: 1, symbol: null }],
      source: null,
      sink: { kind: "endpoint", name: target, location: null },
      path: null,
      expected: "safe",
      observed: "vulnerable",
      delta: null,
      reproduction: state === "validated" ? { input: {}, actual: {}, receipt_id: "rec-1" } : null,
      evidence: [{ evidence_id: `ev-${id}`, kind: "runtime", level: "E4", polarity: "supports", description: "test", artifact: null, location: null, provider: { tool: "t", version: "1" } }],
      providers: [{ tool: "t", version: "1" }],
      spec_request_id: null,
      subject_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      commit: null,
    },
    state,
    "created for test",
  );
}

describe("Stage 12 Controlled Finding Chaining (cdas_chain_findings)", () => {
  const currentSourceDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

  it("validates an acyclic enables chain within authorized scope", () => {
    const f1 = mockFinding("finding-1", "validated", "api/auth");
    const f2 = mockFinding("finding-2", "suspected", "api/admin");

    const findingsMap = new Map([["finding-1", f1], ["finding-2", f2]]);
    const res = evaluateFindingChain(
      {
        chainId: "chain-valid-001",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["api/auth", "api/admin"] },
        findingIds: ["finding-1", "finding-2"],
        proposedEdges: [{ from: "finding-1", to: "finding-2", prerequisiteReason: "Auth bypass enables admin access" }],
      },
      { findingsMap, currentSourceDigest },
    );

    expect(res.status).toBe("PASS");
    expect(res.edges[0]?.status).toBe("VALIDATED");
  });

  it("detects and rejects cyclic execution plans (CYCLE_DETECTED)", () => {
    const f1 = mockFinding("f1", "validated", "target-1");
    const f2 = mockFinding("f2", "validated", "target-1");

    const findingsMap = new Map([["f1", f1], ["f2", f2]]);
    const res = evaluateFindingChain(
      {
        chainId: "chain-cyclic",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["target-1"] },
        findingIds: ["f1", "f2"],
        proposedEdges: [
          { from: "f1", to: "f2", prerequisiteReason: "f1 enables f2" },
          { from: "f2", to: "f1", prerequisiteReason: "f2 enables f1" },
        ],
      },
      { findingsMap, currentSourceDigest },
    );

    expect(res.status).toBe("CYCLE_DETECTED");
  });

  it("enforces scope boundaries without authority inheritance (SCOPE_VIOLATION)", () => {
    const f1 = mockFinding("f1", "validated", "target-authorized");
    const f2 = mockFinding("f2", "validated", "target-UNAUTHORIZED");

    const findingsMap = new Map([["f1", f1], ["f2", f2]]);
    const res = evaluateFindingChain(
      {
        chainId: "chain-scope-breach",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["target-authorized"] },
        findingIds: ["f1", "f2"],
        proposedEdges: [{ from: "f1", to: "f2", prerequisiteReason: "chain attempt to unauthorized target" }],
      },
      { findingsMap, currentSourceDigest },
    );

    expect(res.status).toBe("SCOPE_VIOLATION");
    expect(res.reasons.some((r) => r.includes("SCOPE_VIOLATION"))).toBe(true);
  });

  it("enforces max chain depth limit of 5 edges", () => {
    // Chain with depth 6: f1 -> f2 -> f3 -> f4 -> f5 -> f6 -> f7
    const ids = ["f1", "f2", "f3", "f4", "f5", "f6", "f7"];
    const findingsMap = new Map(ids.map((id) => [id, mockFinding(id, "validated", "target")]));
    const edges = [
      { from: "f1", to: "f2", prerequisiteReason: "r" },
      { from: "f2", to: "f3", prerequisiteReason: "r" },
      { from: "f3", to: "f4", prerequisiteReason: "r" },
      { from: "f4", to: "f5", prerequisiteReason: "r" },
      { from: "f5", to: "f6", prerequisiteReason: "r" },
      { from: "f6", to: "f7", prerequisiteReason: "r" },
    ];

    const res = evaluateFindingChain(
      {
        chainId: "chain-deep",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["target"] },
        findingIds: ids,
        proposedEdges: edges,
      },
      { findingsMap, currentSourceDigest },
    );

    expect(res.status).toBe("LIMIT_EXCEEDED");
    expect(res.reasons[0]).toContain("Chain depth 6 exceeds maximum depth 5");
  });

  it("prevents target prefix collision: api/auth allows api/auth/login but rejects api/auth-admin", () => {
    const fAllowedSub = mockFinding("f-sub", "validated", "api/auth/login");
    const fPrefixCollision = mockFinding("f-col", "validated", "api/auth-admin");

    const findingsMap = new Map([
      ["f-sub", fAllowedSub],
      ["f-col", fPrefixCollision],
    ]);

    // Subpath is allowed under boundary-aware matching
    const resAllowed = evaluateFindingChain(
      {
        chainId: "chain-sub",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["api/auth"] },
        findingIds: ["f-sub"],
        proposedEdges: [],
      },
      { findingsMap, currentSourceDigest },
    );
    expect(resAllowed.status).toBe("PASS");

    // Prefix collision without slash boundary is rejected
    const resRejected = evaluateFindingChain(
      {
        chainId: "chain-col",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["api/auth"] },
        findingIds: ["f-col"],
        proposedEdges: [],
      },
      { findingsMap, currentSourceDigest },
    );
    expect(resRejected.status).toBe("SCOPE_VIOLATION");
    expect(resRejected.reasons[0]).toContain("api/auth-admin");
  });

  it("rejects self-loops and duplicate edges explicitly", () => {
    const f1 = mockFinding("f1", "validated", "target-1");
    const f2 = mockFinding("f2", "validated", "target-1");
    const findingsMap = new Map([["f1", f1], ["f2", f2]]);

    // Self-edge
    const resSelf = evaluateFindingChain(
      {
        chainId: "chain-self",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["target-1"] },
        findingIds: ["f1"],
        proposedEdges: [{ from: "f1", to: "f1", prerequisiteReason: "self" }],
      },
      { findingsMap, currentSourceDigest },
    );
    expect(resSelf.status).toBe("REJECTED");
    expect(resSelf.reasons[0]).toContain("SELF_EDGE_DETECTED");

    // Duplicate edge
    const resDup = evaluateFindingChain(
      {
        chainId: "chain-dup-edge",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["target-1"] },
        findingIds: ["f1", "f2"],
        proposedEdges: [
          { from: "f1", to: "f2", prerequisiteReason: "first" },
          { from: "f1", to: "f2", prerequisiteReason: "duplicate" },
        ],
      },
      { findingsMap, currentSourceDigest },
    );
    expect(resDup.status).toBe("REJECTED");
    expect(resDup.reasons[0]).toContain("DUPLICATE_EDGE_DETECTED");
  });

  it("rejects duplicate finding IDs in findingIds", () => {
    const f1 = mockFinding("f1", "validated", "target-1");
    const findingsMap = new Map([["f1", f1]]);

    const res = evaluateFindingChain(
      {
        chainId: "chain-dup-id",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["target-1"] },
        findingIds: ["f1", "f1"],
        proposedEdges: [],
      },
      { findingsMap, currentSourceDigest },
    );
    expect(res.status).toBe("REJECTED");
    expect(res.reasons[0]).toContain("DUPLICATE_FINDING_ID");
  });

  it("detects multi-node indirect cycle (A -> B -> C -> A)", () => {
    const f1 = mockFinding("fa", "validated", "target-1");
    const f2 = mockFinding("fb", "validated", "target-1");
    const f3 = mockFinding("fc", "validated", "target-1");
    const findingsMap = new Map([["fa", f1], ["fb", f2], ["fc", f3]]);

    const res = evaluateFindingChain(
      {
        chainId: "chain-indirect-cycle",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["target-1"] },
        findingIds: ["fa", "fb", "fc"],
        proposedEdges: [
          { from: "fa", to: "fb", prerequisiteReason: "a enables b" },
          { from: "fb", to: "fc", prerequisiteReason: "b enables c" },
          { from: "fc", to: "fa", prerequisiteReason: "c enables a (cycle!)" },
        ],
      },
      { findingsMap, currentSourceDigest },
    );

    expect(res.status).toBe("CYCLE_DETECTED");
  });

  it("rejects edges referencing undeclared or unknown finding IDs", () => {
    const f1 = mockFinding("f1", "validated", "target-1");
    const findingsMap = new Map([["f1", f1]]);

    const res = evaluateFindingChain(
      {
        chainId: "chain-unknown-node",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["target-1"] },
        findingIds: ["f1"],
        proposedEdges: [{ from: "f1", to: "ghost-finding", prerequisiteReason: "edge to nonexistent finding" }],
      },
      { findingsMap, currentSourceDigest },
    );

    expect(res.status).toBe("REJECTED");
    expect(res.reasons[0]).toContain("UNKNOWN_FINDING");
  });

  it("marks edge as REJECTED when prerequisite finding lacks verified exploitability", () => {
    const fUnproven = mockFinding("f-unproven", "suspected", "target-1");
    const fTarget = mockFinding("f-target", "suspected", "target-1");
    // Remove evidence
    fUnproven.evidence = [];
    fUnproven.evidence_level = "E1";

    const findingsMap = new Map([["f-unproven", fUnproven], ["f-target", fTarget]]);

    const res = evaluateFindingChain(
      {
        chainId: "chain-unproven-prereq",
        sourceBinding: { mode: "LOCAL_SNAPSHOT", sourceDigest: currentSourceDigest },
        scope: { authorizationId: "authz-001", targetIds: ["target-1"] },
        findingIds: ["f-unproven", "f-target"],
        proposedEdges: [{ from: "f-unproven", to: "f-target", prerequisiteReason: "unproven enables target" }],
      },
      { findingsMap, currentSourceDigest },
    );

    expect(res.status).toBe("REJECTED");
    expect(res.edges[0]?.status).toBe("REJECTED");
    expect(res.edges[0]?.reasons?.[0]).toContain("insufficient evidence");
  });
});
