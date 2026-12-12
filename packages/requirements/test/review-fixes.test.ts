import { runInventory } from "@cdas/repo-intel";
import { describe, expect, it } from "vitest";
import { build, challenge, ruleStatus, type Doc } from "./helpers.js";

/**
 * Regression tests for the Stage 7 source-review findings 1-4 (2026-10-11). PLAN-010 is deliberately NOT extended
 * (finding 5): the last test pins that boundary so a later change to it is an explicit decision.
 */

const LIB = "export function target(): number { return 1; }\nexport function other(): number { return 2; }\n";

const cf = (id: string, falsifier: Doc) => (p: Doc): void => {
  p.assumptions.push({ assumption_id: id, statement: "assumption " + id, risk: "low", falsifier });
  p.tasks[0].assumption_ids = [...p.tasks[0].assumption_ids, id];
};
const result = (c: ReturnType<typeof challenge>, id = "ASM-1") => c.counterfactuals.find((x) => x.assumption_id === id)!;

describe("Finding 1: FIELD_TYPE_CHANGE_CONSUMERS needs the symbol to exist", () => {
  const q = (symbol: string): Doc => ({ kind: "FIELD_TYPE_CHANGE_CONSUMERS", target: { path: "src/lonely.ts", symbol }, from_type: "number", to_type: "string" });
  const extra = { "src/lonely.ts": "export function present(): number { return 1; }\n" };

  it("a symbol absent from the symbol table is INCONCLUSIVE, never PASS", () => {
    const c = challenge(build({ extra, plan: cf("ASM-1", q("ghost")) }));
    const r = result(c);
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.observed).toContain("not in the syntax-level symbol table");
    expect(r.observed_count).toBeNull();
    expect(c.readiness.verdict).toBe("NOT_READY");
    expect(c.readiness.blockers).toContain("ASM-1 counterfactual INCONCLUSIVE");
  });

  it("an existing symbol with no importer, contract or envelope declaration still PASSes", () => {
    const r = result(challenge(build({ extra, plan: cf("ASM-1", q("present")) })));
    expect(r.status).toBe("PASS");
    expect(r.observed_count).toBe(0);
  });

  it("an existing symbol with an importing module stays INCONCLUSIVE (unchanged behavior)", () => {
    const r = result(challenge(build({ plan: cf("ASM-1", { kind: "FIELD_TYPE_CHANGE_CONSUMERS", target: { path: "src/billing.ts", symbol: "chargeCard" }, from_type: "number", to_type: "string" }) })));
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.observed_count).toBeGreaterThan(0);
  });
});

describe("Finding 2: NO_OTHER_REFERENCES accounts for unresolved calls", () => {
  const q = (allowed: string[] = []): Doc => ({ kind: "NO_OTHER_REFERENCES", target: { path: "src/lib.ts", symbol: "target" }, allowed_paths: allowed });

  it("a fully resolved case with no outside reference PASSes", () => {
    const r = result(challenge(build({ extra: { "src/lib.ts": LIB }, plan: cf("ASM-1", q()) })));
    expect(r.status).toBe("PASS");
  });

  it("an unresolved same-name call outside the allowed paths is INCONCLUSIVE with its location", () => {
    const c = challenge(build({
      // The import resolves to a bound module that does not export `target`: the call is UNRESOLVED while no import is
      // "unresolved", the case the pre-fix query could not see.
      extra: { "src/lib.ts": LIB, "src/libother.ts": "export const x = 1;\n", "src/stray.ts": "import { target } from \"./libother\";\nexport function run(): number { return target(); }\n" },
      plan: cf("ASM-1", q()),
    }));
    const r = result(c);
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.reasons.join(" ")).toContain("unresolved call");
    expect(r.locations.map((l) => l.path)).toContain("src/stray.ts");
    expect(c.readiness.blockers).toContain("ASM-1 counterfactual INCONCLUSIVE");
  });

  it("an unresolved same-name call INSIDE the allowed paths does not block", () => {
    const r = result(challenge(build({
      extra: { "src/lib.ts": LIB, "src/libother.ts": "export const x = 1;\n", "src/stray.ts": "import { target } from \"./libother\";\nexport function run(): number { return target(); }\n" },
      plan: cf("ASM-1", q(["src/stray.ts"])),
    })));
    expect(r.status).toBe("PASS");
  });

  it("a different callee name is not a candidate", () => {
    const r = result(challenge(build({
      extra: { "src/lib.ts": LIB, "src/stray.ts": "export function run(): number { return unrelated(); }\n" },
      plan: cf("ASM-1", q()),
    })));
    expect(r.status).toBe("PASS");
  });

  it("dynamic/property-access calls in an importing module outside the allowed paths are reported", () => {
    const c = challenge(build({
      extra: { "src/lib.ts": LIB, "src/dyn.ts": "import * as lib from \"./lib\";\nexport function run(k: string): unknown { return (lib as any)[k](); }\n" },
      plan: cf("ASM-1", q()),
    }));
    const r = result(c);
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.reasons.join(" ")).toContain("dynamic");
  });

  // F2 follow-up: re-exports are not tracked by the code index (no export entry, no import edge to the original), so a call
  // through them is UNRESOLVED and recorded under the LOCAL alias. Matching by imported name closes the alias false PASS.
  const REEXPORT = { "src/lib.ts": LIB, "src/index.ts": "export { target } from \"./lib\";\n" };

  it("an aliased import through a re-export, called under its local alias, is INCONCLUSIVE, never PASS", () => {
    const c = challenge(build({
      extra: { ...REEXPORT, "src/c.ts": "import { target as t } from \"./index\";\nexport function run(): number { return t(); }\n" },
      plan: cf("ASM-1", q()),
    }));
    const r = result(c);
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.reasons.join(" ")).toContain("re-export");
    expect(r.locations.map((l) => l.path)).toContain("src/c.ts");
    expect(c.readiness.blockers).toContain("ASM-1 counterfactual INCONCLUSIVE");
  });

  it("a RENAMED re-export (export { target as alias }) imported under another alias is INCONCLUSIVE, never PASS", () => {
    const c = challenge(build({
      extra: {
        "src/lib.ts": LIB, "src/index.ts": "export { target as alias } from \"./lib\";\n",
        "src/c.ts": "import { alias as t } from \"./index\";\nexport function run(): number { return t(); }\n",
      },
      plan: cf("ASM-1", q(["src/index.ts"])),
    }));
    const r = result(c);
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.locations.map((l) => l.path)).toContain("src/c.ts");
  });

  it("a re-export outside the allowed paths is itself a reference", () => {
    const r = result(challenge(build({ extra: REEXPORT, plan: cf("ASM-1", q()) })));
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.locations.map((l) => l.path)).toContain("src/index.ts");
  });

  it("a namespace import of a barrel followed by a property call is INCONCLUSIVE", () => {
    const r = result(challenge(build({
      extra: { ...REEXPORT, "src/c.ts": "import * as ns from \"./index\";\nexport function run(): number { return ns.target(); }\n" },
      plan: cf("ASM-1", q(["src/index.ts"])),
    })));
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.locations.map((l) => l.path)).toContain("src/c.ts");
  });

  it("a star re-export is followed", () => {
    const r = result(challenge(build({
      extra: { "src/lib.ts": LIB, "src/index.ts": "export * from \"./lib\";\n", "src/c.ts": "import { target as t } from \"./index\";\nexport function run(): number { return t(); }\n" },
      plan: cf("ASM-1", q(["src/index.ts"])),
    })));
    expect(r.status).toBe("INCONCLUSIVE");
  });

  it("a two-level renamed re-export chain is followed", () => {
    const r = result(challenge(build({
      extra: {
        "src/lib.ts": LIB, "src/mid.ts": "export { target as middle } from \"./lib\";\n", "src/index.ts": "export { middle as outer } from \"./mid\";\n",
        "src/c.ts": "import { outer as t } from \"./index\";\nexport function run(): number { return t(); }\n",
      },
      plan: cf("ASM-1", q(["src/index.ts", "src/mid.ts"])),
    })));
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.locations.map((l) => l.path)).toContain("src/c.ts");
  });

  it("an UNRELATED named re-export of another symbol of the same module does not block", () => {
    // index.ts re-exports `other` (not `target`); the exported name identifies it as a different symbol.
    const r = result(challenge(build({
      extra: {
        "src/lib.ts": LIB, "src/index.ts": "export { other } from \"./lib\";\n",
        "src/c.ts": "import { other } from \"./index\";\nexport function run(): number { return other(); }\n",
      },
      plan: cf("ASM-1", q()),
    })));
    expect(r.status).toBe("PASS");
  });

  it("a star barrel flags the re-exporter itself and a consumer importing the target name, but not a consumer of another name", () => {
    const files = { "src/lib.ts": LIB, "src/index.ts": "export * from \"./lib\";\n" };
    const reexporter = result(challenge(build({ extra: files, plan: cf("ASM-1", q()) })));
    expect(reexporter.status).toBe("INCONCLUSIVE");
    const otherName = result(challenge(build({
      extra: { ...files, "src/c.ts": "import { other as o } from \"./index\";\nexport function run(): number { return o(); }\n" },
      plan: cf("ASM-1", q(["src/index.ts"])),
    })));
    expect(otherName.status).toBe("PASS");
    const targetName = result(challenge(build({
      extra: { ...files, "src/c.ts": "import { target as t } from \"./index\";\nexport function run(): number { return t(); }\n" },
      plan: cf("ASM-1", q(["src/index.ts"])),
    })));
    expect(targetName.status).toBe("INCONCLUSIVE");
  });

  it("a barrel re-exporting both: only the consumer of the renamed target blocks", () => {
    const files = { "src/lib.ts": LIB, "src/index.ts": "export { target as alias, other } from \"./lib\";\n" };
    const consumesOther = result(challenge(build({
      extra: { ...files, "src/c.ts": "import { other } from \"./index\";\nexport function run(): number { return other(); }\n" },
      plan: cf("ASM-1", q(["src/index.ts"])),
    })));
    expect(consumesOther.status).toBe("PASS");
    const consumesAlias = result(challenge(build({
      extra: { ...files, "src/c.ts": "import { alias } from \"./index\";\nexport function run(): number { return alias(); }\n" },
      plan: cf("ASM-1", q(["src/index.ts"])),
    })));
    expect(consumesAlias.status).toBe("INCONCLUSIVE");
    expect(consumesAlias.locations.map((l) => l.path)).toContain("src/c.ts");
  });

  it("observed_count is the number of listed candidate references and matches the observed text and locations", () => {
    const alias = "import { target as t } from \"./index\";\nexport function run(): number { return t(); }\n";
    const consistent = (r: ReturnType<typeof result>): void => {
      expect(r.observed_count).toBe(r.locations.length);
    };
    // binding resolving through a re-export only (the re-exporting module is allowed)
    const viaOnly = result(challenge(build({ extra: { ...REEXPORT, "src/c.ts": alias }, plan: cf("ASM-1", q(["src/index.ts"])) })));
    consistent(viaOnly);
    expect(viaOnly.observed_count).toBe(1);
    expect(viaOnly.observed).toContain("1 distinct candidate reference location(s)");
    expect(viaOnly.observed).toContain("1 module(s) with a binding resolving to the symbol through re-exports");
    expect(viaOnly.observed).toContain("0 importing module(s)");
    // re-exporting module AND a binding through it, both outside the allowed paths
    const both = result(challenge(build({ extra: { ...REEXPORT, "src/c.ts": alias }, plan: cf("ASM-1", q()) })));
    consistent(both);
    expect(both.observed_count).toBe(2);
    expect(both.observed).toContain("1 re-exporting module(s)");
    expect(both.observed).toContain("1 module(s) with a binding resolving");
    expect(new Set(both.locations.map((l) => `${l.path}:${l.line}`)).size).toBe(both.locations.length);
    // one unresolved same-name call (missing export), no importer of the target
    const unresolved = result(challenge(build({
      extra: { "src/lib.ts": LIB, "src/libother.ts": "export const x = 1;\n", "src/stray.ts": "import { target } from \"./libother\";\nexport function run(): number { return target(); }\n" },
      plan: cf("ASM-1", q()),
    })));
    consistent(unresolved);
    expect(unresolved.observed_count).toBe(1);
    expect(unresolved.observed).toContain("1 unresolved call(s) to an identifier named 'target'");
    // an importer with an unresolved dynamic call counts once, and the dynamic subset is itemized
    const dynamic = result(challenge(build({
      extra: { "src/lib.ts": LIB, "src/dyn.ts": "import * as lib from \"./lib\";\nexport function run(k: string): unknown { return (lib as any)[k](); }\n" },
      plan: cf("ASM-1", q()),
    })));
    consistent(dynamic);
    expect(dynamic.observed_count).toBe(1);
    expect(dynamic.observed).toContain("1 importing module(s)");
    expect(dynamic.observed).toContain("(1 with unresolved dynamic calls)");
    // two import declarations of the target in ONE module are one importing module and one location, not two
    const twoImports = result(challenge(build({
      extra: { "src/lib.ts": LIB, "src/c.ts": "import { target } from \"./lib\";\nimport { other } from \"./lib\";\nexport const k = [target, other];\n" },
      plan: cf("ASM-1", q()),
    })));
    expect(twoImports.observed_count).toBe(1);
    expect(twoImports.locations).toHaveLength(1);
    expect(twoImports.observed).toContain("1 importing module(s)");
    // two bindings through one barrel in ONE module are one location
    const twoBindings = result(challenge(build({
      extra: { ...REEXPORT, "src/c.ts": "import { target as a } from \"./index\";\nimport { target as b } from \"./index\";\nexport const k = [a, b];\n" },
      plan: cf("ASM-1", q(["src/index.ts"])),
    })));
    expect(twoBindings.observed_count).toBe(1);
    expect(twoBindings.locations).toHaveLength(1);
    // one module in two categories (importer of the target AND a binding through the barrel) is still one location
    const overlap = result(challenge(build({
      extra: { ...REEXPORT, "src/c.ts": "import { other } from \"./lib\";\nimport { target as t } from \"./index\";\nexport const k = [other, t];\n" },
      plan: cf("ASM-1", q(["src/index.ts"])),
    })));
    expect(overlap.observed_count).toBe(1);
    expect(overlap.locations).toHaveLength(1);
    expect(overlap.observed).toContain("1 importing module(s)");
    expect(overlap.observed).toContain("1 module(s) with a binding resolving");
    // nothing outside the allowed paths: zero everywhere
    const none = result(challenge(build({ extra: { "src/lib.ts": LIB }, plan: cf("ASM-1", q()) })));
    expect(none.status).toBe("PASS");
    expect(none.observed_count).toBe(0);
    expect(none.locations).toHaveLength(0);
  });

  it("a default re-export from an UNRELATED module is not a candidate", () => {
    const r = result(challenge(build({
      extra: {
        "src/lib.ts": LIB, "src/helper.ts": "export default function helper(): number { return 3; }\n",
        "src/index.ts": "export { default } from \"./helper\";\n", "src/c.ts": "import h from \"./index\";\nexport function run(): number { return h(); }\n",
      },
      plan: cf("ASM-1", q()),
    })));
    expect(r.status).toBe("PASS");
  });

  it("a default import through a re-export is INCONCLUSIVE", () => {
    const c = challenge(build({
      extra: { "src/lib.ts": LIB, "src/index.ts": "export { target as default } from \"./lib\";\n", "src/c.ts": "import t from \"./index\";\nexport function run(): number { return t(); }\n" },
      plan: cf("ASM-1", q()),
    }));
    expect(result(c).status).toBe("INCONCLUSIVE");
  });

  it("an unrelated module's default export called from another file does not block (resolved default import)", () => {
    const r = result(challenge(build({
      extra: { "src/lib.ts": LIB, "src/helper.ts": "export default function helper(): number { return 3; }\n", "src/c.ts": "import helper from \"./helper\";\nexport function run(): number { return helper(); }\n" },
      plan: cf("ASM-1", q()),
    })));
    expect(r.status).toBe("PASS");
  });

  it("an UNRESOLVED default-import call tied to the module's own default declaration is not a candidate", () => {
    // `export default make()` is a tracked default export that is not function-like: the call is UNRESOLVED but denotes
    // that local declaration, not the target (no re-export is involved).
    const r = result(challenge(build({
      extra: {
        "src/lib.ts": LIB,
        "src/thing.ts": "declare function make(): () => number;\nexport default make();\n",
        "src/c.ts": "import thing from \"./thing\";\nexport function run(): number { return thing(); }\n",
      },
      plan: cf("ASM-1", q()),
    })));
    expect(r.status).toBe("PASS");
  });

  it("the same alias call from an ALLOWED path does not block, and an unrelated alias is not a candidate", () => {
    const allowedC = challenge(build({
      extra: { ...REEXPORT, "src/c.ts": "import { target as t } from \"./index\";\nexport function run(): number { return t(); }\n" },
      // both the consumer and the re-exporting module are allowed: nothing outside the allowed paths references the target
      plan: cf("ASM-1", q(["src/c.ts", "src/index.ts"])),
    }));
    expect(result(allowedC).status).toBe("PASS");
    const unrelated = challenge(build({
      // `other` is not re-exported by the barrel, so this binding cannot reach the target (index.ts itself is allowed)
      extra: { ...REEXPORT, "src/c.ts": "import { other as t } from \"./index\";\nexport function run(): number { return t(); }\n" },
      plan: cf("ASM-1", q(["src/index.ts"])),
    }));
    expect(result(unrelated).status).toBe("PASS");
  });
});

describe("Finding 3: PLAN-004 does not PASS an unresolved target", () => {
  const change = (target: Doc, consumers: Doc[] = [{ path: "src/orders.ts", symbol: null }]) => (p: Doc): void => {
    p.interface_changes.push({ change_id: "CHG-1", task_id: "TASK-1", target, compatibility: "COMPATIBLE", affected_consumers: consumers, migration: null, versioning: null });
  };

  it("a symbol missing from the code index is INCONCLUSIVE with a distinct reason and blocks readiness", () => {
    const c = challenge(build({ plan: change({ kind: "symbol", path: "src/billing.ts", symbol: "ghostFn" }) }));
    expect(ruleStatus(c, "PLAN-004", "CHG-1")).toEqual(["INCONCLUSIVE"]);
    const row = c.plan_rules.find((r) => r.rule_id === "PLAN-004" && r.subject === "CHG-1")!;
    expect(row.reason).toContain("target unresolved");
    expect(row.reason).toContain("not in the code index");
    expect(c.readiness.verdict).toBe("NOT_READY");
    expect(c.readiness.blockers.some((b) => b.startsWith("PLAN-004"))).toBe(true);
  });

  it("an endpoint matching no inventoried endpoint is INCONCLUSIVE and blocks readiness", () => {
    const c = challenge(build({ plan: change({ kind: "endpoint", method: "GET", route: "/nowhere" }) }));
    expect(ruleStatus(c, "PLAN-004", "CHG-1")).toEqual(["INCONCLUSIVE"]);
    expect(c.plan_rules.find((r) => r.rule_id === "PLAN-004")!.reason).toContain("matches no inventoried production endpoint");
    expect(c.readiness.verdict).toBe("NOT_READY");
  });

  it("a resolved symbol whose evidenced consumers are all declared PASSes", () => {
    const c = challenge(build({ plan: change({ kind: "symbol", path: "src/billing.ts", symbol: "chargeCard" }, [{ path: "src/orders.ts", symbol: null }]) }));
    expect(ruleStatus(c, "PLAN-004", "CHG-1")).toEqual(["PASS"]);
  });

  it("a resolved symbol with an undeclared evidenced consumer still FAILs", () => {
    const c = challenge(build({ plan: change({ kind: "symbol", path: "src/billing.ts", symbol: "chargeCard" }, [{ path: "src/unrelated.ts", symbol: null }]) }));
    expect(ruleStatus(c, "PLAN-004", "CHG-1")).toEqual(["FAIL"]);
  });

  // A route-like registration on a receiver CDAS cannot resolve is inventoried with method and route but INCONCLUSIVE.
  const PENDING = [
    "declare function makeRouter(): any;",
    "const r = makeRouter();",
    "export function handlePending(req: any, res: any): void { res.status(200).json({}); }",
    "r.post(\"/pending\", handlePending);",
    "",
  ].join("\n");

  it("a matching endpoint entry that is not CLASSIFIED is INCONCLUSIVE and blocks readiness", () => {
    const b = build({ extra: { "src/pending.ts": PENDING }, plan: change({ kind: "endpoint", method: "POST", route: "/pending" }) });
    // Pin the fixture's claim: the inventory itself records POST /pending as a production endpoint with status INCONCLUSIVE.
    const entries = runInventory(b.root).inventory.endpoints.filter((e) => e.route_path === "/pending");
    expect(entries.map((e) => [e.method?.toUpperCase(), e.origin, e.status])).toEqual([["POST", "production", "INCONCLUSIVE"]]);
    const c = challenge(b);
    expect(ruleStatus(c, "PLAN-004", "CHG-1")).toEqual(["INCONCLUSIVE"]);
    const row = c.plan_rules.find((r) => r.rule_id === "PLAN-004" && r.subject === "CHG-1")!;
    expect(row.reason).toContain("not CLASSIFIED");
    expect(row.reason).not.toContain("matches no inventoried");
    expect(c.readiness.verdict).toBe("NOT_READY");
    expect(c.readiness.blockers.some((b) => b.startsWith("PLAN-004"))).toBe(true);
  });

  it("a resolved endpoint PASSes", () => {
    const c = challenge(build({ plan: change({ kind: "endpoint", method: "POST", route: "/orders" }) }));
    expect(ruleStatus(c, "PLAN-004", "CHG-1")).toEqual(["PASS"]);
  });
});

describe("Finding 4: duplicate plan identifiers block the plan", () => {
  const duplicated = (mut: (p: Doc) => void, pointer: string) => {
    const c = challenge(build({ plan: mut }));
    expect(c.inputs.plan.status).toBe("BLOCKED");
    const e = c.inputs.plan.errors.find((x) => x.code === "DUPLICATE_ID")!;
    expect(e).toBeDefined();
    expect(e.pointer).toBe(pointer);
    expect(c.plan_rules.every((r) => r.status === "NOT_PERFORMED")).toBe(true);
    expect(c.readiness.verdict).toBe("NOT_READY");
  };

  it("duplicate task_id", () => duplicated((p) => { p.tasks.push({ ...p.tasks[0], title: "Second" }); }, "/tasks/1/task_id"));
  it("duplicate test id", () => duplicated((p) => { p.tests.push({ ...p.tests[0] }); }, "/tests/1/test_id"));
  it("duplicate change_id", () => duplicated((p) => {
    const ch = { change_id: "CHG-1", task_id: "TASK-1", target: { kind: "endpoint", method: "POST", route: "/orders" }, compatibility: "COMPATIBLE", affected_consumers: [], migration: null, versioning: null };
    p.interface_changes.push(ch, { ...ch });
  }, "/interface_changes/1/change_id"));
  it("duplicate planned-field field_id", () => {
    const f = {
      field_id: "FLD-a", task_id: "TASK-1", name: "a", category: "money", intended_selector: { path: "src/orders.ts", symbol: "a" }, sink: null,
      purpose: { requirement_ids: [], outcome_ids: [] }, proposed_envelope: { value_kind: null, unit: null, hard_min: null, hard_max: null, scale: null },
      declaration_id: null, binding_status: "PENDING_IMPLEMENTATION_BINDING",
    };
    duplicated((p) => { p.planned_fields.push(f, { ...f, name: "b", declaration_id: "ENV-b" }); }, "/planned_fields/1/field_id");
  });

  it("unique identifiers in every collection are accepted and no task is overwritten", () => {
    const c = challenge(build({ plan: (p) => {
      p.tasks.push({ ...p.tasks[0], task_id: "TASK-2", title: "Second", components: [{ path: "src/billing.ts", symbol: "chargeCard", change: "MODIFY", duplicate_justification: null }] });
      p.tests.push({ ...p.tests[0], test_id: "TST-2", task_id: "TASK-2" });
    } }));
    expect(c.inputs.plan.status).toBe("VALID");
    expect(c.inputs.plan.errors).toEqual([]);
    expect(ruleStatus(c, "PLAN-010", "TASK-1")).toEqual(["PASS"]);
    expect(ruleStatus(c, "PLAN-010", "TASK-2")).toEqual(["PASS"]);
  });

  it("the established duplicate checks are unchanged: planned-field declaration_id and assumption ids", () => {
    const f = (id: string, decl: string): Doc => ({
      field_id: id, task_id: "TASK-1", name: id, category: "money", intended_selector: { path: "src/orders.ts", symbol: id }, sink: null,
      purpose: { requirement_ids: [], outcome_ids: [] }, proposed_envelope: { value_kind: null, unit: null, hard_min: null, hard_max: null, scale: null },
      declaration_id: decl, binding_status: "PENDING_IMPLEMENTATION_BINDING",
    });
    const c = challenge(build({ plan: (p) => { p.planned_fields.push(f("FLD-a", "ENV-x"), f("FLD-b", "ENV-x")); } }));
    expect(c.inputs.plan.status).toBe("VALID");
    expect(ruleStatus(c, "CDAS-INCEPTION-ENVELOPE", "ENV-x")).toEqual(["FAIL"]);
  });
});

describe("Finding 5 boundary: PLAN-010 still checks task components only (specification question recorded, not decided)", () => {
  it("a test path and a planned-field selector outside the plan scope do not change PLAN-010", () => {
    const c = challenge(build({ plan: (p) => {
      p.tests[0].path = "elsewhere/orders.test.ts";
      p.planned_fields.push({
        field_id: "FLD-z", task_id: "TASK-1", name: "z", category: "money", intended_selector: { path: "elsewhere/z.ts", symbol: "z" }, sink: null,
        purpose: { requirement_ids: [], outcome_ids: [] }, proposed_envelope: { value_kind: null, unit: null, hard_min: null, hard_max: null, scale: null },
        declaration_id: null, binding_status: "PENDING_IMPLEMENTATION_BINDING",
      });
    } }));
    expect(ruleStatus(c, "PLAN-010", "TASK-1")).toEqual(["PASS"]);
  });
});
