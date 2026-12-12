import { describe, expect, it } from "vitest";
import { build, challenge, type Doc } from "./helpers.js";

/**
 * SOLE_CALLER and calls through aliases the Stage 4b code index cannot follow (`export { x as y } from`, `export * from`,
 * `export * as ns from`, chains, namespace imports). The index records such a call as UNRESOLVED under the caller's LOCAL
 * name; SOLE_CALLER consumes the same shared re-export resolution as NO_OTHER_REFERENCES (`RepoEvidence.reexportsOf`).
 * Decision recorded: a module other than the expected caller that re-exports the symbol makes the answer INCONCLUSIVE (its
 * consumers may be unresolvable, e.g. through a path alias), exactly as for NO_OTHER_REFERENCES.
 */

const LIB = "export function target(): number { return 1; }\nexport function other(): number { return 2; }\n";
const CALLER = "import { target } from \"./lib\";\nexport function run(): number { return target(); }\n";
const FILES = { "src/lib.ts": LIB, "src/caller.ts": CALLER };

const q: Doc = { kind: "SOLE_CALLER", target: { path: "src/lib.ts", symbol: "target" }, expected_caller: { path: "src/caller.ts", symbol: "run" } };
const run = (extra: Record<string, string>, query: Doc = q) => {
  const c = challenge(build({
    extra: { ...FILES, ...extra },
    plan: (p: Doc) => {
      p.assumptions.push({ assumption_id: "ASM-1", statement: "run is the sole caller of target", risk: "low", falsifier: query });
      p.tasks[0].assumption_ids = [...p.tasks[0].assumption_ids, "ASM-1"];
    },
  }));
  return { c, r: c.counterfactuals.find((x) => x.assumption_id === "ASM-1")! };
};
const consumer = (imp: string, call: string): string => `${imp}\nexport function use(): unknown { return ${call}; }\n`;

describe("SOLE_CALLER: direct references", () => {
  it("only the expected caller, direct import and call: PASS", () => {
    const { r } = run({});
    expect(r.status).toBe("PASS");
    expect(r.observed_count).toBe(1);
  });

  it("an aliased direct import of the target called elsewhere is a confirmed second caller: FAIL", () => {
    const { r, c } = run({ "src/other.ts": consumer("import { target as t } from \"./lib\";", "t()") });
    expect(r.status).toBe("FAIL");
    expect(r.observed_count).toBe(2);
    expect(c.readiness.blockers).toContain("ASM-1 counterfactual FAIL");
  });
});

describe("SOLE_CALLER: aliases through re-exports are not proof of absence", () => {
  const cases: [string, Record<string, string>][] = [
    ["a plain re-export imported under a local alias", {
      "src/index.ts": "export { target } from \"./lib\";\n", "src/c.ts": consumer("import { target as t } from \"./index\";", "t()"),
    }],
    ["a renamed re-export imported under another alias", {
      "src/index.ts": "export { target as alias } from \"./lib\";\n", "src/c.ts": consumer("import { alias as t } from \"./index\";", "t()"),
    }],
    ["a multi-level renamed chain", {
      "src/mid.ts": "export { target as middle } from \"./lib\";\n", "src/index.ts": "export { middle as outer } from \"./mid\";\n",
      "src/c.ts": consumer("import { outer as t } from \"./index\";", "t()"),
    }],
    ["a star re-export", {
      "src/index.ts": "export * from \"./lib\";\n", "src/c.ts": consumer("import { target as t } from \"./index\";", "t()"),
    }],
    ["a namespace import of a barrel with a property call", {
      "src/index.ts": "export { target } from \"./lib\";\n", "src/c.ts": consumer("import * as ns from \"./index\";", "ns.target()"),
    }],
    ["a namespace re-export (export * as ns)", {
      "src/index.ts": "export * as ns from \"./lib\";\n", "src/c.ts": consumer("import { ns } from \"./index\";", "ns.target()"),
    }],
  ];
  for (const [name, extra] of cases) {
    it(`${name}: INCONCLUSIVE, never PASS, and blocks readiness`, () => {
      const { r, c } = run(extra);
      expect(r.status).toBe("INCONCLUSIVE");
      expect(c.readiness.verdict).toBe("NOT_READY");
      expect(c.readiness.blockers).toContain("ASM-1 counterfactual INCONCLUSIVE");
      expect(r.locations.map((l) => l.path)).toContain("src/c.ts");
    });
  }

  it("the unresolved aliased call is itemized with its location and reason", () => {
    const { r } = run({
      "src/index.ts": "export { target as alias } from \"./lib\";\n", "src/c.ts": consumer("import { alias as t } from \"./index\";", "t()"),
    });
    expect(r.reasons.join(" ")).toContain("re-export");
    expect(r.reasons.join(" ")).toContain("t");
    expect(r.locations.some((l) => l.path === "src/c.ts" && l.line !== null)).toBe(true);
    expect(r.observed_count).toBe(1); // the confirmed call sites: the observed_count contract is unchanged
  });

  it("a re-export module that is not the expected caller is itself reported, even with no consumer", () => {
    const { r } = run({ "src/index.ts": "export { target } from \"./lib\";\n" });
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.reasons.join(" ")).toContain("re-export");
    expect(r.locations.map((l) => l.path)).toContain("src/index.ts");
  });
});

describe("SOLE_CALLER: precision and boundaries", () => {
  it("a re-export of an UNRELATED symbol and its consumer do not block", () => {
    const { r } = run({
      "src/index.ts": "export { other } from \"./lib\";\n", "src/c.ts": consumer("import { other } from \"./index\";", "other()"),
    });
    expect(r.status).toBe("PASS");
  });

  it("a star barrel consumer that imports a different name does not block, the barrel itself does", () => {
    const files = { "src/index.ts": "export * from \"./lib\";\n" };
    const withConsumer = run({ ...files, "src/c.ts": consumer("import { other as o } from \"./index\";", "o()") });
    expect(withConsumer.r.status).toBe("INCONCLUSIVE"); // the barrel re-exports `target` too
    expect(withConsumer.r.reasons.join(" ")).toContain("re-export");
    expect(withConsumer.r.locations.map((l) => l.path)).not.toContain("src/c.ts");
    // scoping: only the re-export category fires; no alias-call or dynamic-call reason is attributed to the other-name consumer
    expect(withConsumer.r.reasons).toHaveLength(1);
  });

  it("a namespace consumer of a barrel that re-exports only ANOTHER symbol, with a property call, does not block", () => {
    const { r } = run({
      "src/index.ts": "export { other } from \"./lib\";\n", "src/c.ts": consumer("import * as ns from \"./index\";", "ns.other()"),
    });
    expect(r.status).toBe("PASS");
    expect(r.reasons).toHaveLength(1);
    expect(r.reasons[0]).toContain("only the expected caller was found");
  });

  it("a consumer that reaches the barrel through an unresolvable specifier (path alias) cannot yield PASS: the barrel itself is reported", () => {
    const { r } = run({
      "src/index.ts": "export { target as alias } from \"./lib\";\n", "src/c.ts": consumer("import { alias } from \"@app/index\";", "alias()"),
    });
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.locations.map((l) => l.path)).toContain("src/index.ts");
  });

  it("the expected caller reaching the target ONLY through an alias is not confirmed: INCONCLUSIVE, not PASS", () => {
    const { r } = run({
      "src/index.ts": "export { target as alias } from \"./lib\";\n",
      "src/caller.ts": "import { alias } from \"./index\";\nexport function run(): number { return alias(); }\n",
    });
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.observed_count).toBe(0); // confirmed call sites only; the candidates below are not counted
    expect(r.observed).toContain("0 confirmed call site(s)");
    expect(r.observed).toContain("unconfirmed candidates");
    expect(r.reasons.join(" ")).toContain("does not establish that no caller exists");
    expect(r.reasons.join(" ")).toContain("through an alias the index does not follow");
    expect(r.locations.map((l) => l.path)).toContain("src/index.ts");
  });

  it("an alias call from the expected function itself is not attributed to another caller", () => {
    // the barrel is the only extra reason; the unresolved alias call from `run` is the expected caller's own call
    const { r } = run({
      "src/index.ts": "export { target as alias } from \"./lib\";\n",
      "src/caller.ts": "import { target } from \"./lib\";\nimport { alias } from \"./index\";\nexport function run(): number { return target() + alias(); }\n",
    });
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.reasons).toHaveLength(1);
    expect(r.reasons[0]).toContain("re-export");
  });

  it("an unrelated unresolved local name that merely resembles an alias is not a candidate", () => {
    const { r } = run({ "src/c.ts": consumer("", "somethingElse()") });
    expect(r.status).toBe("PASS");
    expect(r.observed_count).toBe(1);
    expect(r.locations.map((l) => l.path)).toEqual(["src/caller.ts"]);
    expect(r.reasons).toHaveLength(1);
    expect(r.reasons[0]).toContain("only the expected caller was found");
  });

  it("an alias call from a different function of the expected caller's module is still reported", () => {
    const { r } = run({
      "src/index.ts": "export { target as alias } from \"./lib\";\n",
      "src/caller.ts": "import { target } from \"./lib\";\nimport { alias } from \"./index\";\nexport function run(): number { return target(); }\nexport function sneaky(): number { return alias(); }\n",
    });
    expect(r.status).toBe("INCONCLUSIVE");
    expect(r.locations.map((l) => `${l.path}`)).toContain("src/caller.ts");
    expect(r.reasons.join(" ")).toContain("alias");
  });

  it("a symbol absent from the symbol table is INCONCLUSIVE and a missing target file FAILs (unchanged)", () => {
    const ghost = run({}, { ...q, target: { path: "src/lib.ts", symbol: "ghost" } });
    expect(ghost.r.status).toBe("INCONCLUSIVE");
    const missing = run({}, { ...q, target: { path: "src/nope.ts", symbol: "target" } });
    expect(missing.r.status).toBe("FAIL");
  });

  it("the result is deterministic across two evaluations", () => {
    const extra = { "src/index.ts": "export { target as alias } from \"./lib\";\n", "src/c.ts": consumer("import { alias as t } from \"./index\";", "t()") };
    expect(JSON.stringify(run(extra).r)).toBe(JSON.stringify(run(extra).r));
  });
});
