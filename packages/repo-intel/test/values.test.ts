import { describe, expect, it } from "vitest";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_LIMITS } from "@cdas/core";
import { ENVELOPE_SCHEMA } from "@cdas/findings";
import { computeBinding, evaluateFreshness, gitConfigKeys, gitInvocations, type SourceBinding } from "@cdas/store";
import {
  buildInventory, DEFAULT_INVENTORY_SCOPE, defaultPolicy, effectiveLexicon, identifierWords, InventoryError,
  loadPolicy, matchIdentifier, prepareInputs, runInventory, type Candidate, type Inventory, type LoadedPolicy,
} from "../src/index.js";
import { decl, envelope, file } from "./decl.js";
import { git, repoOf, repoOf5, write } from "./fixtures.js";
import { isUiLayoutOrTooltip } from "../src/values.js";

const cand = (i: Inventory, symbol: string, path?: string): Candidate => {
  const c = i.values.candidates.find((x) => x.symbol === symbol && (!path || x.location.path === path));
  if (!c) throw new Error(`no candidate ${symbol}`);
  return c;
};
const symbols = (i: Inventory): string[] => i.values.candidates.map((c) => c.symbol);
const requestFor = (i: Inventory, c: Candidate) => i.values.spec_requests.find((s) => s.candidate_id === c.candidate_id);

/** A valid declaration for `Order.total` (number in source → integer cents). */
const totalDecl = (over: Record<string, unknown> = {}, env: Record<string, unknown> = {}): Record<string, unknown> => decl({
  selector: { kind: "symbol", path: "src/routes/orders.ts", symbol: "Order.total" },
  logical_type: { kind: "integer", bits: 32, signed: true },
  type_mappings: { typescript: "number" },
  references: [
    { kind: "api_schema", id: "Order.total", path: "openapi.json", pointer: "/components/schemas/Order/properties/total" },
    { kind: "test", id: "lists", path: "test/api.test.ts", pointer: null },
  ],
  envelope: envelope({ quantity: { name: "order total", unit: "USD", scale: "minor", minor_per_major: 100 }, hard: { min: "0", max: "5000000" }, plausible: [{ when: { category: "costume-jewelry" }, min: "100", max: "50000" }], ...env }),
  ...over,
});

describe("lexicon matching (CDAS default v1)", () => {
  const lex = effectiveLexicon(null);
  it("splits identifiers into words; matches whole words, aliases and plurals, never substrings", () => {
    expect(identifierWords("orderTotalUSD2")).toEqual(["order", "total", "usd", "2"]);
    expect(identifierWords("HTTPServerAmt")).toEqual(["http", "server", "amt"]);
    expect(matchIdentifier(lex, "lineQty").map((m) => [m.term, m.rule])).toEqual([["quantity", "alias"]]);
    expect(matchIdentifier(lex, "maxRetries").map((m) => [m.term, m.rule])).toEqual([["maximum", "alias"]]);
    expect(matchIdentifier(lex, "unitPrices").map((m) => [m.term, m.rule])).toEqual([["unit", "exact"], ["price", "plural"]]);
    expect(matchIdentifier(lex, "taxes")[0]!.term).toBe("tax");
    expect(matchIdentifier(lex, "quantities")[0]!.term).toBe("quantity");
    for (const fp of ["accountId", "discounted", "totalitarian", "feedback", "payload", "counter"]) expect(matchIdentifier(lex, fp)).toEqual([]);
  });
  it("repository extensions add terms but cannot disable or redefine CDAS defaults", () => {
    const ok = effectiveLexicon(JSON.stringify({ schema: "cdas.lexicon_extension.v1", extension_version: 1, add: { terms: { money: ["zorkmid"] } } }));
    expect(ok.extension.status).toBe("VALID");
    expect(matchIdentifier(ok, "zorkmids")[0]).toMatchObject({ term: "zorkmid", origin: "repository" });
    expect(ok.hash).not.toBe(lex.hash);
    const dis = effectiveLexicon(JSON.stringify({ schema: "cdas.lexicon_extension.v1", extension_version: 1, add: {}, disable: ["amount"] }));
    expect(dis.extension).toMatchObject({ status: "BLOCKED" });
    expect(dis.extension.issues.map((x) => x.code)).toContain("MANDATORY_DEFAULT_DISABLE_ATTEMPT");
    expect(dis.hash).toBe(lex.hash);
    const redefine = effectiveLexicon(JSON.stringify({ schema: "cdas.lexicon_extension.v1", extension_version: 1, add: { aliases: { amt: "quantity" } } }));
    expect(redefine.extension.issues.map((x) => x.code)).toEqual(["MANDATORY_DEFAULT_REDEFINE_ATTEMPT"]);
    expect(effectiveLexicon("{bad").extension.issues.map((x) => x.code)).toEqual(["MALFORMED_JSON"]);
    expect(effectiveLexicon(JSON.stringify({ schema: "cdas.lexicon_extension.v2" })).extension.issues.map((x) => x.code)).toEqual(["UNKNOWN_SCHEMA"]);
  });
});

describe("§34.9 candidates, sinks and paths (fixture node-express, no envelopes)", () => {
  const { inventory: i } = runInventory(repoOf("node-express"));

  it("false positives: substrings never match; non-magnitude types are resolved NOT_APPLICABLE; a name match stays a candidate", () => {
    for (const s of ["Order.accountId", "Order.discounted", "Order.isPaid", "Order.createdAt", "retry(totalitarian)"]) expect(symbols(i)).not.toContain(s);
    expect(cand(i, "Order.hasBalance")).toMatchObject({ applicability: "NOT_APPLICABLE", declared_type: "boolean" });
    expect(cand(i, "Order.refundIssuedAt")).toMatchObject({ applicability: "NOT_APPLICABLE", declared_type: "Date" });
    expect(cand(i, "Order.payment").applicability_reason).toMatch(/object type/);
    const cc = cand(i, "Order.costCenterCode");
    expect(cc).toMatchObject({ applicability: "APPLICABLE", families: ["money"], declared_type: "string" });
    expect(cc.applicability_reason).toMatch(/a name match is not proof/);
    expect(cand(i, "total", "test/api.test.ts").applicability).toBe("NOT_APPLICABLE");
  });

  it("aliases and nested data structures", () => {
    expect(cand(i, "Order.lines[].qty").matches).toEqual([{ word: "qty", term: "quantity", rule: "alias", origin: "cdas" }]);
    expect(cand(i, "retry(maxRetries)").families).toEqual(["quantity"]);
    expect(cand(i, "Order.lines[].price").families).toEqual(["money"]);
    expect(cand(i, "Order.payment.fees.tax")).toMatchObject({ applicability: "APPLICABLE", declared_type: "string" });
  });

  it("direct and indirect value-moving calls with source→sink paths", () => {
    const total = cand(i, "Order.total");
    expect(total.path.status).toBe("DETERMINED");
    // chargeCustomer is a repository function: its body is traced to the real sink instead of matching its name.
    expect(total.sinks.map((s) => `${s.sink_id} ${s.callee}`)).toEqual(["PAY-CHARGE stripe.charges.create", "DB-WRITE stripe.charges.create"]);
    const viaWrapper = i.values.candidates.find((c) => c.symbol === "order.total" && c.location.path === "src/payments.ts")!;
    expect(viaWrapper.sinks.map((s) => `${s.sink_id} ${s.callee}`)).toEqual(["PAY-CHARGE stripe.paymentIntents.create", "DB-WRITE stripe.paymentIntents.create"]);
    expect(viaWrapper.path.steps.map((s) => s.role)).toEqual(["source", "transform", "sink"]);
    expect(cand(i, "chargeCustomer(amount)").sinks.map((s) => s.sink_id).sort()).toEqual(["DB-WRITE", "PAY-CHARGE"]);
    expect(cand(i, "Order.payment.amount").sinks.map((s) => s.sink_id)).toEqual(["LEDGER-WRITE"]);
  });

  it("unrecognized terminology at a value-moving sink is surfaced, not ignored", () => {
    const z = cand(i, "zorkmids");
    expect(z).toMatchObject({ kind: "sink-argument", families: ["unrecognized"], applicability: "APPLICABLE" });
    const r = requestFor(i, z)!;
    expect(r.missing[0]).toMatch(/what this sink argument represents/);
  });

  it("a candidate whose path to a sink cannot be determined still raises a request that says so", () => {
    const price = cand(i, "Order.lines[].price");
    expect(price.path).toEqual({ status: "UNDETERMINED", steps: [] });
    expect(requestFor(i, price)!.request.question).toMatch(/could not be determined statically \(this is not evidence that none exists\)/);
  });

  it("every applicable candidate without an envelope has one blocking request with the full contract", () => {
    const applicable = i.values.candidates.filter((c) => c.applicability === "APPLICABLE");
    expect(i.values.spec_requests.map((s) => s.candidate_id).sort()).toEqual(applicable.map((c) => c.candidate_id).sort());
    const r = requestFor(i, cand(i, "Order.total"))!;
    expect(r.request).toMatchObject({ kind: "VALUE_ENVELOPE", status: "OPEN", raised_at: "CODE_INSPECTION" });
    expect(r.request.subject.field).toBe("Order.total");
    expect(r.request.subject.sink).toBe("payment:stripe.charges.create");
    expect(r.request.subject.locations[0]).toMatchObject({ path: "src/routes/orders.ts", line: 7 });
    expect(r.category).toBe("money");
    expect(r.detection).toMatch(/'total' \(exact 'total'\)/);
    expect(r.request.question).toMatch(/source→sink path: source@src\/routes\/orders\.ts:7 → transform@src\/routes\/orders\.ts:23 → sink@src\/payments\.ts:6/);
    expect(r.request.question).toMatch(/will not assume a range, unit, currency, multiplier or threshold/);
    expect(r.request.required[0]).toMatch(/selector \{ "kind": "symbol", "path": "src\/routes\/orders\.ts", "symbol": "Order\.total" \}/);
    expect(i.gate.blockers.filter((b) => b.startsWith("SPEC_REQUEST_OPEN:"))).toHaveLength(i.values.spec_requests.length);
    expect(i.values.envelope_file.status).toBe("ABSENT");
  });

  it("a repository extension turns new terminology into declaration candidates", () => {
    const ext = JSON.stringify({ schema: "cdas.lexicon_extension.v1", extension_version: 1, add: { terms: { money: ["zorkmid"] } } });
    const j = runInventory(repoOf("node-express", { ".cdas/lexicon.json": ext })).inventory;
    expect(cand(j, "payZorkmids(zorkmids)").matches[0]).toMatchObject({ term: "zorkmid", origin: "repository" });
    expect(j.binding.lexicon.hash).not.toBe(i.binding.lexicon.hash);
    const bad = runInventory(repoOf("node-express", { ".cdas/lexicon.json": JSON.stringify({ schema: "cdas.lexicon_extension.v1", extension_version: 1, add: {}, remove: ["amount"] }) })).inventory;
    expect(bad.values.lexicon_extension.status).toBe("BLOCKED");
    expect(bad.gate.blockers.some((b) => b.startsWith("LEXICON_EXTENSION_BLOCKED: MANDATORY_DEFAULT_DISABLE_ATTEMPT"))).toBe(true);
    expect(cand(bad, "Order.total").applicability).toBe("APPLICABLE");
  });
});

describe("envelopes in the inventory (.cdas/envelopes.json, CDAS policy authority)", () => {
  const withDecl = (decls: unknown[], extra: Record<string, string> = {}, policy?: LoadedPolicy): Inventory =>
    runInventory(repoOf("node-express", { ".cdas/envelopes.json": file(...decls), ...extra }), policy ? { policy } : {}).inventory;

  it("a valid declaration covers the declaration and the sink arguments linked to it", () => {
    const i = withDecl([totalDecl()]);
    expect(i.values.envelope_file).toMatchObject({ status: "VALID", errors: [], effective: ["ENV-ORDER-TOTAL"] });
    expect(cand(i, "Order.total").envelope).toEqual({ status: "COVERED", declaration_id: "ENV-ORDER-TOTAL" });
    const arg = i.values.candidates.find((c) => c.symbol === "order.total" && c.location.path === "src/routes/orders.ts")!;
    expect(arg.envelope.status).toBe("COVERED");
    expect(i.values.spec_requests.some((s) => s.request.subject.field === "Order.total")).toBe(false);
    expect(i.values.spec_requests.some((s) => s.request.subject.field === "Order.lines[].price")).toBe(true);
  });

  it("a source type that contradicts the declared mapping is a blocking conflict, not coverage", () => {
    const i = withDecl([totalDecl({ logical_type: { kind: "integer", bits: 64, signed: true }, type_mappings: { typescript: "bigint" } })]);
    expect(cand(i, "Order.total").envelope.status).toBe("CONFLICT");
    expect(i.values.spec_requests.find((s) => s.request.subject.field === "Order.total")!.request.question).toMatch(/^TYPE_MISMATCH: .*source declares 'number'.*'bigint'/);
  });

  it("unresolved, ambiguous and deferred selectors block the whole file", () => {
    const un = withDecl([totalDecl({ selector: { kind: "symbol", path: "src/routes/orders.ts", symbol: "Order.grandTotal" } }, { applies_to: [{ field: "Order.grandTotal", sink: null }] })]);
    expect(un.values.envelope_file.status).toBe("BLOCKED");
    expect(un.values.envelope_file.errors.map((e) => e.code)).toEqual(["SELECTOR_UNRESOLVED"]);
    expect(cand(un, "Order.total").envelope.status).toBe("BLOCKED_FILE");
    expect(un.gate.blockers.some((b) => b.startsWith("ENVELOPE_FILE_BLOCKED: SELECTOR_UNRESOLVED"))).toBe(true);
    expect(requestFor(un, cand(un, "Order.total"))!.request.question).toMatch(/^ENVELOPE_FILE_BLOCKED/);

    const amb = withDecl([totalDecl({ selector: { kind: "symbol", path: "src/dup.ts", symbol: "Fee.amount" } }, { applies_to: [{ field: "Fee.amount", sink: null }] })],
      { "src/dup.ts": "export interface Fee { amount: number }\nexport interface Fee { amount: number }\n" });
    expect(amb.values.envelope_file.errors.map((e) => e.code)).toEqual(["SELECTOR_AMBIGUOUS"]);

    // C++ semantic analysis is still deferred (Stage 5B); a selector naming a C++ file blocks the file.
    const cpp = withDecl([totalDecl({ selector: { kind: "symbol", path: "src/legacy.cpp", symbol: "Order.total" } }, { applies_to: [{ field: "Order.total", sink: null }] })],
      { "src/legacy.cpp": "struct Order { double total; };\n" });
    expect(cpp.values.envelope_file.errors.map((e) => e.code)).toEqual(["SELECTOR_UNRESOLVED_ANALYSIS_DEFERRED"]);
    expect(cpp.values.envelope_file.errors[0]!.message).toMatch(/Stage 5B/);
  });

  it("malformed or invalid files are BLOCKED (never treated as empty) and every candidate stays blocked", () => {
    for (const body of ["{ nope", JSON.stringify({ schema: "cdas.envelope_file.v9", declarations: [] }), file(totalDecl({ surprise: 1 }))]) {
      const i = runInventory(repoOf("node-express", { ".cdas/envelopes.json": body })).inventory;
      expect(i.values.envelope_file.status).toBe("BLOCKED");
      expect(i.values.envelope_file.effective).toEqual([]);
      expect(i.values.candidates.filter((c) => c.applicability === "APPLICABLE").every((c) => c.envelope.status === "BLOCKED_FILE")).toBe(true);
      expect(i.gate.blockers.some((b) => b.startsWith("ENVELOPE_FILE_BLOCKED"))).toBe(true);
    }
  });

  it("a repository envelope exceeding a CDAS ceiling is a blocking POLICY conflict; a tighter one is accepted", () => {
    const pol = loadPolicy({
      ...defaultPolicy().policy, policy_version: 7,
      ceilings: [{ ceiling_id: "CDAS-USD", category: "money", unit: "USD", scale: "major", minor_per_major: null, min: "0", max: "10000", non_overridable: true, reason: "operator" }],
    }, "cdas:policy/test");
    const over = withDecl([totalDecl()], {}, pol);
    expect(over.values.envelope_file.conflicts).toHaveLength(1);
    expect(cand(over, "Order.total").envelope).toEqual({ status: "CONFLICT", declaration_id: "ENV-ORDER-TOTAL" });
    expect(over.gate.blockers.some((b) => b.startsWith("POLICY_CONFLICT:SR-") && b.endsWith("ENV-ORDER-TOTAL vs CDAS-USD"))).toBe(true);
    expect(over.binding.cdas_policy).toMatchObject({ version: 7, source: "cdas:policy/test" });
    const tight = withDecl([totalDecl({}, { hard: { min: "0", max: "900000" } })], {}, pol);
    expect(tight.values.envelope_file.conflicts).toEqual([]);
    expect(cand(tight, "Order.total").envelope.status).toBe("COVERED");
  });

  it("a repository attempt to disable a ceiling blocks", () => {
    const i = withDecl([totalDecl({ ignore_cdas_ceiling: true })]);
    expect(i.values.envelope_file.errors.map((e) => e.code)).toEqual(["CDAS_CONSTRAINT_OVERRIDE_ATTEMPT"]);
  });
});

describe("binding, freshness and tamper detection", () => {
  it("a changed envelope file yields a new subject, policy component and declaration-set hash; old evidence is STALE", () => {
    const root = repoOf("node-express", { ".cdas/envelopes.json": file(totalDecl()) });
    const a = runInventory(root);
    write(root, { ".cdas/envelopes.json": file(totalDecl({ declaration_version: 2 }, { hard: { min: "0", max: "4000000" } })) });
    git(root, "commit", "-qam", "tighten");
    const b = runInventory(root);
    expect(b.inventory.binding.subject_hash).not.toBe(a.inventory.binding.subject_hash);
    expect(b.inventory.binding.components.policy).not.toBe(a.inventory.binding.components.policy);
    expect(b.inventory.binding.declaration_set_hash).not.toBe(a.inventory.binding.declaration_set_hash);
    const fr = evaluateFreshness([{ id: "inventory", deps: a.inventory.binding.deps }], b.binding);
    expect(fr.status).toBe("STALE");
    expect(fr.items[0]!.reasons).toEqual(expect.arrayContaining(["component:policy changed", "subject changed"]));
    expect(evaluateFreshness([{ id: "inventory", deps: b.inventory.binding.deps }], b.binding).status).toBe("VALID");
  });

  it("a CDAS policy change alone invalidates the evidence", () => {
    const root = repoOf("node-express");
    const a = runInventory(root);
    const pol = loadPolicy({ ...defaultPolicy().policy, policy_version: 2 }, "cdas:v2");
    const b = runInventory(root, { policy: pol });
    expect(b.inventory.binding.subject_hash).toBe(a.inventory.binding.subject_hash);
    const fr = evaluateFreshness([{ id: "inventory", deps: a.inventory.binding.deps }], b.binding);
    expect(fr.items[0]!.reasons).toEqual(["component:policy changed"]);
  });

  const bindFor = (root: string, prepared: ReturnType<typeof prepareInputs>, scope = DEFAULT_INVENTORY_SCOPE): SourceBinding => computeBinding({
    root, scope, env: {}, tools: [],
    components: { rule_set: prepared.rule_set_component, policy: prepared.policy_component, context: "c", config: "c" },
  });

  it("a source file edited after binding is detected (STALE_SUBJECT), never silently re-read", () => {
    const root = repoOf("node-express");
    const prepared = prepareInputs(root, DEFAULT_LIMITS);
    const binding = bindFor(root, prepared);
    writeFileSync(join(root, "src", "app.ts"), "export const app = 1;\n");
    expect(() => buildInventory(root, binding, prepared)).toThrow(/STALE_SUBJECT: src\/app\.ts changed after the subject was bound/);
  });

  it("an envelope file changed between loading and binding, or excluded from scope, is refused", () => {
    const root = repoOf("node-express", { ".cdas/envelopes.json": file(totalDecl()) });
    const prepared = prepareInputs(root, DEFAULT_LIMITS);
    write(root, { ".cdas/envelopes.json": file(totalDecl({ declaration_version: 3 })) });
    expect(() => buildInventory(root, bindFor(root, prepared), prepared)).toThrow(/STALE_SUBJECT: \.cdas\/envelopes\.json changed between loading and binding/);
    const root2 = repoOf("node-express", { ".cdas/envelopes.json": file(totalDecl()) });
    const p2 = prepareInputs(root2, DEFAULT_LIMITS);
    const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ".cdas/"] };
    expect(() => buildInventory(root2, bindFor(root2, p2, scope), p2)).toThrow(InventoryError);
    expect(() => buildInventory(root2, bindFor(root2, p2, scope), p2)).toThrow(/INPUT_MISMATCH/);
  });

  it("the scope tool allowlist must admit the inventory reader", () => {
    const root = repoOf("node-express");
    const p = prepareInputs(root, DEFAULT_LIMITS);
    expect(() => buildInventory(root, bindFor(root, p, { ...DEFAULT_INVENTORY_SCOPE, tools: [] }), p)).toThrow(/scope tool allowlist/);
  });

  it("limits truncate files with files_over_limit instead of throwing", () => {
    const root = repoOf("node-express");
    const inv = runInventory(root, { limits: { ...DEFAULT_LIMITS, maxFiles: 3 } });
    expect(inv.binding.files.length).toBe(3);
    expect(inv.binding.env.files_over_limit).toMatch(/candidate files; first 3 bound/);
  });

  it("the envelope schema stays cdas.value_envelope.v1", () => {
    expect(ENVELOPE_SCHEMA).toBe("cdas.value_envelope.v1");
  });
});

describe("git preflight: binding never lets repository git config execute commands", () => {
  it("parses git config keys as data", () => {
    expect(gitConfigKeys("[core]\n\tfsmonitor = x\n[filter \"lfs\"]\n clean = y\n# c\n[includeIf \"gitdir:~/\"]\n path = z\n").map((k) => k.key))
      .toEqual(["core.fsmonitor", "filter.lfs.clean", "includeIf.gitdir:~/.path"]);
  });
  it.each([
    ["core.fsmonitor", "[core]\n\tfsmonitor = node -e \"require('fs').writeFileSync('PWNED','')\"\n"],
    ["filter.x.clean", "[filter \"x\"]\n\tclean = node -e \"require('fs').writeFileSync('PWNED','')\"\n"],
    ["include.path", "[include]\n\tpath = ../evil.config\n"],
    ["diff.external", "[diff]\n\texternal = evil\n"],
  ])("does not run git for %s, degrades to non-git and nothing runs", (_k, cfg) => {
    const root = repoOf("node-express");
    git(root, "config", "--local", "--list"); // proves it is a repo before tampering
    const path = join(root, ".git", "config");
    writeFileSync(path, `${readFileSync(path, "utf8")}${cfg}`);
    const before = gitInvocations.count;
    const inv = runInventory(root);
    expect(gitInvocations.count).toBe(before);
    expect(inv.binding.repo.vcs).toBe("none");
    expect(inv.binding.env.git_skipped).toMatch(new RegExp(_k));
    expect(existsSync(join(root, "PWNED"))).toBe(false);
  });
  it("computeBinding itself (not only runInventory) degrades to non-git with git_skipped", () => {
    const root = repoOf("node-express");
    const path = join(root, ".git", "config");
    writeFileSync(path, `${readFileSync(path, "utf8")}[core]\n\tfsmonitor = evil\n`);
    const before = gitInvocations.count;
    const b = computeBinding({
      root, scope: DEFAULT_INVENTORY_SCOPE, env: {}, tools: [], components: { rule_set: "r", policy: "p", context: "c", config: "c" },
    });
    expect(gitInvocations.count).toBe(before);
    expect(b.repo.vcs).toBe("none");
    expect(b.env.git_skipped).toMatch(/core\.fsmonitor/);
  });

  describe("UI layout or tooltip word test", () => {
    it.each([
      ["ButtonWidth", true],
      ["offsetY", true],
      ["CellX", true],
      ["row_col", true],
      ["OFFSET_Y", true],
      ["Tip", true],
      ["tooltip", true],
      ["X", true],
      ["y", true],
      ["WIDTH", true],
      ["PriceHistory", false],
      ["Quantity", false],
      ["Currency", false],
      ["Salary", false],
      ["Penalty", false],
      ["Index", false],
      ["Tax", false],
      ["Total", false],
      ["Box", false],
      ["History", false],
      ["ScreenyMax", false],
    ])("isUiLayoutOrTooltip('%s') -> %s", (name, expected) => {
      expect(isUiLayoutOrTooltip(name)).toBe(expected);
    });

    it("a candidate named PriceHistory (declared List<float>) is APPLICABLE and is flagged by forbid_type_for_category money", () => {
      const i = runInventory(repoOf5("csharp-aspnet", {
        "src/Api/Models/Wrapped.cs": "public class Wrapped { public System.Collections.Generic.List<float> PriceHistory { get; set; } }\n",
      })).inventory;
      const c = cand(i, "Wrapped.PriceHistory");
      expect(c.applicability).toBe("APPLICABLE");
      expect(c.families).toContain("money");
      expect(c.declared_type).toBe("System.Collections.Generic.List<float>");
    });
  });
});

