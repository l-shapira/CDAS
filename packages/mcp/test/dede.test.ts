import { describe, expect, it } from "vitest";
import { readFileSync, writeFileSync } from "node:fs";
import { canonical, digest, exportBundle, loadBundle } from "@cdas/dede";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { captureReviewStage0, contextFor, currentDedeReview, dedeEnvironmentExport, dedeScope, documentFor, hostPlanningInputs, loadDede, publishDede, withDedeReview, dedePolicyIdentity, resolveExportedHostRequirements } from "../src/dede.js";
import { captureStage0 } from "../src/stage0.js";
import { DEFAULT_SANDBOX } from "@cdas/runner";
import { dispatchDedeCommand } from "../src/dede.js";

const files = { "package.json": JSON.stringify({ name: "fixture", version: "1.0.0", dependencies: { example: "^1.0.0" }, scripts: { test: "node --test --test-reporter=tap" } }),
  "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/example": { version: "1.0.0" } } }),
  "src/main.js": "export const value = 1;\n" };

describe("DEDE production CDAS integration", () => {
  it("captures repeated CMake target declarations as one requirement per target", async () => {
    const root = fixtureRepo({
      "CMakeLists.txt": ["project(example LANGUAGES CXX)", "if(USE_FIRST)", "add_library(branch app.cpp)",
        "elseif(USE_SECOND)", "add_library(branch app.cpp)", "else()", "add_library(branch app.cpp)", "endif()",
        "add_library(conflict app.cpp)", "add_library(conflict app.cpp)", "add_library(conflict app.cpp)"].join("\n"),
      "app.cpp": "int value() { return 1; }\n",
    });
    const intake = await captureReviewStage0(root);
    const repeated = intake.dede!.requirements.filter(requirement => requirement.id.startsWith("source-set:duplicate:"));
    expect(repeated).toHaveLength(2);
    for (const [target, required, lines] of [["branch", false, [3, 5, 7]], ["conflict", true, [9, 10, 11]]] as const) {
      const requirement = repeated.find(candidate => candidate.id === `source-set:duplicate:cmake:CMakeLists.txt:${target}`);
      expect(requirement).toMatchObject({ required, disposition: required ? "blocked" : "unresolved" });
      expect(requirement?.evidence.map(ref => ref.key)).toEqual(lines.map(line => `/line/${line}`));
    }
  });

  it("captures lowercase makefile settings and test targets", async () => {
    const root = fixtureRepo({
      makefile: "CXXFLAGS = -std=c++17\nall:\n\t$(CXX) $(CXXFLAGS) main.cpp -o demo\ncheck: all\n\t./demo\n",
      "main.cpp": "int main() { return 0; }\n",
    });
    const intake = await captureReviewStage0(root);
    const { units } = dedeEnvironmentExport(intake.dede!);
    expect(units.map(unit => unit.id)).toEqual(["make:makefile"]);
    expect(units[0]?.declarations).toEqual(expect.arrayContaining([
      expect.objectContaining({ path: "makefile", kind: "make.cxx_standard", value: "17" }),
      expect.objectContaining({ path: "makefile", kind: "make.test", value: "check" }),
    ]));
  });

  it("cold-loads configured optional replay criteria as pending host work without a reproduction claim", async () => {
    const root = fixtureRepo(files), intake = await captureReviewStage0(root), base = hostPlanningInputs();
    const inputs = { ...base, context: { ...base.context!, replay: { required: true, predicates: ["runtime.version", "locked-dependency-state"] } } };
    const document = documentFor(intake.dede!, inputs), storage = testTempPath(import.meta.url, "replay-interface");
    const review = { reviewId: "optional-replay", profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage };
    await withDedeReview(review, async () => {
      const saved = await publishDede(document, review.reviewId, root, storage);
      const loaded = await loadDede(saved.path, contextFor(document), saved.access);
      expect(loaded.bundle.document.plan.inputs.context?.replay).toEqual(inputs.context.replay);
      expect(loaded.bundle.document.reconciliation.limitations.some(value => value.includes("Host replay comparison pending"))).toBe(true);
      expect(loaded.bundle.document.reconciliation.observations).toEqual([]);
      expect(loaded.bundle.document.profile.coverage).toEqual(intake.dede!.coverage);
    });
  });
  it("honors explicit host remedy budgets, permanent attempts, denial and waivers without granting execution", async () => {
    const root = fixtureRepo(files), intake = await captureReviewStage0(root), inputs = hostPlanningInputs();
    const budget = { status: "available" as const, value: { identity: "review-budget", remainingActions: 1, maxAttemptsPerRequirement: 2, allowTransientRetry: true, approval: "required" as const } };
    const planned = documentFor(intake.dede!, inputs, [], { remedyPolicy: budget });
    expect(planned.reconciliation.proposals).toHaveLength(1);
    const proposal = planned.reconciliation.proposals[0]!;
    expect(proposal).toMatchObject({ kind: "provision-runtime", authority: "host-authorization-required", prerequisites: [] });
    expect(documentFor(intake.dede!, inputs, [], { remedyPolicy: { ...budget, value: { ...budget.value, approval: "denied" } } }).reconciliation.proposals).toEqual([]);
    const repeated = documentFor(intake.dede!, inputs, [], { remedyPolicy: budget, attempts: [{ requirement: proposal.requirement, state: proposal.state, classification: "permanent", action: "failed-host-attempt" }] });
    expect(repeated.reconciliation.proposals).toEqual([]);
    const waived = documentFor(intake.dede!, inputs, [], { remedyPolicy: budget, dispositions: [{ requirement: proposal.requirement, disposition: "waived", authority: "review-owner", reason: "Explicit acceptance of missing runtime" }] });
    expect(waived.reconciliation.proposals).toEqual([]);
    expect(waived.reconciliation.gaps.find(gap => gap.requirement === proposal.requirement)).toMatchObject({ disposition: "waived", authority: { value: { authority: "review-owner" } } });
  });
  it("rejects an incompatible exported platform and a dispatch without current review context before execution", async () => {
    const root = fixtureRepo(files), intake = await captureReviewStage0(root);
    const base = hostPlanningInputs();
    const document = documentFor(intake.dede!, { ...base, context: { ...base.context!, platform: { status: "available", value: { os: "windows", architecture: "x64" } } } });
    const storage = testTempPath(import.meta.url, "incompatible-platform");
    const review = { reviewId: "platform", profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage };
    const command = document.plan.recipes.flatMap(r => r.commands)[0]!;
    const input = { root, deny: [], authorized: true, completedPrerequisites: command.prerequisites, sandbox: { config: DEFAULT_SANDBOX, workspaceDir: root, workspaceManifestSha256: "not-used", timeoutMs: 1000, maxOutputBytes: 1000 } };
    const bundle = await withDedeReview(review, async () => {
      const saved = await publishDede(document, review.reviewId, root, storage);
      const { bundle } = await loadDede(saved.path, contextFor(document), saved.access);
      await expect(dispatchDedeCommand(bundle, command.id, input)).rejects.toThrow("different execution platform");
      return bundle;
    });
    await expect(dispatchDedeCommand(bundle, command.id, input)).rejects.toThrow("current authorized review");
  });
  it("projects legacy Stage 0 from the same bound source and preserves host applicability", async () => {
    const root = fixtureRepo(files);
    const legacy = captureStage0(root);
    const current = await captureReviewStage0(root);
    expect(current.schema).toBe("cdas.stage0_intake.v3");
    expect(current.source_binding_digest).toBe(legacy.source_binding_digest);
    expect(current.file_count).toBe(legacy.file_count);
    expect(current.application_profile).toEqual(legacy.application_profile);
    const facts = (value: typeof legacy) => value.declared_facts.map(f => ({ kind: f.kind, name: f.name, value: f.value, path: f.path, line: f.line, evidence: f.evidence })).sort((a, b) => canonical(a).localeCompare(canonical(b)));
    expect(facts(current)).toEqual(facts(legacy));
    expect(current.dede?.projects[0]?.commands[0]?.parser.status).toBe("available");
    expect(current.discovery_engine?.name).toBe("@cdas/dede");
    const repeated = await captureReviewStage0(root);
    expect(repeated.review_id).not.toBe(current.review_id);
    expect(repeated.source_binding_digest).toBe(current.source_binding_digest);
    expect(repeated.dede_export?.source_digest).toBe(current.dede_export?.source_digest);
    expect(repeated.dede_export?.scope_identity).toBe(current.dede_export?.scope_identity);
    expect(repeated.dede_export?.policy_identity).toBe(current.dede_export?.policy_identity);
    expect(repeated.dede_environment_export?.digest).toBe(current.dede_environment_export?.digest);
  });
  it("exports and cold-loads real production schemas under external host storage", async () => {
    const root = fixtureRepo(files); const intake = await captureReviewStage0(root);
    const document = documentFor(intake.dede!);
    const storage = testTempPath(import.meta.url, "dede-export");
    await withDedeReview({ reviewId: "review-a", profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage }, async () => {
    const saved = await publishDede(document, "review-a", root, storage);
    expect(saved.path.startsWith(root)).toBe(false);
    const loaded = await loadDede(saved.path, contextFor(document), saved.access);
    expect(loaded.bundle.document.plan.environmentId).toBe(document.plan.environmentId);
    const tampered = JSON.parse(readFileSync(saved.path, "utf8")); tampered.document.plan.recipes[0].cwd = "other";
    writeFileSync(saved.path, JSON.stringify(tampered));
    await expect(loadDede(saved.path, contextFor(document), saved.access)).rejects.toMatchObject({ code: "INTEGRITY_MISMATCH" });
    await expect(publishDede(document, "review-a", root, root)).rejects.toThrow("authorized review storage");
    });
  });
  it("retains explicit user mismatch through the production schema without a tested-default allowlist", async () => {
    const root = fixtureRepo({ ...files, "package.json": '{"engines":{"node":"20"}}' });
    const intake = await captureReviewStage0(root); const inputs = hostPlanningInputs({ node: "22.1.0" });
    const document = documentFor(intake.dede!, inputs); const context = contextFor(document);
    const exported = await exportBundle(document, context, { artifacts: { scopeIdentity: context.scopeIdentity, async read() { return { status: "absent", reason: "No attachments" }; } } });
    expect(exported.bundle.document.plan.recipes[0]?.runtime.selected).toBe("22.1.0");
    expect(exported.bundle.document.plan.recipes[0]?.runtime.mismatches).toHaveLength(1);
    expect(exported.bundle.document.plan.recipes[0]?.runtime.origin).toBe("user");
  });
  it("keeps nested and concurrent review profiles isolated and refuses mismatched scope", async () => {
    const [a, b] = await Promise.all([captureReviewStage0(fixtureRepo(files)), captureReviewStage0(fixtureRepo({ "package.json": "{}" }))]);
    const contextA = { reviewId: "a", profile: a.dede!, policyIdentity: dedePolicyIdentity() };
    const contextB = { reviewId: "b", profile: b.dede!, policyIdentity: dedePolicyIdentity() };
    await withDedeReview(contextA, async () => {
      expect(currentDedeReview()?.reviewId).toBe("a");
      await withDedeReview(contextB, async () => { await Promise.resolve(); expect(currentDedeReview()?.reviewId).toBe("b"); });
      expect(currentDedeReview()?.reviewId).toBe("a");
      const values = await Promise.all([withDedeReview(contextA, async () => { await Promise.resolve(); return currentDedeReview()?.reviewId; }), withDedeReview(contextB, async () => { await Promise.resolve(); return currentDedeReview()?.reviewId; })]);
      expect(values).toEqual(["a", "b"]);
    });
    expect(currentDedeReview()).toBeUndefined();
    const doc = documentFor(a.dede!); const context = contextFor(doc);
    const options = { artifacts: { scopeIdentity: context.scopeIdentity, async read() { return { status: "absent" as const, reason: "None" }; } } };
    const exported = await exportBundle(doc, context, options);
    await expect(loadBundle(exported.json, { ...context, scopeIdentity: digest(dedeScope(["src/**"])) }, options)).rejects.toMatchObject({ code: "BINDING_MISMATCH" });
  });
  it("uses host ecosystem collectors through bound byte reads without evaluating build configuration", async () => {
    const root = fixtureRepo({ "pyproject.toml": '[project]\nname="python"\nrequires-python=">=3.11"\n', "main.py": "raise Exception('must never run')\n",
      "native/CMakeLists.txt": 'project(native)\ninclude(dynamic.cmake)\nfind_package(Custom REQUIRED)\n', "native/main.cpp": "int main() {}" });
    const intake = await captureReviewStage0(root);
    expect(intake.dede?.projects.some(p => p.details?.ecosystem === "python")).toBe(true);
    expect(intake.dede?.projects.some(p => p.details?.ecosystem === "cpp")).toBe(true);
    expect(intake.dede?.collectorCoverage?.some(c => c.name === "cdas-static")).toBe(true);
  });
  it("resolves a conditional Windows header from exported host evidence and preserves cross-target uncertainty", async () => {
    const root = fixtureRepo({
      "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(native LANGUAGES CXX)\nadd_executable(native main.cpp)\n",
      "main.cpp": "#ifdef _WIN32\n#include <windows.h>\n#endif\nint main(){return 0;}\n",
    });
    const intake = await captureReviewStage0(root);
    const profile = intake.dede!;
    const original = profile.requirements.find(requirement => requirement.id.includes("cpp.windows_include"));
    expect(original).toBeTruthy();
    expect(original?.disposition).toBe("resolved");
    const simulated = (os: string) => ({
      ...profile,
      host: { ...profile.host!, properties: { ...profile.host!.properties, os: { status: "available" as const, value: { value: os, unit: null } } } },
      requirements: profile.requirements.map(requirement => requirement.id === original!.id ? { ...requirement, disposition: "unresolved" as const, reason: "Conditional declaration requires host context" } : requirement),
    });
    expect(resolveExportedHostRequirements(simulated("win32")).requirements.find(requirement => requirement.id === original!.id)).toMatchObject({
      disposition: "resolved", reason: expect.stringContaining("DEDE host observation"),
    });
    expect(resolveExportedHostRequirements(simulated("linux")).requirements.find(requirement => requirement.id === original!.id)?.disposition).toBe("unresolved");
    const baseSim = simulated("win32");
    const targetProject = profile.projects.find(project => project.id === original!.subject)!;
    const conflictingTarget = {
      ...baseSim,
      declarations: [
        ...(baseSim.declarations ?? []),
        { subject: targetProject.id, kind: "cmake.system_name", value: "Linux", context: "requirement" as const, evidenceClass: "declared" as const, collector: { name: "cdas-static", version: "test" }, source: targetProject.manifest, limitations: [] },
      ],
      projects: profile.projects.map(project => project.id === original!.subject ? { ...project, details: { ...project.details!, target: { os: ["linux"], cpu: [] } } } : project),
    };
    expect(resolveExportedHostRequirements(conflictingTarget).requirements.find(requirement => requirement.id === original!.id)?.disposition).toBe("unresolved");
  });
});
