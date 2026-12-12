import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync, writeFileSync } from "node:fs";
import { digestBytes, type ArtifactReader, type Observation, type Profile } from "@cdas/dede";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { captureReviewStage0, contextFor, dedePolicyIdentity, documentFor, hostPlanningInputs, publishDede, withDedeReview } from "../src/dede.js";
import { loadRunManifest, publishRunManifest } from "../src/dede-run-manifest.js";
import { createReviewLog, reviewLogSnapshot, withReviewLog } from "../src/run-log.js";

let root: string, profile: Profile;
beforeAll(async () => {
  root = fixtureRepo({ "package.json": '{"name":"fixture","scripts":{"test":"node --test"}}', "test.cjs": "require('node:test').test('real fixture',()=>{});" });
  profile = (await captureReviewStage0(root)).dede!;
}, 120000);
let nonce = 0;
const within = async (test: (access: { reviewId: string; storage: string }) => Promise<void>) => {
  const access = { reviewId: `run-index-${nonce++}`, storage: testTempPath(import.meta.url, "exports") };
  return withDedeReview({ ...access, profile, policyIdentity: dedePolicyIdentity() }, () => test(access));
};
describe("all-part cold run evidence", () => {
  it("retains combined planner blockers in cold-derived required coverage", () => within(async access => {
    const base = hostPlanningInputs();
    const document = documentFor(profile, { ...base, execution: { version: "1.0.0", sourceDigest: profile.sourceDigest, provider: "coverage-test", projectChoices: {}, projects: [], profiles: [], requirements: [] } });
    expect(document.plan.execution!.unresolved.length).toBeGreaterThan(0);
    const saved = await publishDede(document, access.reviewId, root, access.storage);
    const reference = await publishRunManifest([{ group: "combined", status: "EXECUTED", reason: "No observations invented", initial: saved.path, final: saved.path }]);
    const diagnostics = createReviewLog(access.reviewId);
    const loaded = await withReviewLog(diagnostics, () => loadRunManifest(reference, access, contextFor(document)));
    const consumed = reviewLogSnapshot(access.reviewId).events.find(event => (event as { event?: string }).event === "dede.consumer.used") as { review_id: string; fields: { consumer: string; digest: string; validation: string } };
    expect(consumed).toMatchObject({ review_id: access.reviewId, fields: { consumer: "validated-run-manifest", digest: reference.digest, validation: "VERIFIED" } });
    expect(loaded.coverage.complete).toBe(false);
    expect(loaded.requiredGaps.some(gap => gap.id.startsWith("combined:combined:") && gap.disposition === "blocked")).toBe(true);
  }));
  it("keeps deferred later groups and unexecuted projects in incomplete coverage", () => within(async access => {
    const saved = await publishDede(documentFor(profile), access.reviewId, root, access.storage);
    const reference = await publishRunManifest([{ group: "first", status: "EXECUTED", reason: "No observation is invented", initial: saved.path, final: saved.path }, { group: "later", status: "DEFERRED", reason: "Engine unavailable" }]);
    const loaded = await loadRunManifest(reference, access, contextFor(documentFor(profile)));
    expect(loaded.parts).toHaveLength(2);
    expect(loaded.coverage).toMatchObject({ complete: false, missingParts: 1, executedActions: 0 });
    expect(loaded.actions.every(a => a.state === "not-tested")).toBe(true);
  }));
  it("independently validates a later bundle even when the first is intact", () => within(async access => {
    const first = await publishDede(documentFor(profile), access.reviewId, root, access.storage);
    const later = await publishDede(documentFor(profile), access.reviewId, root, access.storage);
    const reference = await publishRunManifest([{ group: "first", status: "EXECUTED", reason: "", initial: first.path, final: first.path }, { group: "later", status: "EXECUTION_FAILED", reason: "", initial: later.path, final: later.path }]);
    writeFileSync(later.path, "{}");
    await expect(loadRunManifest(reference, access, contextFor(documentFor(profile)))).rejects.toThrow("digest");
  }));
  it("derives requested and observed dependency/environment provenance from the published DEDE export", () => within(async access => {
    const document = documentFor(profile);
    const path = "execution/provenance.json";
    const payload = Buffer.from(JSON.stringify({ schema: "cdas.dede_execution_provenance.v1", sourceDigest: profile.sourceDigest,
      scopeIdentity: profile.inventory.scopeIdentity, policyIdentity: document.plan.inputs.policy.identity,
      requested: { dependencySource: "download_pinned", downloadPolicy: "registry_only", requestedToolchains: { node: "22.1.0" } },
      source: { repositoryDependencyFiles: [{ project: "node:package.json", file: { status: "available", value: { path: "package-lock.json", digest: "sha256:repo" } }, origin: "repository" }] },
      resolved: { generatedLocks: [{ lockfile: "npm-packages", sha256: "abc", generated_by: "CDAS" }] },
      observed: { imageDigests: ["sha256:image-observed"] } }));
    const artifact = { path, digest: digestBytes(payload), bytes: payload.length, mediaType: "application/json", role: "execution-dependency-environment-provenance", required: true, sanitized: true, completeness: "complete" as const };
    const artifacts: ArtifactReader = { scopeIdentity: profile.inventory.scopeIdentity, async read(requested) { return requested === path ? { status: "available", value: payload } : { status: "absent", reason: "No fixture artifact" }; } };
    const saved = await publishDede({ ...document, artifacts: [artifact] }, access.reviewId, root, access.storage, artifacts);
    const reference = await publishRunManifest([{ group: "fixture", status: "EXECUTION_FAILED", reason: "Fixture observation only", initial: saved.path, final: saved.path }]);
    expect(reference.environmentProvenance?.[0]).toMatchObject({ group: "fixture", value: {
      requested: { dependencySource: "download_pinned" }, source: { repositoryDependencyFiles: [{ origin: "repository" }] },
      resolved: { generatedLocks: [{ generated_by: "CDAS" }] }, observed: { imageDigests: ["sha256:image-observed"] },
    } });
    const loaded = await loadRunManifest(reference, access, contextFor(document));
    expect(loaded.environmentProvenance?.[0]?.digest).toBe(artifact.digest);
  }));
  it("reports a supported test action whose harness failed to start", () => within(async access => {
    const initial = documentFor(profile);
    const recipe = initial.plan.recipes[0]!;
    const command = recipe.commands.find(item => item.purpose === "test")!;
    const stamp = "2026-11-27T00:00:00.000Z";
    const unavailable = { status: "absent" as const, reason: "Fixture startup failure" };
    const attempt: Observation = {
      id: "fixture-attempt", sequence: 0, sourceDigest: profile.sourceDigest, scopeIdentity: profile.inventory.scopeIdentity,
      policyIdentity: initial.plan.inputs.policy.identity, environmentId: initial.plan.environmentId, recipeId: recipe.recipeId!,
      project: recipe.project, action: command.id, kind: "execution", outcome: "failed", command: { status: "available", value: command },
      cwd: command.cwd, executor: "fixture", startedAt: stamp, endedAt: stamp, durationMs: 0, exitCode: null, signal: null,
      artifacts: [], output: { completeness: "complete", capBytes: 1, capturedBytes: 0 },
      properties: { "process.outcome": { status: "available", value: "SPAWN_ERROR" } }, environment: {},
      controls: unavailable, acquisition: unavailable, hostResults: unavailable,
    };
    const first = await publishDede(initial, access.reviewId, root, access.storage);
    const final = await publishDede(documentFor(profile, hostPlanningInputs(), [attempt]), access.reviewId, root, access.storage);
    const evidence = await publishRunManifest([{ group: "fixture", status: "EXECUTION_FAILED", reason: "Fixture harness did not start", initial: first.path, final: final.path }]);
    expect(evidence.runtimeCoverage?.[0]).toMatchObject({ status: "TEST_FAILED_TO_START", entryPoints: 1, observedAttempts: 1, completedTests: 0 });
    const unsupported = await publishRunManifest([{ group: "fixture", status: "NEEDS_SPECIFICATION", reason: "No supported test target" }]);
    expect(unsupported.runtimeCoverage?.[0]).toMatchObject({ status: "NO_EXPORTED_TEST_ACTION", entryPoints: 0, observedAttempts: 0, completedTests: 0 });
  }));
  it("refuses initial and final bundles with the same plan from separate worker attempts", () => within(async access => {
    const document = documentFor(profile);
    const path = "execution/attempt.json";
    const publishAttempt = (id: string) => {
      const bytes = Buffer.from(JSON.stringify({ schema: "cdas.worker_attempt.v1", id }));
      const artifact = { path, digest: digestBytes(bytes), bytes: bytes.length, mediaType: "application/json",
        role: "worker-attempt-identity", required: true, sanitized: true, completeness: "complete" as const };
      const artifacts: ArtifactReader = { scopeIdentity: profile.inventory.scopeIdentity, async read() {
        return { status: "available", value: bytes };
      } };
      return publishDede({ ...document, artifacts: [artifact] }, access.reviewId, root, access.storage, artifacts);
    };
    const initial = await publishAttempt("first");
    const final = await publishAttempt("different");
    await expect(publishRunManifest([{ group: "worker", status: "EXECUTED", reason: "", initial: initial.path, final: final.path }]))
      .rejects.toThrow("different worker attempts");
  }));
  it("rejects forged completion even if a caller recalculates the outer manifest digest", () => within(async access => {
    const reference = await publishRunManifest([{ group: "required", status: "DEFERRED", reason: "Approval pending" }]);
    const forged = JSON.parse(readFileSync(reference.path, "utf8"));
    forged.coverage.complete = true;
    const bytes = Buffer.from(JSON.stringify(forged)); writeFileSync(reference.path, bytes);
    await expect(loadRunManifest({ ...reference, digest: digestBytes(bytes), complete: true }, access, contextFor(documentFor(profile)))).rejects.toThrow("coverage");
  }));
  it("rejects cross-review access and duplicate group denominators", () => within(async access => {
    const reference = await publishRunManifest([{ group: "required", status: "DEFERRED", reason: "" }]);
    await expect(loadRunManifest(reference, { ...access, reviewId: `${access.reviewId}-other` }, contextFor(documentFor(profile)))).rejects.toThrow();
    await expect(publishRunManifest([{ group: "same", status: "DEFERRED", reason: "" }, { group: "same", status: "DEFERRED", reason: "" }])).rejects.toThrow("denominator");
  }));
});
