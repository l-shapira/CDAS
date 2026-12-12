import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, readFileSync, readdirSync, symlinkSync, truncateSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { execFileSync } from "node:child_process";
import { digestBytes } from "@cdas/dede";
import { fixtureRepo, testTempPath } from "../../store/test/helpers.js";
import { captureReviewStage0, contextFor, dedePolicyIdentity, documentFor, loadDede, publishDede, withDedeReview } from "../src/dede.js";
import { readDedeBytes } from "../src/dede-storage.js";
import { configureRunLog, defaultLogDir, LOG_MAX_FILE_BYTES, logEvent, reviewLogSnapshot } from "../src/run-log.js";

async function fixture() {
  const root = fixtureRepo({ "package.json": "{}", "package-lock.json": '{"lockfileVersion":3,"packages":{}}' });
  const intake = await captureReviewStage0(root);
  const storage = testTempPath(import.meta.url, `exports-${Math.random().toString(16).slice(2)}`);
  const review = { reviewId: "review-a", profile: intake.dede!, policyIdentity: dedePolicyIdentity(), storage };
  return { root, storage, review, document: documentFor(intake.dede!) };
}
describe("DEDE publication ownership and bounded cold loading", () => {
  it("loads the published production schema and sidecars in a new Node process", async () => {
    const f = await fixture();
    const saved = await withDedeReview(f.review, () => publishDede(f.document, "review-a", f.root, f.storage));
    const module = new URL("../dist/dede.js", import.meta.url).href;
    const script = `import {loadDede,withDedeReview} from ${JSON.stringify(module)}; const input=JSON.parse(process.argv[1]); await withDedeReview(input.review,async()=>{const loaded=await loadDede(input.path,input.context,input.access); console.log(JSON.stringify({environmentId:loaded.bundle.document.plan.environmentId,artifacts:loaded.bundle.document.artifacts.length}));});`;
    const input = { path: saved.path, access: saved.access, context: contextFor(f.document), review: { reviewId: f.review.reviewId, profile: f.review.profile, policyIdentity: f.review.policyIdentity, storage: f.storage } };
    const output = execFileSync(process.execPath, ["--input-type=module", "-e", script, JSON.stringify(input)], { encoding: "utf8", timeout: 30000 });
    expect(JSON.parse(output)).toMatchObject({ environmentId: f.document.plan.environmentId });
    expect(JSON.parse(output).artifacts).toBeGreaterThan(0);
  });
  it("publishes self-contained sidecars; rejects missing, tampered, oversized and cross-review access", async () => {
    const f = await fixture(), bytes = Buffer.from("safe transcript");
    const artifact = { path: "attempts/stdout.txt", digest: digestBytes(bytes), bytes: bytes.length, mediaType: "text/plain", role: "output", required: true, sanitized: true, completeness: "complete" as const };
    const document = { ...f.document, artifacts: [artifact] };
    const artifacts = { scopeIdentity: f.review.profile.inventory.scopeIdentity, async read() { return { status: "available" as const, value: bytes }; } };
    await expect(publishDede(document, "review-a", f.root, f.storage, artifacts)).rejects.toThrow("authorized review");
    const saved = await withDedeReview(f.review, () => publishDede(document, "review-a", f.root, f.storage, artifacts));
    expect(existsSync(join(dirname(saved.path), artifact.path))).toBe(true);
    await withDedeReview(f.review, async () => {
      expect((await loadDede(saved.path, contextFor(document), saved.access)).bundle.document.artifacts).toContainEqual(artifact);
      await expect(loadDede(saved.path, { ...contextFor(document), maxBundleBytes: 10 }, saved.access)).rejects.toMatchObject({ code: "INVALID_INPUT" });
      await expect(loadDede(saved.path, contextFor(document), { ...saved.access, storage: dirname(f.storage) })).rejects.toThrow("authorized review");
      writeFileSync(join(dirname(saved.path), artifact.path), "tampered bytes!");
      await expect(loadDede(saved.path, contextFor(document), saved.access)).rejects.toMatchObject({ code: "INTEGRITY_MISMATCH" });
      unlinkSync(join(dirname(saved.path), artifact.path));
      await expect(loadDede(saved.path, contextFor(document), saved.access)).rejects.toMatchObject({ code: "ARTIFACT_UNAVAILABLE" });
    });
    await withDedeReview({ ...f.review, reviewId: "review-b" }, async () => {
      await expect(loadDede(saved.path, contextFor(document), saved.access)).rejects.toThrow("authorized review");
    });
  });
  it("rejects junction escape, leaves interrupted revisions unpublished, and isolates concurrent writers", async () => {
    const f = await fixture();
    await withDedeReview(f.review, async () => {
      const revisions = await Promise.all([publishDede(f.document, "review-a", f.root, f.storage), publishDede(f.document, "review-a", f.root, f.storage)]);
      expect(revisions[0]!.path).not.toBe(revisions[1]!.path);
      const outside = testTempPath(import.meta.url, "outside"); mkdirSync(outside, { recursive: true }); writeFileSync(join(outside, "value.txt"), "secret");
      const link = join(dirname(revisions[0]!.path), "escape"); symlinkSync(outside, link, "junction");
      expect(() => readDedeBytes(dirname(revisions[0]!.path), join(link, "value.txt"), 100)).toThrow(/symlink|junction/);
      const data = Buffer.from("a"), artifact = { path: "attempts/a.txt", digest: digestBytes(data), bytes: 1, mediaType: "text/plain", role: "output", required: true, sanitized: true, completeness: "partial" as const };
      let reads = 0;
      await expect(publishDede({ ...f.document, artifacts: [artifact] }, "review-a", f.root, f.storage, { scopeIdentity: f.review.profile.inventory.scopeIdentity, async read() { if (++reads > 1) throw new Error("interrupted"); return { status: "available", value: data }; } })).rejects.toThrow("interrupted");
      const reviewDir = join(f.storage, "dede/review-a");
      expect(readdirSync(reviewDir).filter(name => existsSync(join(reviewDir, name, "environment.json")))) .toHaveLength(2);
    });
  });
});

describe("review-scoped central diagnostic export", () => {
  it("keeps exported diagnostics after daily-log rotation and reports a full sink as partial", async () => {
    const f = await fixture(), central = join(f.storage, "rotating-central");
    mkdirSync(central, { recursive: true });
    const old = join(central, "2000-01-01.log"); writeFileSync(old, "old operational log");
    utimesSync(old, new Date("2000-01-01T00:00:00Z"), new Date("2000-01-01T00:00:00Z"));
    configureRunLog({ enabled: () => true, dir: () => central });
    try {
      await withDedeReview(f.review, async () => {
        logEvent("retained-review-event");
        expect(existsSync(old)).toBe(false);
        const today = readdirSync(central).find(name => name.endsWith(".log"))!;
        truncateSync(join(central, today), LOG_MAX_FILE_BYTES + 1);
        logEvent("sink-at-capacity");
        expect(reviewLogSnapshot(f.review.reviewId)).toMatchObject({ completeness: "partial" });
        expect(reviewLogSnapshot(f.review.reviewId).dropped).toBeGreaterThan(0);
        const saved = await publishDede(f.document, f.review.reviewId, f.root, f.storage);
        unlinkSync(join(central, today));
        const loaded = await loadDede(saved.path, contextFor(f.document), saved.access);
        expect(loaded.bundle.document.artifacts.find(a => a.role === "review-diagnostics")?.completeness).toBe("partial");
        const diagnostic = JSON.parse(readFileSync(join(dirname(saved.path), "diagnostics/review.json"), "utf8"));
        expect(JSON.stringify(diagnostic)).toContain("retained-review-event");
        expect(diagnostic.completeness).toBe("partial");
      });
    } finally { configureRunLog({ enabled: () => true, dir: () => defaultLogDir() }); }
  });
  it("isolates concurrent reviews, sanitizes nested fields, and records disabled, dropped and failed writes", async () => {
    const f = await fixture();
    configureRunLog({ enabled: () => true, dir: () => join(f.storage, "central") });
    try {
      await Promise.all(["a", "b"].map(reviewId => withDedeReview({ ...f.review, reviewId }, async () => {
        logEvent(`only-${reviewId}`, { nested: { password: "do-not-persist" }, url: "https://name:password@example.test/path" });
        await Promise.resolve();
        const snapshot = reviewLogSnapshot(reviewId), text = JSON.stringify(snapshot);
        expect(text).not.toContain("do-not-persist"); expect(text).not.toContain("name:password");
        expect(text).toContain(`only-${reviewId}`); expect(text).not.toContain(reviewId === "a" ? "only-b" : "only-a");
      })));
      configureRunLog({ enabled: () => false });
      await withDedeReview({ ...f.review }, async () => { logEvent("omitted"); expect(reviewLogSnapshot("review-a").completeness).toBe("disabled"); });
      mkdirSync(f.storage, { recursive: true }); const invalid = join(f.storage, "not-a-directory"); writeFileSync(invalid, "x");
      configureRunLog({ enabled: () => true, dir: () => invalid });
      await withDedeReview({ ...f.review }, async () => { logEvent("write-fails"); expect(reviewLogSnapshot("review-a").write_failures).toBeGreaterThan(0); });
    } finally { configureRunLog({ enabled: () => true, dir: () => defaultLogDir() }); }
  });
});
