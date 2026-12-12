import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CDAS_UNIFIED_SCANNER_IMAGE, DEFAULT_SANDBOX, OFFICIAL_SCANNER_MANIFESTS, probeSandbox } from "@cdas/runner";
import { GITLEAKS_PINNED_CONFIG, embeddedGoString, gitleaksPinnedConfigPath, gitleaksRuleBlocks, prepareGitleaksConfig } from "../src/gitleaks-pinned-config.js";

const SCRATCH = testTempPath(import.meta.url, "runner-tests");
mkdirSync(SCRATCH, { recursive: true });
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");
const pinned = readFileSync(gitleaksPinnedConfigPath());

describe("CDAS-pinned gitleaks config: the file", () => {
  it("is the pinned upstream v8.21.2 file, bound to the catalog's gitleaks binary", () => {
    expect(sha(pinned)).toBe(GITLEAKS_PINNED_CONFIG.sha256);
    expect(pinned.length).toBe(GITLEAKS_PINNED_CONFIG.bytes);
    expect(OFFICIAL_SCANNER_MANIFESTS["gitleaks"]!.binary!.sha256).toBe(GITLEAKS_PINNED_CONFIG.binarySha256);
    const r = gitleaksRuleBlocks(pinned.toString("utf8"));
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.rules).toHaveLength(GITLEAKS_PINNED_CONFIG.ruleCount);
  });

  it("prepare fails closed on a missing file, one altered byte, or another binary; succeeds only on the pin", () => {
    const dir = mkdtempSync(join(SCRATCH, "glprep-"));
    const ok = prepareGitleaksConfig({ configFile: gitleaksPinnedConfigPath(), scratchParent: dir, binarySha256: GITLEAKS_PINNED_CONFIG.binarySha256 });
    expect(ok).toMatchObject({ ok: true, ruleset: "gitleaks-default@v8.21.2", sha256: GITLEAKS_PINNED_CONFIG.sha256, mount: { target: "/opt/cdas-config" } });
    if (ok.ok) expect(sha(readFileSync(join(ok.mount.source, "gitleaks.toml")))).toBe(GITLEAKS_PINNED_CONFIG.sha256);
    const altered = join(dir, "altered.toml");
    const b = Buffer.from(pinned);
    b[b.indexOf("[[rules]]") + 2] = 0x52; // one byte
    writeFileSync(altered, b);
    expect(prepareGitleaksConfig({ configFile: altered, scratchParent: dir, binarySha256: GITLEAKS_PINNED_CONFIG.binarySha256 })).toMatchObject({ ok: false, reason: expect.stringMatching(/altered/) });
    expect(prepareGitleaksConfig({ configFile: join(dir, "none.toml"), scratchParent: dir, binarySha256: GITLEAKS_PINNED_CONFIG.binarySha256 })).toMatchObject({ ok: false, reason: expect.stringMatching(/cannot be read/) });
    expect(prepareGitleaksConfig({ configFile: gitleaksPinnedConfigPath(), scratchParent: dir, binarySha256: "0".repeat(64) })).toMatchObject({ ok: false, reason: expect.stringMatching(/verified equivalent only for binary/) });
  });

  it("refuses a relative scratch parent without creating a CWD-relative directory", () => {
    const result = prepareGitleaksConfig({ configFile: gitleaksPinnedConfigPath(), scratchParent: "relative-gitleaks-scratch", binarySha256: GITLEAKS_PINNED_CONFIG.binarySha256 });
    expect(result).toMatchObject({ ok: false, reason: expect.stringMatching(/scratch parent must be absolute/) });
  });

  it("rule blocks: a block without exactly one id, or a repeated id, is a problem, never skipped", () => {
    expect(gitleaksRuleBlocks('[[rules]]\ndescription = "x"\n').ok).toBe(false);
    expect(gitleaksRuleBlocks('[[rules]]\nid = "a"\n[[rules]]\nid = "a"\n').ok).toBe(false);
  });
});

/** Extract the gitleaks binary from the scanner image (no container is started). */
function binaryFromImage(): Buffer | null {
  const dir = mkdtempSync(join(SCRATCH, "glbin-"));
  const c = spawnSync("docker", ["create", CDAS_UNIFIED_SCANNER_IMAGE, "/bin/true"], { encoding: "utf8" });
  if (c.status !== 0) return null;
  const id = c.stdout.trim();
  try {
    const cp = spawnSync("docker", ["cp", `${id}:${OFFICIAL_SCANNER_MANIFESTS["gitleaks"]!.binary!.path}`, join(dir, "gitleaks")], { encoding: "utf8" });
    if (cp.status !== 0) return null;
  } finally {
    spawnSync("docker", ["rm", id], { encoding: "utf8" });
  }
  return readFileSync(join(dir, "gitleaks"));
}

const probe = await probeSandbox({ ...DEFAULT_SANDBOX, image: CDAS_UNIFIED_SCANNER_IMAGE });
const dockerIt = it.skipIf(!probe.available);

describe("CDAS-pinned gitleaks config: equivalence to the binary's built-in default rules (real image)", () => {
  dockerIt("the embedded default config is exactly the pinned file, compared rule by rule; partial matches are rejected", () => {
    const bin = binaryFromImage();
    expect(bin, "gitleaks binary extracted from the scanner image").not.toBeNull();
    expect(sha(bin!)).toBe(GITLEAKS_PINNED_CONFIG.binarySha256);

    const e = embeddedGoString(bin!, pinned);
    expect(e.ok, e.ok ? "" : e.reason).toBe(true);
    if (!e.ok) return;
    expect(sha(e.embedded)).toBe(GITLEAKS_PINNED_CONFIG.sha256);

    // Effective rules: the same preamble (title, global allowlist) and the same rules, in order, each block identical.
    const want = gitleaksRuleBlocks(pinned.toString("utf8"));
    const got = gitleaksRuleBlocks(e.embedded.toString("utf8"));
    expect(want.ok && got.ok).toBe(true);
    if (!want.ok || !got.ok) return;
    expect(got.preamble).toBe(want.preamble);
    expect(got.rules.map((r) => r.id)).toEqual(want.rules.map((r) => r.id));
    for (let i = 0; i < want.rules.length; i++) expect(got.rules[i]!.block, want.rules[i]!.id).toBe(want.rules[i]!.block);
    // No other TOML rule set hides elsewhere in the binary.
    expect(bin!.toString("latin1").match(/^\[\[rules\]\]$/gm)?.length).toBe(GITLEAKS_PINNED_CONFIG.ruleCount);

    // A subset (last rule dropped: a prefix of the embedded string) and a superset (one extra rule) are not equivalence.
    const lastRule = pinned.lastIndexOf("[[rules]]");
    const subset = embeddedGoString(bin!, pinned.subarray(0, lastRule));
    expect(subset.ok).toBe(false);
    const superset = embeddedGoString(bin!, Buffer.concat([pinned, Buffer.from('\n[[rules]]\nid = "cdas-extra"\nregex = \'\'\'x\'\'\'\n')]));
    expect(superset.ok).toBe(false);
  }, 120_000);
});
