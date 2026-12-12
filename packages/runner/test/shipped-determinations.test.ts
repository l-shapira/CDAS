import { testTempPath } from "../../store/test/helpers.js";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadDeterminations, loadShippedDeterminations, shippedDeterminationsDir } from "../src/advisory-determination.js";

const TMP = testTempPath(import.meta.url, "shipped-det-tests");
const at = (iso: string) => ({ nowIso: () => iso } as never);
const ID = "trivy-0.76.0-GO-2026-4919";

describe("determinations shipped with CDAS", () => {
  const dirs: string[] = [];
  const copyShipped = (): string => {
    mkdirSync(TMP, { recursive: true });
    const d = mkdtempSync(join(TMP, "d-"));
    dirs.push(d);
    cpSync(shippedDeterminationsDir(), d, { recursive: true });
    return d;
  };
  afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

  it("loads the maintainer's Trivy determination with no signature", () => {
    const det = JSON.parse(readFileSync(join(shippedDeterminationsDir(), `${ID}.json`), "utf8")) as { created_at: string };
    const r = loadShippedDeterminations({ clock: at(det.created_at) });
    expect(r.rejected).toEqual([]);
    expect(r.verified.map((v) => v.determination.determination_id)).toEqual([ID]);
    expect(r.verified[0]!.origin).toBe("SHIPPED");
    const all = loadDeterminations({ clock: at(det.created_at) });
    expect(all.verified.map((v) => v.determination.determination_id)).toContain(ID);
  });

  it("stops applying when an evidence file changes, when it expires, or when evidence points outside the folder", () => {
    const base = JSON.parse(readFileSync(join(shippedDeterminationsDir(), `${ID}.json`), "utf8")) as { created_at: string; expires_at: string };
    const dir = copyShipped();
    expect(loadShippedDeterminations({ dir, clock: at(base.created_at) }).verified.length).toBe(1);

    writeFileSync(join(dir, "evidence", "osv-GO-2026-4919.json"), "{}");
    const changed = loadShippedDeterminations({ dir, clock: at(base.created_at) });
    expect(changed.verified).toEqual([]);
    expect(changed.rejected[0]!.reasons.join(" ")).toContain("no longer hashes");

    const fresh = copyShipped();
    const late = loadShippedDeterminations({ dir: fresh, clock: at(new Date(Date.parse(base.expires_at) + 1000).toISOString()) });
    expect(late.verified).toEqual([]);
    expect(late.rejected[0]!.reasons.join(" ")).toContain("expired");

    const out = copyShipped();
    const file = join(out, `${ID}.json`);
    const j = JSON.parse(readFileSync(file, "utf8")) as { evidence: { path: string; sha256: string }[] };
    j.evidence[0]!.path = "../escape.json";
    writeFileSync(file, JSON.stringify(j));
    expect(loadShippedDeterminations({ dir: out, clock: at(base.created_at) }).rejected[0]!.reasons.join(" ")).toContain("inside the determinations folder");
  });

  it("refuses a shipped determination valid for more than one year", () => {
    const base = JSON.parse(readFileSync(join(shippedDeterminationsDir(), `${ID}.json`), "utf8")) as { created_at: string };
    const dir = copyShipped();
    const file = join(dir, `${ID}.json`);
    const j = JSON.parse(readFileSync(file, "utf8")) as { expires_at: string };
    j.expires_at = new Date(Date.parse(base.created_at) + 367 * 86_400_000).toISOString().replace(".000Z", "Z");
    writeFileSync(file, JSON.stringify(j));
    expect(loadShippedDeterminations({ dir, clock: at(base.created_at) }).rejected[0]!.reasons.join(" ")).toContain("validity exceeds 366 days");
  });
});
