import { testTempPath } from "../../store/test/helpers.js";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { fetchWindowsNugetPackages, stageWindowsNugetFeed, type NugetFetcher } from "../src/env-windows-nuget.js";

const SCRATCH = testTempPath(import.meta.url, "windows-nuget-tests");
mkdirSync(SCRATCH, { recursive: true });

const bytes = Buffer.from("not really a nupkg, but the hash is what is checked");
const sha512 = createHash("sha512").update(bytes).digest("hex");
const pkg = { name: "Newtonsoft.Json", version: "13.0.4", url: "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.4/newtonsoft.json.13.0.4.nupkg", sha512 };
const serve = (body: Buffer, seen: string[] = []): NugetFetcher => async (url) => { seen.push(url); return { ok: true, status: 200, arrayBuffer: async () => body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength) as ArrayBuffer }; };

describe("Windows NuGet offline feed", () => {
  it("downloads a locked package, checks its SHA-512, caches it and stages it into the feed", async () => {
    const cache = mkdtempSync(join(SCRATCH, "cache-"));
    const seen: string[] = [];
    const r = await fetchWindowsNugetPackages([pkg, pkg], cache, serve(bytes, seen));
    expect(r).toMatchObject({ status: "FETCHED", fetched: 1, reused: 0, reasons: [] });
    expect(seen).toEqual([pkg.url]);
    const ws = mkdtempSync(join(SCRATCH, "ws-"));
    expect(stageWindowsNugetFeed(ws, cache, [pkg])).toBe(1);
    expect(readFileSync(join(ws, ".nuget", "feed", "newtonsoft.json.13.0.4.nupkg"))).toEqual(bytes);
    const again = await fetchWindowsNugetPackages([pkg], cache, async () => { throw new Error("must not download again"); });
    expect(again).toMatchObject({ status: "FETCHED", fetched: 0, reused: 1 });
  });

  it("discards a package whose hash does not match the lock and caches nothing", async () => {
    const cache = mkdtempSync(join(SCRATCH, "cache-"));
    const r = await fetchWindowsNugetPackages([pkg], cache, serve(Buffer.from("tampered")));
    expect(r.status).toBe("FETCH_FAILED");
    expect(r.reasons.join(" ")).toContain("does not match the hash in the lock file");
    expect(existsSync(join(cache, "packages", "nuget", `${sha512}.nupkg`))).toBe(false);
  });

  it("refuses a URL outside api.nuget.org without making a request", async () => {
    const cache = mkdtempSync(join(SCRATCH, "cache-"));
    const seen: string[] = [];
    const r = await fetchWindowsNugetPackages([{ ...pkg, url: "https://example.com/x.nupkg" }], cache, serve(bytes, seen));
    expect(r.status).toBe("FETCH_FAILED");
    expect(r.reasons.join(" ")).toContain("outside api.nuget.org");
    expect(seen).toEqual([]);
  });

  it("reports a failed download in plain words", async () => {
    const cache = mkdtempSync(join(SCRATCH, "cache-"));
    const r = await fetchWindowsNugetPackages([pkg], cache, async () => ({ ok: false, status: 503, arrayBuffer: async () => new ArrayBuffer(0) }));
    expect(r).toMatchObject({ status: "FETCH_FAILED" });
    expect(r.reasons.join(" ")).toContain("HTTP 503");
  });
});
