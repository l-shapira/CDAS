import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { NUCLEI_TEMPLATES } from "@cdas/adversary";
import { prepareOwasp } from "../src/adversary.js";

const SCRATCH = testTempPath(import.meta.url, "mcp-tests");
mkdirSync(SCRATCH, { recursive: true });
const failFetch = () => Promise.reject(new Error("offline"));

describe("Stage 16a cdas_run_adversarial: OWASP assets follow the downloads setting", () => {
  it("never: nothing is fetched and the note says which tools do not run, while the review goes on", async () => {
    const notes = await prepareOwasp(mkdtempSync(join(SCRATCH, "c-")), "never", true, failFetch);
    expect(notes.join(" ")).toContain("downloads setting is never");
    expect(notes.join(" ")).toContain(NUCLEI_TEMPLATES.tag);
  });
  it("ask_each_time without approval: lists exactly what would be fetched (URL and pin) and asks for approve_download", async () => {
    const notes = await prepareOwasp(mkdtempSync(join(SCRATCH, "c-")), "ask_each_time", false, failFetch);
    expect(notes.join(" ")).toMatch(/^AWAITING_APPROVAL: /);
    expect(notes.join(" ")).toContain(NUCLEI_TEMPLATES.url);
    expect(notes.join(" ")).toContain(NUCLEI_TEMPLATES.tree_sha256);
  });
  it("registry_only is treated like ask_each_time (GitHub is not a package registry)", async () => {
    expect((await prepareOwasp(mkdtempSync(join(SCRATCH, "c-")), "registry_only", false, failFetch)).join(" ")).toContain("AWAITING_APPROVAL");
  });
  it("approved: the fetch runs, and a failure is recorded, never thrown", async () => {
    const notes = await prepareOwasp(mkdtempSync(join(SCRATCH, "c-")), "ask_each_time", true, failFetch);
    expect(notes.join(" ")).toContain("download failed: offline");
  });
  it("approved: ignores and deletes existing template files before fetching again", async () => {
    const root = mkdtempSync(join(SCRATCH, "c-"));
    const old = join(root, "nuclei-templates", NUCLEI_TEMPLATES.commit, "http");
    mkdirSync(old, { recursive: true });
    writeFileSync(join(old, "stale.yaml"), "stale");
    let calls = 0;
    const notes = await prepareOwasp(root, "ask_each_time", true, async () => { calls++; throw new Error("offline"); });
    expect(calls).toBe(1);
    expect(notes.join(" ")).toContain("download failed: offline");
    expect(existsSync(join(root, "nuclei-templates", NUCLEI_TEMPLATES.commit))).toBe(false);
  });
  it("no cache root: Nuclei cannot have its templates and the note says how to set one", async () => {
    expect((await prepareOwasp(undefined, "never", false, failFetch)).join(" ")).toContain("no CDAS cache root is set");
  });
});
