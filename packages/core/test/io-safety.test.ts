import { describe, expect, it } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describeFetchFailure, describeFsFailure, fetchWithRetry, guardedCopyDir, guardedCopyFile, guardedFs, guardedMkdir, guardedRename, guardedWriteFile, setDefaultLogger, noopLogger, type Logger } from "../src/index.js";
import { testTempRoot } from "../../store/test/helpers.js";

function capture(): { events: { event: string; level: string | undefined }[]; restore: () => void } {
  const events: { event: string; level: string | undefined }[] = [];
  const logger: Logger = { event: (event, _f, level) => { events.push({ event, level }); } };
  setDefaultLogger(logger);
  return { events, restore: () => { setDefaultLogger(noopLogger); } };
}

function scratch(): string {
  const root = testTempRoot(import.meta.url);
  mkdirSync(root, { recursive: true });
  return mkdtempSync(join(root, "io-"));
}

const errno = (code: string): NodeJS.ErrnoException => Object.assign(new Error(code), { code });

describe("guardedFs", () => {
  it("retries a briefly locked file and logs each correction", () => {
    const c = capture();
    try {
      let calls = 0;
      const v = guardedFs("t.busy", "doing it", ["x"], () => { calls++; if (calls < 3) throw errno("EBUSY"); return "done"; });
      expect(v).toBe("done");
      expect(calls).toBe(3);
      expect(c.events.map((e) => e.event)).toEqual(["t.busy.corrected", "t.busy.corrected"]);
    } finally { c.restore(); }
  });

  it("fails with a sentence that says what, which path and what to do, and logs ERROR once", () => {
    const c = capture();
    try {
      expect(() => guardedFs("t.full", "writing a file", ["D:\\x"], () => { throw errno("ENOSPC"); })).toThrow(/disk is full while writing 'D:\\x'. Free space/);
      expect(c.events).toEqual([{ event: "t.full.failed", level: "ERROR" }]);
    } finally { c.restore(); }
  });

  it("describes the common codes in plain words", () => {
    expect(describeFsFailure("ENOENT", "copying", ["a", "b"], "")).toMatch(/was not found/);
    expect(describeFsFailure("EACCES", "copying", ["a"], "")).toMatch(/Close programs that hold the file/);
    expect(describeFsFailure("ENAMETOOLONG", "copying", ["a"], "")).toMatch(/CDAS_CACHE_ROOT/);
    expect(describeFsFailure("WEIRD", "copying", ["a"], "detail")).toMatch(/WEIRD.*detail/);
  });
});

describe("guarded file operations", () => {
  it("rename creates the missing destination folder and records the correction", () => {
    const c = capture();
    try {
      const dir = scratch();
      const from = join(dir, "a.part");
      writeFileSync(from, "hello");
      const to = join(dir, "deep", "er", "a.txt");
      guardedRename("t.rename", from, to);
      expect(readFileSync(to, "utf8")).toBe("hello");
      expect(c.events.some((e) => e.event === "t.rename.corrected" && e.level === "INFO")).toBe(true);
    } finally { c.restore(); }
  });

  it("rename refuses a missing source before trying, naming the file", () => {
    const c = capture();
    try {
      const dir = scratch();
      expect(() => guardedRename("t.nosrc", join(dir, "missing.part"), join(dir, "x"))).toThrow(/temporary file .* does not exist/);
      expect(c.events).toEqual([{ event: "t.nosrc.refused", level: "ERROR" }]);
    } finally { c.restore(); }
  });

  it("rename, copy and write refuse empty or non-text paths", () => {
    expect(() => guardedRename("t.bad", "", "x")).toThrow(/path was empty or not text/);
    expect(() => guardedCopyFile("t.bad2", undefined as unknown as string, "x")).toThrow(/path was empty or not text/);
    expect(() => guardedWriteFile("t.bad3", "", "x")).toThrow(/path was empty or not text/);
  });

  it("copy file and write file create the destination folder", () => {
    const dir = scratch();
    const src = join(dir, "s.txt");
    writeFileSync(src, "abc");
    guardedCopyFile("t.cp", src, join(dir, "n1", "n2", "d.txt"));
    expect(readFileSync(join(dir, "n1", "n2", "d.txt"), "utf8")).toBe("abc");
    guardedWriteFile("t.wr", join(dir, "w1", "w2", "f.txt"), "zzz");
    expect(readFileSync(join(dir, "w1", "w2", "f.txt"), "utf8")).toBe("zzz");
  });

  it("copy folder refuses a missing source and copies a real one", () => {
    const dir = scratch();
    expect(() => guardedCopyDir("t.nodir", join(dir, "nope"), join(dir, "to"))).toThrow(/source folder .* does not exist/);
    mkdirSync(join(dir, "from", "sub"), { recursive: true });
    writeFileSync(join(dir, "from", "sub", "f.txt"), "x");
    guardedCopyDir("t.dir", join(dir, "from"), join(dir, "to"));
    expect(existsSync(join(dir, "to", "sub", "f.txt"))).toBe(true);
  });

  it("mkdir creates nested folders and explains a file in the way", () => {
    const dir = scratch();
    guardedMkdir("t.mk", join(dir, "a", "b", "c"));
    expect(existsSync(join(dir, "a", "b", "c"))).toBe(true);
    writeFileSync(join(dir, "afile"), "x");
    expect(() => guardedMkdir("t.mk2", join(dir, "afile", "inner"))).toThrow(/creating a folder/);
  });
});

function response(status: number, body = "", headers: Record<string, string> = {}): Response {
  return new Response(body, { status, headers });
}

describe("fetchWithRetry", () => {
  const noSleep = async (): Promise<void> => {};

  it("returns a good answer on the first try and logs nothing", async () => {
    const c = capture();
    try {
      const r = await fetchWithRetry("t.f", "https://example.test/a", {}, { fetcher: async () => response(200, "ok"), sleep: noSleep });
      expect(await r.text()).toBe("ok");
      expect(c.events).toEqual([]);
    } finally { c.restore(); }
  });

  it("CORRECTS a busy server (503 then 200) and records each retry", async () => {
    const c = capture();
    try {
      let n = 0;
      const r = await fetchWithRetry("t.f503", "https://example.test/a", {}, { fetcher: async () => (++n < 3 ? response(503) : response(200, "fine")), sleep: noSleep });
      expect(r.status).toBe(200);
      expect(n).toBe(3);
      expect(c.events.filter((e) => e.event === "t.f503.corrected")).toHaveLength(2);
    } finally { c.restore(); }
  });

  it("does not retry a 404 or a redirect: they are answers, not faults", async () => {
    let n = 0;
    const r404 = await fetchWithRetry("t.f404", "https://example.test/a", {}, { fetcher: async () => { n++; return response(404); }, sleep: noSleep });
    expect(r404.status).toBe(404);
    expect(n).toBe(1);
    const r302 = await fetchWithRetry("t.f302", "https://example.test/a", { redirect: "manual" }, { fetcher: async () => response(302, "", { location: "https://example.test/b" }), sleep: noSleep });
    expect(r302.status).toBe(302);
  });

  it("CORRECTS a network error then succeeds", async () => {
    let n = 0;
    const r = await fetchWithRetry("t.fnet", "https://example.test/a", {}, { fetcher: async () => { if (++n < 2) throw Object.assign(new TypeError("fetch failed"), { cause: errno("ECONNRESET") }); return response(200, "back"); }, sleep: noSleep });
    expect(await r.text()).toBe("back");
  });

  it("after every try fails, throws a sentence that names the host and what to do, and logs ERROR once", async () => {
    const c = capture();
    try {
      const fetcher = async (): Promise<Response> => { throw Object.assign(new TypeError("fetch failed"), { cause: errno("ENOTFOUND") }); };
      await expect(fetchWithRetry("t.fdown", "https://nowhere.example.test/a", {}, { fetcher, sleep: noSleep, attempts: 3 })).rejects.toThrow(/nowhere\.example\.test: the name could not be looked up \(ENOTFOUND\)\. Check the internet connection and DNS/);
      expect(c.events.filter((e) => e.event === "t.fdown.failed")).toEqual([{ event: "t.fdown.failed", level: "ERROR" }]);
    } finally { c.restore(); }
  });

  it("returns the last retryable answer after the final try so the caller can read it", async () => {
    const r = await fetchWithRetry("t.fbusy", "https://example.test/a", {}, { fetcher: async () => response(503), sleep: noSleep, attempts: 2 });
    expect(r.status).toBe(503);
  });

  it("refuses an empty address", async () => {
    await expect(fetchWithRetry("t.fempty", "", {}, { sleep: noSleep })).rejects.toThrow(/no address was given/);
  });

  it("describes timeouts, refused connections and certificate problems", () => {
    expect(describeFetchFailure("https://h.test/x", Object.assign(new Error("t"), { name: "TimeoutError" }), 5000)).toMatch(/no complete answer within 5000 ms/);
    expect(describeFetchFailure("https://h.test/x", Object.assign(new TypeError("f"), { cause: errno("ECONNREFUSED") }), 5000)).toMatch(/refused the connection/);
    expect(describeFetchFailure("https://h.test/x", Object.assign(new TypeError("f"), { cause: errno("UNABLE_TO_VERIFY_LEAF_SIGNATURE") }), 5000)).toMatch(/will not skip the check/);
  });
});
