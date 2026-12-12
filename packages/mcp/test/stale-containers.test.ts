import { describe, expect, it } from "vitest";
import { afterStaleContainerSweep, parseContainerList, selectStaleContainers, sweepStaleContainers } from "../src/stale-containers.js";

const list = [
  "000000000001\tcdas-db-companion-21164-7e\trunning\tdb-companion\t21164",
  "000000000002\tcdas-db-companion-9148-11\trunning\tdb-companion\t9148",
  "000000000003\tcdas-faucet-fetch-919dda866a\texited\tfetch-phase\t919",
  "000000000004\tcdas-faucet-proxy-919dda866a\trunning\tfetch-phase\t919",
  "000000000005\tcdas-4540-n91ykwngw-26-dbupdate\texited\tfeedface\t4540",
  "000000000006\tcdas-unmanaged-project-db\texited\t-\t-",
  "000000000007\tcdas-bad name\trunning\tdb-companion\t1",
  "",
].join("\n");

describe("stale container sweep", () => {
  it("parses only cdas-* names with a state and ignores everything else", () => {
    expect(parseContainerList(list).map((r) => r.name)).toEqual([
      "cdas-db-companion-21164-7e", "cdas-db-companion-9148-11", "cdas-faucet-fetch-919dda866a", "cdas-faucet-proxy-919dda866a", "cdas-4540-n91ykwngw-26-dbupdate", "cdas-unmanaged-project-db",
    ]);
  });

  it("removes companions of dead processes and exited cdas-* containers, keeps live ones and running helpers", () => {
    const stale = selectStaleContainers(parseContainerList(list), (pid) => pid === 9148);
    expect(stale.map((s) => [s.id, s.name])).toEqual([
      ["000000000001", "cdas-db-companion-21164-7e"], ["000000000003", "cdas-faucet-fetch-919dda866a"],
      ["000000000004", "cdas-faucet-proxy-919dda866a"], ["000000000005", "cdas-4540-n91ykwngw-26-dbupdate"],
    ]);
  });

  it("never selects a companion whose owner is alive, even if it looks old", () => {
    expect(selectStaleContainers([{ id: "000000000001", name: "cdas-db-companion-1-0", state: "running", runLabel: "db-companion", ownerPid: "1" }], () => true)).toEqual([]);
  });

  it("rejects absurd process ids", () => {
    expect(selectStaleContainers([{ id: "000000000001", name: "cdas-db-companion-0-a", state: "running", runLabel: "db-companion", ownerPid: "0" }], () => false)).toEqual([]);
  });

  it("removes interrupted sandbox containers, keeps active owners, and ignores an unowned cdas-* name", () => {
    const rows = [
      { id: "000000000001", name: "cdas-4100-abc-1", state: "running", runLabel: "a1b2c3d4e5f6", ownerPid: "4100" },
      { id: "000000000002", name: "cdas-4200-def-1", state: "exited", runLabel: "a1b2c3d4e5f6", ownerPid: "4200" },
      { id: "000000000003", name: "cdas-my-postgres", state: "exited", runLabel: "", ownerPid: "" },
    ];
    expect(selectStaleContainers(rows, (pid) => pid === 4100)).toEqual([
      { id: "000000000002", name: "cdas-4200-def-1", why: "its owning process 4200 is not running (state exited)" },
    ]);
  });

  it("concurrent startup sweeps only target owned stale containers and preserve running owners", async () => {
    const cli = { bin: "docker", env: {} };
    const removed: string[] = [];
    const execute = async (_cli: typeof cli, args: readonly string[]) => {
      if (args[0] === "ps") return { ok: true, code: 0, stdout: "000000000123\tcdas-123-abc-1\trunning\tdeadbeef\t123\n000000000124\tcdas-124-def-1\trunning\tdeadbeef\t124\n", stderr: "", timedOut: false };
      removed.push(args[args.length - 1]!);
      return { ok: true, code: 0, stdout: "", stderr: "", timedOut: false };
    };
    await Promise.all([
      sweepStaleContainers(cli, (pid) => pid === 123, execute),
      sweepStaleContainers(cli, (pid) => pid === 123, execute),
    ]);
    expect(removed).toEqual(["000000000124", "000000000124"]);
  });

  it("does not start accepting work until the startup sweep completes", async () => {
    const cli = { bin: "docker", env: {} };
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    let started = false;
    const run = afterStaleContainerSweep(cli, async () => { started = true; return "started"; }, () => false, async () => {
      await pending;
      return { ok: true, code: 0, stdout: "", stderr: "", timedOut: false };
    });
    await Promise.resolve();
    expect(started).toBe(false);
    release();
    await expect(run).resolves.toBe("started");
    expect(started).toBe(true);
  });
});
