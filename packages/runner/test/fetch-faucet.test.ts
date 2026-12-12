import { testTempPath } from "../../store/test/helpers.js";
import { existsSync, mkdirSync, readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { approvalText, LIMITED_PREFIX, prepareMissingLocks, type FetchPlanItem } from "../src/dependency-rungs.js";
import { discoverDocker } from "../src/docker.js";
import { discoverEnvironment } from "../src/env-discover.js";
import { resolveEnvironment } from "../src/env-resolve.js";
import { fetchContainerArgs, faucetLeftovers, faucetNames, networkCreateArgs, PROXY_PORT, proxyContainerArgs, PROXY_SCRIPT, REGISTRY_HOSTS, summarizeProxyLog, withFaucet, GET_SCRIPT, verifyFaucetMounts } from "../src/fetch-faucet.js";
import { recordNotTested } from "../src/not-tested.js";
import { DEFAULT_SANDBOX, validateConfig } from "../src/sandbox.js";

const names = faucetNames("abc123");
const o = { image: "node@sha256:x", faucetDir: "E:\\scratch\\faucet", hosts: REGISTRY_HOSTS, listenCidr: "172.20.0.0/16", lifetimeMs: 1000, byteCap: 1000 };

describe("Stage 10.9 faucet rules: container arguments", () => {
  it("rejects relative scratch paths before creating faucet state or invoking Docker", async () => {
    const result = await withFaucet({} as never, { scratchDir: "relative-scratch", manifests: {} }, async () => null);
    expect(result.error).toContain("absolute configured CDAS path");
    expect(result.removal_verified).toBe(false);
  });
  it("requires the daemon to confirm every exact faucet bind and access mode", () => {
    const expected = [
      { source: "E:\\scratch\\faucet", target: "/faucet", writable: false },
      { source: "E:\\scratch\\faucet\\manifests", target: "/manifests", writable: false },
    ];
    const mounts = JSON.stringify(expected.map((m) => ({ Type: "bind", Source: m.source, Destination: m.target, RW: m.writable })));
    expect(verifyFaucetMounts(mounts, expected)).toBe(true);
    expect(verifyFaucetMounts(mounts, [{ ...expected[0]!, source: "E:\\other" }, expected[1]!])).toBe(false);
    expect(verifyFaucetMounts(JSON.stringify([{ Type: "bind", Source: expected[0]!.source, Destination: "/faucet", RW: true }, { Type: "bind", Source: expected[1]!.source, Destination: "/manifests", RW: false }]), expected)).toBe(false);
    expect(verifyFaucetMounts("not-json", expected)).toBe(false);
  });

  it("rule 2: the network is internal (no route out) and labelled for verified removal", () => {
    const a = networkCreateArgs(names);
    expect(a).toContain("--internal");
    expect(a).toContain("cdas.faucet=1");
  });

  it("rule 2 and 3: the proxy publishes no port, drops everything and sits on the internal network", () => {
    const a = proxyContainerArgs(names, o);
    for (const bad of ["-p", "--publish", "-P", "--publish-all", "--network=host", "--privileged"]) expect(a).not.toContain(bad);
    expect(a[a.indexOf("--network") + 1]).toBe(names.network);
    expect(a).toEqual(expect.arrayContaining(["--read-only", "--cap-drop", "ALL", "no-new-privileges", "--pids-limit", "--memory"]));
    expect(a.filter((x) => x === "-v")).toHaveLength(1);
    expect(a.join(" ")).toContain("CDAS_LISTEN_CIDR=172.20.0.0/16");
    expect(a.join(" ")).toContain("CDAS_ALLOW=api.nuget.org,files.pythonhosted.org,nuget.org,pypi.org,registry.npmjs.org");
  });

  it("the fetch container has the limited network only and mounts nothing but the faucet scripts and the manifests, read-only", () => {
    const a = fetchContainerArgs(names, { image: o.image, faucetDir: o.faucetDir, manifestsDir: `${o.faucetDir}\\manifests`, lifetimeMs: 1000 });
    expect(a.filter((x) => x === "--network")).toHaveLength(1);
    expect(a[a.indexOf("--network") + 1]).toBe(names.network);
    const mounts = a.filter((_, i) => a[i - 1] === "-v");
    expect(mounts).toEqual([`${o.faucetDir}:/faucet:ro`, `${o.faucetDir}\\manifests:/manifests:ro`]);
    expect(mounts.every((m) => m.endsWith(":ro"))).toBe(true);
    expect(a.join(" ")).toContain(`HTTPS_PROXY=http://${names.proxy}:${PROXY_PORT}`);
    for (const secret of [".npmrc", "nuget.config", "pip.conf", ".pypirc", ".env"]) expect(a.join(" ")).not.toContain(secret);
    expect(a).toEqual(expect.arrayContaining(["--read-only", "--cap-drop", "ALL", "no-new-privileges", "--user", "1000:1000"]));
  });

  it("rule 2: an execution container can only be configured with --network=none", () => {
    expect(DEFAULT_SANDBOX.network).toBe("none");
    expect(validateConfig({ ...DEFAULT_SANDBOX, image: "x", network: "bridge" as unknown as "none" }).join(" ")).toContain("network must be 'none'");
    expect(validateConfig({ ...DEFAULT_SANDBOX, image: "x", network: "cdas-faucet-net-abc" as unknown as "none" }).join(" ")).toContain("network must be 'none'");
  });
});

describe("Stage 10.9 faucet rules: proxy policy and record", () => {
  it("rule 3: the proxy script encodes every refusal the directive lists", () => {
    for (const w of ["ip-literal", "local-name", "host.docker.internal", "not-allowlisted", "private-address", "port-not-443", "plain-http", "169", "192", "172", "fc", "::1", "CDAS_BYTE_CAP", "CDAS_LIFETIME_MS"]) expect(PROXY_SCRIPT).toContain(w);
    expect(PROXY_SCRIPT).not.toMatch(/authorization|proxy-authorization|cookie/i);
  });

  it("the in-container fetch helper never follows a redirect and accepts https only", () => {
    expect(GET_SCRIPT).toContain("redirect: 'manual'");
    expect(GET_SCRIPT).toContain("redirect refused");
    expect(GET_SCRIPT).toContain("only https");
  });

  it("rule 4: the request summary counts allowed and refused requests per host", () => {
    const log = [
      '{"ev":"refused","why":"not-allowlisted","host":"example.com"}',
      '{"ev":"allowed","host":"registry.npmjs.org"}',
      '{"ev":"closed","host":"registry.npmjs.org","bytes":1200}',
      "not json",
    ].join("\n");
    const s = summarizeProxyLog(log);
    expect(s).toMatchObject({ allowed: 1, refused: 1, bytes: 1200 });
    expect(s.hosts["registry.npmjs.org"]).toEqual({ allowed: 1, refused: 0, bytes: 1200 });
    expect(s.refusal_reasons).toEqual({ "not-allowlisted": 1 });
  });
});

const lockless = {
  "web/package.json": JSON.stringify({ name: "w", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } }),
  "web/.nvmrc": "26.12.1\n",
};
const resolve = (f: Record<string, string>) => resolveEnvironment(discoverEnvironment({ paths: Object.keys(f).sort(), read: (p) => f[p] ?? null }), (p) => f[p] ?? null);
const neverFaucet = (async () => { throw new Error("the faucet must not open"); }) as unknown as typeof withFaucet;
const base = { cli: discoverDocker(), resolution: resolve(lockless), read: (p: string) => (lockless as Record<string, string>)[p] ?? null, scratchDir: testTempPath(import.meta.url, "fixtures-10-9\\scratch"), approved: false, runFaucet: neverFaucet };

describe("Stage 10.9 fetch rungs", () => {
  it("a project with a lock needs no rung", async () => {
    const f = { ...lockless, "web/package-lock.json": "{}" };
    const r = await prepareMissingLocks({ ...base, resolution: resolve(f), read: (p) => (f as Record<string, string>)[p] ?? null, dependencySource: "download_pinned", downloads: "registry_only" });
    expect(r.status).toBe("NOT_NEEDED");
  });

  it("the approval lists the packages, source and skip choice without asking about generated files", async () => {
    const r = await prepareMissingLocks({ ...base, dependencySource: "download_pinned", downloads: "ask_each_time" });
    expect(r.approval_text).toContain("[dependency-list:node:web/package.json]");
    expect(r.approval_text).toContain("from registry.npmjs.org");
    expect(r.approval_text).toContain("left-pad@1.3.0");
    expect(r.approval_text).not.toMatch(/\block ?files?\b/i);
    expect(r.approval_text).toContain("skip_downloads");
  });

  it("skip_downloads leaves that project out with a plain note and never opens the faucet", async () => {
    const r = await prepareMissingLocks({ ...base, dependencySource: "download_pinned", downloads: "registry_only", skipDownloads: ["dependency-list:node:web/package.json"] });
    expect(r.status).toBe("LIMITED");
    expect(r.notes.join(" ")).toContain("you chose to skip the dependency list download for node:web/package.json");
    expect(r.generated).toEqual([]);
  });

  it("downloads ask_each_time: AWAITING_APPROVAL lists registry, package and version, and nothing is opened", async () => {
    const r = await prepareMissingLocks({ ...base, dependencySource: "download_pinned", downloads: "ask_each_time" });
    expect(r.status).toBe("AWAITING_APPROVAL");
    expect(r.approval_text).toContain("registry.npmjs.org");
    expect(r.approval_text).toContain("left-pad@1.3.0");
    expect(r.approval_text).toContain("approve_download");
    expect(r.approval_text).toContain("no source code or password files");
  });

  it("dependency_source ask_each_time also asks, even with downloads registry_only", async () => {
    const r = await prepareMissingLocks({ ...base, dependencySource: "ask_each_time", downloads: "registry_only" });
    expect(r.status).toBe("AWAITING_APPROVAL");
  });

  it("downloads never: the limited-dependency note, the review continues, no faucet", async () => {
    const r = await prepareMissingLocks({ ...base, dependencySource: "download_pinned", downloads: "never" });
    expect(r.status).toBe("LIMITED");
    expect(r.rung).toBe(3);
    expect(r.notes[0]).toContain(LIMITED_PREFIX);
    expect(r.notes[0]).toContain("The review continues from source");
  });

  it("dependency_source none: the same note", async () => {
    const r = await prepareMissingLocks({ ...base, dependencySource: "none", downloads: "registry_only" });
    expect(r.status).toBe("LIMITED");
    expect(r.notes[0]).toContain("dependency_source is none");
  });

  it("a failed fetch becomes rung 3 with the reason, never a stop", async () => {
    const failing = (async () => ({ value: null, error: "the registry could not be reached", enforcement: null, proxy_summary: null, removal_verified: true, leftovers: [] })) as unknown as typeof withFaucet;
    const r = await prepareMissingLocks({ ...base, runFaucet: failing, dependencySource: "download_pinned", downloads: "ask_each_time", approved: true });
    expect(r.status).toBe("LIMITED");
    expect(r.notes[0]).toContain("the registry could not be reached");
  });

  it("registry_only that cannot be enforced behaves as ask_each_time and says so", async () => {
    const notEnforced = (async () => ({ value: null, error: "the registry limit could not be enforced", enforcement: { enforced: false, probes: [] }, proxy_summary: null, removal_verified: true, leftovers: [] })) as unknown as typeof withFaucet;
    const r = await prepareMissingLocks({ ...base, runFaucet: notEnforced, dependencySource: "download_pinned", downloads: "registry_only" });
    expect(r.status).toBe("AWAITING_APPROVAL");
    expect(r.approval_text).toContain("could not restrict downloads");
  });

  it("the approval text names the actual downloads and registry, not implementation files", () => {
    const plan: FetchPlanItem[] = [{ unit: "node:a/package.json", ecosystem: "node", hosts: ["registry.npmjs.org"], packages: [{ name: "x", version: "^1.0.0" }], lockfile: "a/package-lock.json" }];
    const t = approvalText(plan, "r");
    expect(t).toContain("Where from: registry.npmjs.org");
    expect(t).toContain("x@^1.0.0");
    expect(t).not.toMatch(/\block ?files?\b/i);
  });
});

// Needs Docker (no internet): run once with CDAS_INTEGRATION=1.
// This skip is a setting (CDAS_INTEGRATION), not Docker's availability, and is recorded under its own reason.
if (process.env.CDAS_INTEGRATION !== "1") recordNotTested({ reason: "INTEGRATION_DISABLED", detail: "CDAS_INTEGRATION is not 1 (Docker was not consulted)" });
describe.skipIf(process.env.CDAS_INTEGRATION !== "1")("Stage 10.9 faucet integration (Docker, no internet needed)", () => {
  it("rule 1 and 5: probes all fail from inside the fetch container and nothing labelled cdas.faucet is left after the phase", async () => {
    const cli = discoverDocker();
    const scratch = testTempPath(import.meta.url, "fixtures-10-9\\faucet-int");
    mkdirSync(scratch, { recursive: true });
    const out = await withFaucet(cli, { scratchDir: scratch, manifests: { "package.json": "{}" } }, async (s) => {
      const during = await faucetLeftovers(cli);
      const ins = await s.exec(["ls", "/manifests"]);
      const own = during.filter((l) => l.includes(s.names.network) || l.includes(s.names.proxy) || l.includes(s.names.fetch));
      return { names: s.names, during: own, manifests: ins.stdout.trim(), noSource: (await s.exec(["ls", "/work"])).code !== 0 };
    });
    expect(out.error).toBeNull();
    expect(out.enforcement?.enforced).toBe(true);
    expect(out.enforcement?.probes.map((p) => p.target)).toEqual(expect.arrayContaining(["https://169.254.169.254/", "https://host.docker.internal/", "https://10.0.0.1/", "https://example.com/"]));
    expect(out.enforcement?.probes.every((p) => p.blocked)).toBe(true);
    const own = out.value?.during ?? [];
    expect(own.filter((l) => l.startsWith("container "))).toHaveLength(2);
    expect(own.filter((l) => l.startsWith("network "))).toHaveLength(1);
    expect(out.value?.manifests).toBe("package.json");
    expect(out.value?.noSource).toBe(true);
    expect(out.removal_verified).toBe(true);
    expect(readdirSync(scratch).filter((name) => name.startsWith("faucet-"))).toEqual([]);
    expect(existsSync(scratch)).toBe(true);
    const remaining = await faucetLeftovers(cli);
    expect(remaining.filter((l) => l.includes(out.value!.names.network) || l.includes(out.value!.names.proxy) || l.includes(out.value!.names.fetch))).toEqual([]);
    expect(out.proxy_summary?.refused).toBeGreaterThanOrEqual(4);
    expect(readdirSync(scratch).filter((name) => name.startsWith("faucet-")).length).toBe(0);
  }, 180000);
});
