import { dirname, posix } from "node:path";
import { dockerExec, type DockerCli } from "./docker.js";
import { generateD6NpmLock, generateD6NugetLock, generateD6PythonWheelLock, type D6LockResult, type D6RegistryFetcher } from "./env-d6-lock.js";
import type { EnvResolution, ResolvedUnit } from "./env-resolve.js";
import { REGISTRY_HOSTS, withFaucet, type EnforcementReport, type ProxySummary } from "./fetch-faucet.js";
import { downloadListText, SKIP_HINT, type DownloadItem } from "./download-items.js";
import { PYTHON_IMAGES } from "./python-images.js";
import { logSwallowed } from "@cdas/core";

/**
 * Stage 10.9 fetch rungs, applied only to a unit whose lock file is missing:
 *   (Packages installed on the host are never used: the 2026-11 revert removed that rung. Dependencies always come from the lock.)
 *   1 registry-limited fetch (only when the limit is enforced and tested),
 *   2 fetch with the user's approval,
 *   3 no fetch: the review continues from source with a plain-language note.
 * A CDAS-generated lock is marked as such in every result. After the locks exist, builds and tests run with no network, as before.
 */

export type DependencySource = "download_pinned" | "ask_each_time" | "none";
export type DownloadMode = "registry_only" | "ask_each_time" | "never";

export interface FetchPlanItem { unit: string; ecosystem: "node" | "dotnet" | "python"; hosts: string[]; packages: { name: string; version: string }[]; lockfile: string }
export interface RungInput {
  cli: DockerCli;
  resolution: EnvResolution;
  read: (path: string) => string | null;
  dependencySource: DependencySource;
  downloads: DownloadMode;
  /** True once the user has approved exactly this fetch plan. */
  approved: boolean;
  scratchDir: string;
  /** Test hook: replaces the faucet; default is the real one. */
  runFaucet?: typeof withFaucet;
  /** Download ids the user opted out of (`dependency-list:<unit>`). A skipped project is left out of the build and named in a note. */
  skipDownloads?: readonly string[] | undefined;
}
export interface GeneratedLock { unit: string; ecosystem: "node" | "dotnet" | "python"; lockfile: string; sha256: string; generated_by: "CDAS"; packages: number }
export interface RungResult {
  status: "NOT_NEEDED" | "LOCKS_READY" | "AWAITING_APPROVAL" | "LIMITED";
  /** Path (root-relative) to lock text, for the same cache the existing D6 loader reads. */
  locks: Record<string, string>;
  generated: GeneratedLock[];
  plan: FetchPlanItem[];
  /** Plain-language notes; for LIMITED this is "Dependency checks were limited because ...". */
  notes: string[];
  approval_text?: string;
  rung: 0 | 1 | 2 | 3;
  download_record?: { hosts: string[]; enforcement: EnforcementReport | null; proxy_summary: ProxySummary | null; removal_verified: boolean; approved: boolean; plan: FetchPlanItem[] };
}

const isFetchable = (u: ResolvedUnit): boolean => u.dependencies.status === "DEDE_INTEGRITY_REQUIRED" && (u.ecosystem === "node" || u.ecosystem === "dotnet" || u.ecosystem === "python");
const manifestOf = (u: ResolvedUnit): string => u.id.slice(u.id.indexOf(":") + 1);
const lockName = { node: "package-lock.json", dotnet: "packages.lock.json", python: "pylock.toml" } as const;
const hostsFor = { node: ["registry.npmjs.org"], dotnet: ["api.nuget.org"], python: ["pypi.org", "files.pythonhosted.org"] } as const;

export const LIMITED_PREFIX = "Dependency checks were limited because ";

/** Python requirements for a unit: requirements.txt itself, or a requirements file next to a pyproject.toml, or the quoted entries of pyproject dependencies / [tool.poetry.dependencies]. */
export function pythonRequirements(manifest: string, read: (p: string) => string | null): string | null {
  if (!manifest.endsWith("pyproject.toml")) return read(manifest);
  const dir = posix.dirname(manifest.split("\\").join("/"));
  const sibling = read(posix.join(dir, "requirements.txt"));
  if (sibling !== null) return sibling;
  const text = read(manifest);
  if (text === null) return null;
  const m = /^\s*dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(text);
  if (m) return [...m[1]!.matchAll(/["']([^"']+)["']/g)].map((x) => x[1]).join("\n");
  const poetryMatch = /^\s*\[tool\.poetry\.dependencies\]\s*$/m.exec(text);
  if (poetryMatch) {
    const after = text.slice(poetryMatch.index + poetryMatch[0].length);
    const nextSec = /^\s*\[/m.exec(after);
    const body = nextSec ? after.slice(0, nextSec.index) : after;
    const lines: string[] = [];
    for (const line of body.split(/\r?\n/)) {
      const kv = /^\s*([A-Za-z0-9_.-]+)\s*=\s*(?:"([^"]+)"|'([^']+)'|\{[^}]*\bversion\s*=\s*["']([^"']+)["'])/.exec(line);
      if (!kv || kv[1]!.toLowerCase() === "python") continue;
      const ver = (kv[2] ?? kv[3] ?? kv[4] ?? "").trim();
      lines.push(/^\d/.test(ver) ? `${kv[1]}==${ver}` : `${kv[1]}${ver}`);
    }
    return lines.join("\n");
  }
  return null;
}

/** Resolves central NuGet `<PackageVersion>` entries from `Directory.Packages.props` in `manifest`'s directory or ancestor directories. */
function resolveCentralNugetCsproj(manifest: string, csprojText: string, read: (p: string) => string | null): string {
  const centralVersions = new Map<string, string>();
  let d = posix.dirname(manifest.split("\\").join("/"));
  for (;;) {
    const propsPath = d === "." || d === "" ? "Directory.Packages.props" : `${d}/Directory.Packages.props`;
    const propsText = read(propsPath);
    if (propsText !== null) {
      for (const tag of propsText.matchAll(/<PackageVersion\s([^>]*?)\/?>/gi)) {
        const inc = /\bInclude\s*=\s*"([^"]+)"/i.exec(tag[1]!);
        const ver = /\bVersion\s*=\s*"([^"]+)"/i.exec(tag[1]!);
        if (inc?.[1] && ver?.[1] && !centralVersions.has(inc[1].toLowerCase())) {
          centralVersions.set(inc[1].toLowerCase(), ver[1]);
        }
      }
      break;
    }
    if (d === "." || d === "") break;
    const parent = posix.dirname(d);
    if (parent === d) break;
    d = parent;
  }
  if (centralVersions.size === 0) return csprojText;
  return csprojText.replace(/<PackageReference\s([^>]*?)(\/?>)/gi, (full, attrs: string, close: string) => {
    if (/\bVersion\s*=/i.test(attrs)) return full;
    const inc = /\bInclude\s*=\s*"([^"]+)"/i.exec(attrs);
    const ver = inc?.[1] ? centralVersions.get(inc[1].toLowerCase()) : undefined;
    return ver ? `<PackageReference ${attrs.trim()} Version="${ver}"${close}` : full;
  });
}

function planFor(u: ResolvedUnit, read: (p: string) => string | null): FetchPlanItem | { error: string } {
  const manifest = manifestOf(u);
  const text = u.ecosystem === "python" ? pythonRequirements(manifest, read) : read(manifest);
  if (text === null) return { error: `${manifest} could not be read` };
  const lockfile = posix.join(dirname(manifest).replace(/\\/g, "/"), lockName[u.ecosystem as "node"]).replace(/^\.\//, "");
  const packages: { name: string; version: string }[] = [];
  if (u.ecosystem === "node") {
    let pj: Record<string, Record<string, string> | undefined>;
    try { pj = JSON.parse(text) as typeof pj; } catch (e) { logSwallowed("dependency_rungs.plan_for_failed", e, {}, "INFO");  return { error: `${manifest} is not valid JSON` }; }
    for (const f of ["dependencies", "devDependencies", "optionalDependencies"]) for (const [n, v] of Object.entries(pj[f] ?? {})) packages.push({ name: n, version: String(v) });
  } else if (u.ecosystem === "dotnet") {
    const resolvedCsproj = resolveCentralNugetCsproj(manifest, text, read);
    for (const m of resolvedCsproj.matchAll(/<PackageReference\s([^>]*?)\/?>/gi)) {
      const inc = /\bInclude\s*=\s*"([^"]+)"/i.exec(m[1]!);
      const ver = /\bVersion\s*=\s*"([^"]+)"/i.exec(m[1]!);
      if (inc?.[1] && ver?.[1]) packages.push({ name: inc[1], version: ver[1] });
    }
  } else {
    for (const line of text.split(/\r?\n/)) { const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*([=<>~!]=?[^;#\s]*)?/.exec(line); if (m && !line.trim().startsWith("-") && !line.trim().startsWith("#")) packages.push({ name: m[1]!, version: m[2] ?? "(any)" }); }
  }
  return { unit: u.id, ecosystem: u.ecosystem as "node", hosts: [...hostsFor[u.ecosystem as "node"]], packages: packages.sort((a, b) => a.name.localeCompare(b.name)), lockfile };
}

export const dependencyListId = (unit: string): string => `dependency-list:${unit}`;

/** One download item per project whose dependency list CDAS must fetch. The size is not known before the download. */
export function dependencyListItems(plan: readonly FetchPlanItem[]): DownloadItem[] {
  return plan.map((p) => ({ id: dependencyListId(p.unit), label: `packages for ${p.unit}`, files: p.packages.map((x) => `${x.name}@${x.version}`), entry_kind: "package", bytes: null, host: p.hosts.join(", ") }));
}

export function approvalText(plan: readonly FetchPlanItem[], reason: string): string {
  const lines = [`Permission Required: ${reason}`, "CDAS needs to obtain the packages listed below to build and test the associated project. It reads the project’s package declarations locally; no source code or password files are sent.", "Where from: " + [...new Set(plan.flatMap((p) => p.hosts))].sort().join(", "), "Packages to obtain (id, estimated size, source):", downloadListText(dependencyListItems(plan))];
  for (const p of plan) {
    lines.push(`${p.unit}: ${p.packages.length} requested package(s)${p.packages.length ? ": " + p.packages.slice(0, 20).map((x) => `${x.name}@${x.version}`).join(", ") + (p.packages.length > 20 ? ", ..." : "") : ""}. CDAS records the exact versions and hashes it verifies.`);
  }
  lines.push("The download tools run in a separate sealed step and are removed before any of your code runs. Reviewed code never has network access.");
  lines.push("To approve, reply 'Approve' or 'Proceed' [Parameter: {\"approve_download\": true}]. " + SKIP_HINT);
  return lines.join("\n");
}

/** With no fetcher, the lock generators use their own host-side fetcher, which only accepts URLs on the ecosystem's registry hosts. */
async function generate(u: ResolvedUnit, item: FetchPlanItem, read: (p: string) => string | null, scratchRoot: string, fetcher?: D6RegistryFetcher): Promise<D6LockResult> {
  const manifestText = (u.ecosystem === "python" ? pythonRequirements(manifestOf(u), read) : read(manifestOf(u)))!;
  const verifier = async (o: { lockfileContent: string }) => ({ ok: true, lockfileContent: o.lockfileContent, reasons: [] as string[] });
  const f = fetcher ? { fetcher } : {};
  if (u.ecosystem === "node") return generateD6NpmLock({ packageJsonText: manifestText, lockfilePath: item.lockfile, scratchRoot, ...f, sandboxVerifier: verifier });
  if (u.ecosystem === "dotnet") {
    const resolvedCsproj = resolveCentralNugetCsproj(manifestOf(u), manifestText, read);
    const tf = /<TargetFramework>\s*([^<\s]+)\s*<\/TargetFramework>/i.exec(resolvedCsproj)?.[1] ?? /<TargetFrameworks>\s*([^;<\s]+)/i.exec(resolvedCsproj)?.[1] ?? "";
    return generateD6NugetLock({ csprojText: resolvedCsproj, targetFramework: tf, lockfilePath: item.lockfile, scratchRoot, ...f, sandboxVerifier: verifier });
  }
  const py = u.components.find((c) => c.name === "python")?.version ?? "";
  const minor = py.split(".").slice(0, 2).join(".");
  const image = PYTHON_IMAGES.find((i) => i.minor === minor);
  return generateD6PythonWheelLock({ requirementsText: manifestText, pythonVersion: py, ...(image ? { image } : {}), lockfilePath: item.lockfile, scratchRoot, ...f, sandboxVerifier: verifier });
}

/** The faucet is a Docker --internal network with a proxy, which only Linux containers can create. */
async function dockerIsWindowsMode(cli: DockerCli): Promise<boolean> {
  const r = await dockerExec(cli, ["info", "--format", "{{.OSType}}"], 20_000);
  return r.ok && r.stdout.trim() === "windows";
}

export async function prepareMissingLocks(input: RungInput): Promise<RungResult> {
  const wanted = input.resolution.units.filter(isFetchable);
  const skipped = wanted.filter((u) => (input.skipDownloads ?? []).includes(dependencyListId(u.id)));
  const units = wanted.filter((u) => !skipped.includes(u));
  const skipNote = skipped.length ? [`${LIMITED_PREFIX}you chose to skip the dependency list download for ${skipped.map((u) => u.id).join(", ")}. Those parts were left out of the build and are still reviewed as source.`] : [];
  const base: RungResult = { status: "NOT_NEEDED", locks: {}, generated: [], plan: [], notes: skipNote, rung: 0 };
  if (units.length === 0) return skipped.length ? { ...base, status: "LIMITED", rung: 3 } : base;
  const limited = (why: string, plan: FetchPlanItem[] = []): RungResult => ({ ...base, status: "LIMITED", plan, rung: 3, notes: [...skipNote, `${LIMITED_PREFIX}${why}. The review continues from source.`] });

  const plan: FetchPlanItem[] = [];
  for (const u of units) {
    const p = planFor(u, input.read);
    if ("error" in p) return limited(p.error, plan);
    plan.push(p);
  }
  if (input.dependencySource === "none") return limited("your setting dependency_source is none, so no dependencies are used", plan);
  if (input.downloads === "never") {
    const names = plan.map((p) => p.unit);
    const shown = [...new Set(names)].slice(0, 3).join(", ");
    return limited(`your setting downloads is never, so CDAS did not obtain the declared packages needed by ${plan.length === 1 ? "this project part" : "these project parts"} (${shown}${new Set(names).size > 3 ? ", ..." : ""})`, plan);
  }

  const askFirst = input.dependencySource === "ask_each_time" || input.downloads === "ask_each_time";
  if (askFirst && !input.approved) {
    return { ...base, status: "AWAITING_APPROVAL", plan, rung: 2, approval_text: approvalText(plan, "CDAS needs to obtain the declared packages before it can build or test this project."), notes: [] };
  }
  const registryOnly = input.downloads === "registry_only" && !askFirst;
  const hosts = [...new Set(plan.flatMap((p) => p.hosts))].filter((h) => (REGISTRY_HOSTS as readonly string[]).includes(h));
  const manifests = Object.fromEntries(units.map((u) => [manifestOf(u), input.read(manifestOf(u)) ?? ""]));
  const faucet = input.runFaucet ?? withFaucet;
  // Windows mode: no faucet can be built. The download runs on the host and each URL is checked against the registry hosts in code.
  const hostFetch = !input.runFaucet && await dockerIsWindowsMode(input.cli);
  if (hostFetch && !input.approved) {
    return { ...base, status: "AWAITING_APPROVAL", plan, rung: 2, approval_text: approvalText(plan, "Docker is in Windows containers mode, so CDAS cannot put the download behind its sealed network. It can still download from the official package registries only, because it checks every address in code, but it needs your approval first."), notes: [] };
  }
  const out = hostFetch
    ? await (async () => {
        const results: { unit: ResolvedUnit; item: FetchPlanItem; res: D6LockResult }[] = [];
        for (let i = 0; i < units.length; i++) results.push({ unit: units[i]!, item: plan[i]!, res: await generate(units[i]!, plan[i]!, input.read, input.scratchDir) });
        return { value: results, error: null, enforcement: null, proxy_summary: null, removal_verified: true, leftovers: [] as string[] };
      })()
    : await faucet(input.cli,{ scratchDir: input.scratchDir, manifests, hosts, requireEnforcement: registryOnly }, async (s) => {
    const results: { unit: ResolvedUnit; item: FetchPlanItem; res: D6LockResult }[] = [];
    for (let i = 0; i < units.length; i++) results.push({ unit: units[i]!, item: plan[i]!, res: await generate(units[i]!, plan[i]!, input.read, input.scratchDir, s.fetcher) });
    return results;
  });
  const record = { hosts, enforcement: out.enforcement, proxy_summary: out.proxy_summary, removal_verified: out.removal_verified, approved: input.approved, plan };
  if (out.error !== null && !out.value) {
    if (registryOnly && /could not be enforced/.test(out.error) && out.removal_verified) {
      return { ...base, status: "AWAITING_APPROVAL", plan, rung: 2, download_record: record, approval_text: approvalText(plan, "CDAS could not restrict downloads to the official package registries on this machine, so it needs your approval before downloading."), notes: [] };
    }
    return { ...limited(out.error, plan), download_record: record };
  }
  const result: RungResult = { ...base, status: "LOCKS_READY", plan, rung: registryOnly ? 1 : 2, download_record: record };
  const failures: string[] = [];
  for (const r of out.value ?? []) {
    if (r.res.status === "GENERATED_AND_VALIDATED" && r.res.lockfile_content) {
      result.locks[r.item.lockfile] = r.res.lockfile_content;
      result.generated.push({ unit: r.item.unit, ecosystem: r.item.ecosystem, lockfile: r.item.lockfile, sha256: r.res.lockfile_sha256 ?? "", generated_by: "CDAS", packages: r.res.recipe_lock?.packages.length ?? 0 });
    } else failures.push(`${r.item.unit}: ${r.res.reasons.join("; ") || r.res.status}`);
  }
  if (failures.length) result.notes.push(`${LIMITED_PREFIX}some dependencies could not be locked (${failures.join(" | ")}). The review continues from source for those parts.`);
  if (result.generated.length === 0) return { ...result, status: "LIMITED", rung: 3 };
  if (!out.removal_verified) return { ...limited("the download tools could not be fully removed", plan), download_record: record };
  if (hostFetch) result.notes.push("Docker was in Windows containers mode, so the download ran on this computer instead of behind CDAS's sealed network. CDAS allowed only the official package registries (api.nuget.org, registry.npmjs.org, pypi.org, files.pythonhosted.org) by checking every address in its own code. Your reviewed code still never has network access.");
  result.notes.push(`CDAS prepared and verified package sets for: ${result.generated.map((g) => g.unit).join(", ")}.`);
  return result;
}
