/** Fake scanner sandbox, databases, identity and advisories for Stage 11 review / receipt tests (no Docker, no network). */
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createHash } from "node:crypto";
import { fixedClock } from "@cdas/core";
import {
  OFFICIAL_SCANNER_MANIFESTS,
  type AdvisoryCheckResult,
  type BoundFile,
  type ProbeResult,
  type SandboxResult,
  type SandboxRunSpec,
  type ScannerDbResult,
  type ScannerDbTool,
  type ScannerIdentityOptions,
  type ScannerIdentityResult,
  type ScannerProvisioningManifest,
} from "@cdas/runner";
import {
  runStage11Review,
  type Stage11ReviewDeps,
  type Stage11Review,
} from "../src/stage11-review.js";
import type { Stage11PolicyInput } from "../src/stage11-gates.js";
import { syntheticCleanAdvisory } from "./advisory-helpers.js";

export const SCRATCH = join(tmpdir(), "stage11-review-tests");
mkdirSync(SCRATCH, { recursive: true });
export const T0 = "2026-10-21T15:00:00.000Z";
export const sha = (s: string): string => createHash("sha256").update(s).digest("hex");
export const IMAGE = `cdas-scanners@sha256:${"a".repeat(64)}`;

/** A reviewed tree on disk plus its bound file list. */
export function tree(files: Record<string, string>): { root: string; files: BoundFile[] } {
  const root = mkdtempSync(join(SCRATCH, "repo-"));
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(dirname(join(root, p)), { recursive: true });
    writeFileSync(join(root, p), c);
  }
  return { root, files: Object.entries(files).map(([path, c]) => ({ path, sha256: sha(c) })) };
}

/** The catalog with every scanner approved (test only; the shipped catalog leaves zizmor and scorecard unapproved). */
export function approvedCatalog(): Record<string, ScannerProvisioningManifest> {
  const out: Record<string, ScannerProvisioningManifest> = {};
  for (const [k, m] of Object.entries(OFFICIAL_SCANNER_MANIFESTS)) out[k] = { ...m, imageDigestStatus: "VERIFIED", imageDigest: `test/${k}@sha256:${"b".repeat(64)}` };
  return out;
}

export const NPM = {
  "package.json": JSON.stringify({ name: "a", dependencies: { lodash: "4.17.21" } }),
  "package-lock.json": JSON.stringify({ name: "a", lockfileVersion: 3, packages: { "": { name: "a", dependencies: { lodash: "4.17.21" } }, "node_modules/lodash": { version: "4.17.21" } } }),
  "src/index.js": "console.log(1)\n",
};

export const TRIVY_OK = JSON.stringify({ SchemaVersion: 2, ArtifactName: "/work", ArtifactType: "filesystem",
  Results: [{ Target: "package-lock.json", Class: "lang-pkgs", Type: "npm", Packages: [{ Name: "lodash", Version: "4.17.21" }] }] });
export const OSV_OK = JSON.stringify({ results: [{ source: { path: "/work/package-lock.json", type: "lockfile" }, packages: [{ package: { name: "lodash", version: "4.17.21", ecosystem: "npm" } }] }] });
export const DEPCHECK_OK = (at = "2026-10-21T12:00:00Z"): string => JSON.stringify({ reportSchema: "1.1", scanInfo: { engineVersion: "10.0.4",
  dataSource: [{ name: "NVD API Last Checked", timestamp: at }, { name: "NVD API Last Modified", timestamp: at }] },
  dependencies: [{ fileName: "package-lock.json?lodash:4.17.21", filePath: "/work/package-lock.json?lodash:4.17.21", isVirtual: true, packages: [{ id: "pkg:npm/lodash@4.17.21" }] }] });
export const ZIZMOR_OK = JSON.stringify([{ ident: "artipacked", desc: "credential persistence", url: "u", determinations: { confidence: "Low", severity: "Medium", persona: "Regular" },
  locations: [{ symbolic: { key: { Local: { path: "/work/.github/workflows/ci.yml" } } }, concrete: { location: { start_point: { row: 5, column: 8 } } } }], ignored: false }]);

export type Outputs = Partial<Record<"gitleaks" | "trivy" | "osv" | "depcheck" | "zizmor", { exit?: number; stdout: string; stderr?: string; outcome?: SandboxResult["outcome"]; cleanup?: boolean }>>;
const DEFAULT_OUT: Required<Outputs> = {
  gitleaks: { stdout: "[]" }, trivy: { stdout: TRIVY_OK }, osv: { stdout: OSV_OK }, depcheck: { stdout: DEPCHECK_OK() },
  zizmor: { stdout: ZIZMOR_OK, stderr: "INFO audit: zizmor: completed /work/.github/workflows/ci.yml\nWARN zizmor: skipping impostor-commit: can't run without a GitHub API token\n" },
};

function which(argv: readonly string[]): keyof Outputs {
  const j = argv.join(" ");
  if (j.includes("dependency-check")) return "depcheck";
  if (argv[0] === "osv-scanner") return "osv";
  return argv[0] as "gitleaks" | "trivy" | "zizmor";
}

export interface Harness { deps: Partial<Stage11ReviewDeps>; specs: SandboxRunSpec[] }
export function harness(o: { outputs?: Outputs; probe?: boolean; throwProbe?: boolean; throwIdentity?: boolean; throwScanner?: string; throwDb?: ScannerDbTool; identityFail?: string[]; db?: Partial<Record<ScannerDbTool, ScannerDbResult["status"]>>; advisory?: () => Promise<AdvisoryCheckResult> } = {}): Harness {
  const specs: SandboxRunSpec[] = [];
  const outputs = { ...DEFAULT_OUT, ...o.outputs };
  const deps: Partial<Stage11ReviewDeps> = {
    probeSandbox: async (c): Promise<ProbeResult> => { if (o.throwProbe) throw new Error("synthetic probe failure"); return ({ available: o.probe !== false, image: c.image, checks: [], reasons: o.probe === false ? ["docker daemon not reachable"] : [] } as unknown as ProbeResult); },
    verifyScannerIdentity: async (opts: ScannerIdentityOptions): Promise<ScannerIdentityResult> => {
      if (o.throwIdentity) throw new Error("synthetic identity failure");
      const checks = (opts.manifests ?? []).map((m) => {
        const bad = (o.identityFail ?? []).includes(m.toolId);
        return { toolId: m.toolId, path: m.binary.path, expected_sha256: m.binary.sha256, observed_sha256: bad ? "0".repeat(64) : m.binary.sha256, expected_version: m.pinnedVersion,
          observed_version: m.pinnedVersion, ok: !bad, problems: bad ? [`${m.binary.path} hashes to ${"0".repeat(64)}, but the catalog records ${m.binary.sha256}`] : [] };
      });
      return { schema: "cdas.scanner_identity.v1", image: opts.config.image, status: checks.every((c) => c.ok) ? "VERIFIED" : "BLOCKED_CATALOG_UNVERIFIED", checks, reasons: [], sandbox: null };
    },
    prepareScannerDb: async (tool): Promise<ScannerDbResult> => {
      if (o.throwDb === tool) throw new Error(`synthetic ${tool} database failure`);
      const status = o.db?.[tool] ?? "CURRENT";
      if (status !== "CURRENT") return { tool, status, reused: false, mount: null, record: null, reasons: [`${tool} database is ${status} (synthetic)`] };
      const src = mkdtempSync(join(SCRATCH, `db-${tool}-`));
      return { tool, status, reused: true, mount: { source: src, target: "/opt/cdas-db", sha256: "c".repeat(64) }, reasons: [],
        record: { schema: "cdas.scanner_db.v1", tool, generation: "g1", image: IMAGE, downloaded_at: T0, source_hosts: [], argv: [], nvd_api_key_used: false, exit_code: 0,
          upstream: {}, tree_sha256: "c".repeat(64), files: 1, bytes: 1, log_sha256: "d".repeat(64), based_on_tree_sha256: null, record_sha256: "e".repeat(64) } };
    },
    runInSandbox: async (spec): Promise<SandboxResult> => {
      specs.push(spec);
      if (o.throwScanner === which(spec.argv)) throw new Error(`synthetic ${o.throwScanner} scanner failure`);
      const out = outputs[which(spec.argv)]!;
      return { outcome: out.outcome ?? "EXITED", exit_code: out.outcome === undefined || out.outcome === "EXITED" ? (out.exit ?? 0) : null, exit_signal_hint: null,
        stdout: out.stdout, stderr: out.stderr ?? "", reasons: [],
        evidence: { backend: "docker", image: spec.config.image, limits: { memory_mb: spec.config.memory_mb, cpus: spec.config.cpus, pids: spec.config.pids, tmpfs_mb: spec.config.tmpfs_mb,
          timeout_ms: spec.timeoutMs, max_output_bytes: spec.maxOutputBytes }, network: "none", user: spec.config.user, workspace_manifest_sha256: spec.workspaceManifestSha256,
          probe: [], argv: [...spec.argv], mounts: (spec.mounts ?? []).map((m) => ({ target: m.target, sha256: m.sha256 })), writable: [], env_names: Object.keys(spec.env), env_sha256: "",
          cleanup_verified: out.cleanup ?? true }, config_sha256: "" };
    },
    loadDeterminations: () => ({ verified: [], rejected: [] }),
    verifyAdvisories: () => (o.advisory ?? syntheticCleanAdvisory)(),
  };
  return { deps, specs };
}

export async function review(t: { root: string; files: BoundFile[] }, h: Harness, o: { manifests?: Record<string, ScannerProvisioningManifest>; digestAfter?: string; policy?: Stage11PolicyInput; gitleaksConfigFile?: string } = {}): Promise<Stage11Review> {
  return runStage11Review({
    root: t.root, files: t.files, sourceDigest: "f".repeat(64), currentSourceDigest: () => o.digestAfter ?? "f".repeat(64),
    scratchParent: SCRATCH, cacheRoot: SCRATCH, clock: fixedClock(T0), image: IMAGE, manifests: o.manifests ?? approvedCatalog(), deps: h.deps, policy: o.policy, gitleaksConfigFile: o.gitleaksConfigFile,
  });
}
