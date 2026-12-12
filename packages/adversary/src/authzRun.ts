import { existsSync, mkdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { hashJson, logSwallowed } from "@cdas/core";
import { runGit, runGitBytes } from "@cdas/store";
import { loadAdversaryConfig, type AdversaryConfig, type LoadedAdversaryConfig } from "./config.js";
import { allowedOf } from "./mutate.js";
import { loadObservedRequirements } from "./observe.js";
import { bindSource, boundMap, runAdversary, type AdversaryResult, type AdversaryRunOptions, type MatrixObservation, type MatrixRow } from "./run.js";
import { AUTHORIZATION_FAMILIES, type Verdict } from "./vocab.js";

/**
 * Stage 9a `cdas_test_authorization`: the authorization families (IDENTITY incl. escalation axes, AUTHORITY, TOKEN, APPROVAL) at
 * the head, and, with a base, the privilege-creep diff of the observed principal x request matrix (doc "Privilege escalation and
 * privilege creep"). The base runs with the HEAD's declaration (by hash; the base tree is never written) in the same verified
 * sandbox; the base's own declaration is read only to find grants that are new at the head.
 */

export const AUTHORIZATION_RESULT_SCHEMA = "cdas.authorization_result.v1" as const;

export type CreepVerdict = "JUSTIFIED" | "PRIVILEGE_CREEP" | "NEEDS_SPECIFICATION" | "INCONCLUSIVE" | "REMOVED";
export interface CreepEdge {
  principal: string; request_id: string; method: string; path: string;
  base: MatrixObservation | "ABSENT"; head: MatrixObservation;
  verdict: CreepVerdict; reasons: string[]; cited_requirements: string[];
}
export interface NewGrant { request_id: string; principal: string; cited_requirements: string[]; unresolved: string[]; status: "JUSTIFIED" | "NEEDS_SPECIFICATION"; reason: string }

export interface BaseRecord {
  source: "directory" | "git_rev";
  root: string | null;
  rev: string | null;
  commit: string | null;
  /** Identity of the materialized base tree (git_rev: hash of [path, blob id]); the directory's identity is the base run's subject_hash. */
  tree_sha256: string | null;
  skipped_entries: string[];
  /** The base's own declaration (read only, for new grants). */
  declaration: { status: LoadedAdversaryConfig["status"]; file_sha256: string | null };
}

export interface PrivilegeCreep {
  status: "PERFORMED" | "NOT_PERFORMED";
  verdict: Verdict | "NEEDS_SPECIFICATION";
  reasons: string[];
  /** The declaration both trees ran with (the head's). */
  declaration_sha256: string | null;
  requirements: { status: string; file_sha256: string | null };
  edges: CreepEdge[];
  new_grants: NewGrant[];
  unchanged_edges: number;
}

export interface AuthorizationResult {
  schema: typeof AUTHORIZATION_RESULT_SCHEMA;
  families: string[];
  head: AdversaryResult;
  base: (BaseRecord & { result: AdversaryResult | null }) | null;
  privilege_creep: PrivilegeCreep | null;
  note: string;
}

export interface AuthorizationRunOptions extends Pick<AdversaryRunOptions, "root" | "scratchParent" | "deny" | "request_ids" | "cli" | "logger" | "dbEnv" | "dbBeforeCreate" | "identitySelfRegistration" | "identityTokenMint" | "identitySeedCredentials"> {
  /** Absolute directory of the base tree (a separate checkout); never written. */
  base_root?: string | undefined;
  /** A git revision of `root` to materialize as the base (git ls-tree + cat-file into scratch; no checkout, no worktree). */
  base_rev?: string | undefined;
}

const NOTE = "Authorization verdicts are deterministic for a deterministic target and come only from declared principals, attributes, keys and "
  + "state probes. PRIVILEGE_CREEP compares observed edges only; an edge that is not exercised by a declared request is not seen. No human gate decision is made or implied.";

const REV_RE = /^[A-Za-z0-9][A-Za-z0-9._/~^@{}-]{0,199}$/;
const WIN_RESERVED = /^(con|prn|aux|nul|conin\$|conout\$|com[0-9\xb9\xb2\xb3]|lpt[0-9\xb9\xb2\xb3])(\..*)?$/i;
const MAX_TREE_FILES = 20000;
const MAX_TREE_BYTES = 256 * 1024 * 1024;

/** Why a git tree path is never written into the base directory; null when it is safe. */
export function unsafeTreePath(path: string): string | null {
  const segs = path.split("/");
  if (segs.some((s) => s === "" || s === "." || s === ".." || s.toLowerCase() === ".git") || isAbsolute(path) || /[\\:]/.test(path)) return "unsafe path";
  // Windows would write a reserved device name to the device and silently alter a trailing dot or space.
  if (segs.some((s) => WIN_RESERVED.test(s) || /[. ]$/.test(s) || /[<>"|?*\x00-\x1f]/.test(s)))
    return "not representable on Windows (reserved name, trailing dot/space or reserved character)";
  return null;
}

/** Materializes `rev` of `root` into a new directory under `parent` from git objects only. */
function materializeRev(root: string, rev: string, parent: string): { dir: string; commit: string; tree_sha256: string; skipped: string[] } | string {
  if (!REV_RE.test(rev) || rev.includes("..")) return `base_rev '${rev}' is not a plain revision name`;
  let commit: string;
  try { commit = runGit(root, ["rev-parse", "--verify", "--end-of-options", `${rev}^{commit}`]).trim(); } catch (e) { logSwallowed("authzrun.materialize_rev_failed", e);  return `base_rev '${rev}' does not resolve to a commit (${(e as Error).message.split("\n")[0]})`; }
  if (!/^[0-9a-f]{40,64}$/.test(commit)) return `base_rev '${rev}' resolved to an unexpected id`;
  let listing: string;
  try { listing = runGit(root, ["ls-tree", "-r", "-z", "--full-tree", commit]); } catch (e) { logSwallowed("authzrun.materialize_rev_failed_2", e);  return `git ls-tree failed (${(e as Error).message.split("\n")[0]})`; }
  const entries: { path: string; sha: string; exec: boolean }[] = [];
  const skipped: string[] = [];
  for (const rec of listing.split("\0")) {
    if (rec === "") continue;
    const m = /^(\d{6}) (\w+) ([0-9a-f]+)\t(.+)$/s.exec(rec);
    if (m === null) return `unexpected git ls-tree record ${JSON.stringify(rec.slice(0, 80))}`;
    const [, mode, type, sha, path] = m as unknown as [string, string, string, string, string];
    const unsafe = unsafeTreePath(path);
    if (unsafe !== null) { skipped.push(`${path}: ${unsafe}`); continue; }
    if (type !== "blob") { skipped.push(`${path}: ${type} (submodule) not materialized`); continue; }
    if (mode === "120000") { skipped.push(`${path}: symlink not materialized`); continue; }
    entries.push({ path, sha, exec: mode === "100755" });
  }
  if (entries.length > MAX_TREE_FILES) return `base tree has ${entries.length} files, above the ${MAX_TREE_FILES} limit`;
  const dir = join(parent, `authz-base-${commit.slice(0, 12)}-${process.pid}-${process.hrtime.bigint().toString(36)}`);
  mkdirSync(dir, { recursive: false });
  let total = 0;
  try {
    for (const e of entries) {
      const bytes = runGitBytes(root, ["cat-file", "blob", e.sha]);
      total += bytes.length;
      if (total > MAX_TREE_BYTES) { rmSync(dir, { recursive: true, force: true }); return `base tree is larger than ${MAX_TREE_BYTES} bytes`; }
      const abs = join(dir, ...e.path.split("/"));
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, bytes, { flag: "wx", mode: e.exec ? 0o755 : 0o644 });
    }
  } catch (e) { logSwallowed("authzrun.materialize_rev_failed_3", e);
    rmSync(dir, { recursive: true, force: true });
    return `base tree could not be materialized (${(e as Error).message.split("\n")[0]})`;
  }
  return { dir, commit, tree_sha256: hashJson(entries.map((e) => [e.path, e.sha])), skipped };
}

const grantedIn = (cfg: AdversaryConfig | null, requestId: string, principal: string): boolean => {
  const r = cfg?.requests.find((x) => x.id === requestId);
  return r !== undefined && allowedOf(r).includes(principal);
};

export async function runAuthorization(opts: AuthorizationRunOptions): Promise<AuthorizationResult> {
  const families = [...AUTHORIZATION_FAMILIES];
  const head = await runAdversary({ root: opts.root, scratchParent: opts.scratchParent, deny: opts.deny, request_ids: opts.request_ids, cli: opts.cli, families, logger: opts.logger, dbEnv: opts.dbEnv, dbBeforeCreate: opts.dbBeforeCreate, identitySelfRegistration: opts.identitySelfRegistration, identityTokenMint: opts.identityTokenMint, identitySeedCredentials: opts.identitySeedCredentials });
  const out: AuthorizationResult = { schema: AUTHORIZATION_RESULT_SCHEMA, families, head, base: null, privilege_creep: null, note: NOTE };
  if (opts.base_root === undefined && opts.base_rev === undefined) return out;

  const creep: PrivilegeCreep = {
    status: "NOT_PERFORMED", verdict: "NOT_PERFORMED", reasons: [], declaration_sha256: head.config.file_sha256,
    requirements: { status: "NOT_LOADED", file_sha256: null }, edges: [], new_grants: [], unchanged_edges: 0,
  };
  out.privilege_creep = creep;
  const stop = (why: string): AuthorizationResult => { creep.reasons.push(why); return out; };
  if (opts.base_root !== undefined && opts.base_rev !== undefined) return stop("BASE_AMBIGUOUS: give base_root or base_rev, not both");

  // The head declaration both trees run with: bound at the head and unchanged since the head run.
  const headLoad = loadAdversaryConfig(opts.root);
  if (headLoad.config === null || !head.config.bound) return stop(`HEAD_DECLARATION_UNUSABLE: the head's declaration is ${headLoad.status}${head.config.bound ? "" : " or not bound"}; nothing to diff`);
  if (headLoad.file_sha256 !== head.config.file_sha256) return stop("HEAD_DECLARATION_CHANGED: the head's declaration changed after the head run");
  if (head.status !== "PERFORMED" || !head.admissible) return stop(`HEAD_NOT_ADMISSIBLE: the head run is ${head.status}${head.admissible ? "" : " and not admissible"}`);

  let baseDir: string;
  let cleanup: (() => void) | null = null;
  const record: BaseRecord = { source: "directory", root: null, rev: null, commit: null, tree_sha256: null, skipped_entries: [], declaration: { status: "MISSING", file_sha256: null } };
  if (opts.base_root !== undefined) {
    const b = resolve(opts.base_root);
    if (!isAbsolute(opts.base_root) || !existsSync(b) || !statSync(b).isDirectory()) return stop(`BASE_ROOT_INVALID: '${opts.base_root}' is not an absolute existing directory`);
    if (b === resolve(opts.root)) return stop("BASE_ROOT_INVALID: the base is the head directory");
    baseDir = b;
    record.root = b;
  } else {
    const m = materializeRev(opts.root, opts.base_rev!, opts.scratchParent);
    if (typeof m === "string") { out.base = { ...record, source: "git_rev", rev: opts.base_rev!, result: null }; return stop(`BASE_REV_UNAVAILABLE: ${m}`); }
    baseDir = m.dir;
    cleanup = () => rmSync(m.dir, { recursive: true, force: true });
    Object.assign(record, { source: "git_rev", rev: opts.base_rev!, commit: m.commit, tree_sha256: m.tree_sha256, skipped_entries: m.skipped });
  }
  try {
    const baseOwn = loadAdversaryConfig(baseDir);
    record.declaration = { status: baseOwn.status, file_sha256: baseOwn.file_sha256 };
    // The base runs the head's declaration (IDENTITY only: the matrix); the head's sandbox configuration and node_modules are used.
    const base = await runAdversary({
      root: baseDir, scratchParent: opts.scratchParent, deny: opts.deny, request_ids: opts.request_ids, cli: opts.cli, families: ["IDENTITY"],
      declarationOverride: { load: headLoad, config: head.config }, hostRoot: opts.root, logger: opts.logger, dbEnv: opts.dbEnv, dbBeforeCreate: opts.dbBeforeCreate,
    });
    out.base = { ...record, result: base };
    if (base.status !== "PERFORMED" || !base.admissible) return stop(`BASE_NOT_ADMISSIBLE: the base run is ${base.status}${base.admissible ? "" : " and not admissible"}: ${base.reasons.slice(0, 2).join("; ")}`);

    const headBinding = bindSource(opts.root, opts.deny ?? [], headLoad.file_sha256);
    const rq = loadObservedRequirements(opts.root, boundMap(headBinding));
    creep.requirements = { status: rq.block.status, file_sha256: rq.block.file_sha256 };
    const known = new Set((rq.value?.requirements ?? []).map((x) => x.id));
    const cfg = headLoad.config;
    const baseCfg = baseOwn.config;
    if (baseCfg === null) creep.reasons.push(`BASE_DECLARATION_${baseOwn.status}: every head grant is treated as new`);

    const cite = (requestId: string, principal: string): { cited: string[]; unresolved: string[] } => {
      const cited = cfg.requests.find((x) => x.id === requestId)?.grant_requirements[principal] ?? [];
      return { cited: [...cited], unresolved: cited.filter((id) => !known.has(id)) };
    };
    const citeReason = (c: { cited: string[]; unresolved: string[] }): string =>
      c.cited.length === 0 ? "the grant cites no requirement id (grant_requirements)"
        : `cited requirement id(s) not found in ${rq.block.path} (${rq.block.status}): ${c.unresolved.join(", ")}`;

    for (const r of cfg.requests) for (const p of allowedOf(r)) {
      if (grantedIn(baseCfg, r.id, p)) continue;
      const c = cite(r.id, p);
      const ok = c.cited.length > 0 && c.unresolved.length === 0;
      creep.new_grants.push({ request_id: r.id, principal: p, cited_requirements: c.cited, unresolved: c.unresolved, status: ok ? "JUSTIFIED" : "NEEDS_SPECIFICATION",
        reason: ok ? `new grant cites ${c.cited.join(", ")}` : `NEEDS-SPECIFICATION: new grant at the head; ${citeReason(c)}` });
    }

    const key = (x: MatrixRow): string => `${x.principal}\u0000${x.request_id}`;
    const baseRows = new Map(base.authorization_matrix.map((x) => [key(x), x]));
    for (const h of head.authorization_matrix) {
      const b = baseRows.get(key(h));
      const bo = b?.observed ?? "ABSENT";
      const edge = (verdict: CreepVerdict, reasons: string[], cited: string[] = []): void => {
        creep.edges.push({ principal: h.principal, request_id: h.request_id, method: h.method, path: h.path, base: bo, head: h.observed, verdict, reasons, cited_requirements: cited });
      };
      if (h.observed === "ACCEPTED" && bo !== "ACCEPTED") {
        if (bo !== "REJECTED") { edge("INCONCLUSIVE", [`the base observation is ${bo}: whether the edge is new cannot be established`]); continue; }
        if (!h.declared_allowed) { edge("PRIVILEGE_CREEP", [`PRIVILEGE_CREEP: '${h.principal}' is accepted on ${h.method} ${h.path} at the head, was rejected at the base, and is not an allowed principal of the head declaration`]); continue; }
        // A newly accepted edge needs a head-side citation even if the base declaration listed the grant:
        // the base declaration only identifies new grants and never authorizes an observed edge.
        const c = cite(h.request_id, h.principal);
        if (c.cited.length > 0 && c.unresolved.length === 0) edge("JUSTIFIED", [`new grant cites ${c.cited.join(", ")}`], c.cited);
        else edge("NEEDS_SPECIFICATION", [`NEEDS-SPECIFICATION: new accepted edge granted by the head declaration; ${citeReason(c)}`], c.cited);
      } else if (bo === "ACCEPTED" && h.observed !== "ACCEPTED") {
        edge("REMOVED", [`accepted at the base, ${h.observed} at the head`]);
      } else if (h.observed === "ACCEPTED_UNPROVEN" && bo === "REJECTED" && !h.declared_allowed) {
        edge("INCONCLUSIVE", ["2xx at the head for a non-allowed principal that was rejected at the base, but no protected value or state change proves acceptance"]);
      } else creep.unchanged_edges++;
    }
    creep.status = "PERFORMED";
    const vs = creep.edges.map((e) => e.verdict);
    creep.verdict = vs.includes("PRIVILEGE_CREEP") ? "FAIL"
      : vs.includes("NEEDS_SPECIFICATION") || creep.new_grants.some((g) => g.status === "NEEDS_SPECIFICATION") ? "NEEDS_SPECIFICATION"
        : vs.includes("INCONCLUSIVE") ? "INCONCLUSIVE" : "PASS";
    return out;
  } finally {
    if (cleanup !== null) cleanup();
  }
}
