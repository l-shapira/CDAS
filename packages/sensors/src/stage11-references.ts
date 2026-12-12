/**
 * Reference evidence, Phase 1 (Gate B directive section 8; user decisions 2026-10-22). A pure, deterministic reading of the bound
 * files: one record per reference to code or artifacts the reviewed source depends on but that a dependency registry does not supply
 * (git submodules, local project references, git / URL / path dependencies, CMake build-time downloads).
 *
 * Each record keeps separate facts: discovery (where and how it is declared), resolution (can the exact target be determined from the
 * declaration), verification (is the target's identity or content established), snapshot inclusion, and analysis status. Gap codes:
 *
 * - REF_TARGET_ABSENT: the target is expected inside the review snapshot, but no bound file is there;
 * - REF_OUT_OF_SCOPE: the target is outside the bound snapshot, including remote targets (never also ABSENT merely because a remote
 *   target is not present locally);
 * - REF_MUTABLE: the reference does not establish an immutable target identity (a branch, a tag, a named or unresolved revision, no
 *   revision, a URL with no content hash, a path outside the snapshot);
 * - REF_UNVERIFIED: the target's identity or content could not be verified.
 *
 * Several codes apply when each applies on its own. Unknown is not absent and unresolved is not defective: a target CDAS cannot place
 * is UNKNOWN, never ABSENT. CDAS never infers that a target is private or paywalled. Phase 1 invokes no git and reads no git internals,
 * so a submodule's pinned commit is unknown (REF_UNVERIFIED). Generated code is not detected (no specification yet). Not read in
 * Phase 1 (listed so that their absence is not taken for "no references"): lockfile-recorded resolutions, npm `workspace:` members,
 * Composer repositories, Gradle included builds, Cargo [patch] / [replace], go.work `use`, and CMake FetchContent_Populate's
 * direct-download form. uv `workspace = true` sources and Gemfile `git` / `path` blocks are reported in `notes`.
 *
 * Phase 1 semantics (confirmed by the user 2026-10-22) are unchanged by the wiring (Phase 2): runStage11Review records the references
 * in the review (cdas.stage11_review.v2), Gate A reports their gaps (stage11-gates.ts, REFERENCE_STRICT_BLOCKING_POLICY), and the
 * receipt carries the gap list only.
 */

import { base, dirOf, isRecord, parseJson, sortedUnique, type BoundReader } from "./lock-evidence.js";
import { NPM_DEP_FIELDS, pyName, readGoMod, toml } from "./lock-graph.js";
import { msbuildItems } from "./lock-ecosystems.js";
import { redactSecretValue } from "./stage11-dependency-record.js";

export const REFERENCE_GAP_CODES = ["REF_TARGET_ABSENT", "REF_OUT_OF_SCOPE", "REF_MUTABLE", "REF_UNVERIFIED"] as const;

/** What this reading covers, stated wherever reference evidence is reported, so that no result implies complete reference coverage. */
export const REFERENCE_DISCOVERY_SCOPE =
  "references are read from .gitmodules, MSBuild ProjectReference items, package.json, requirements*.txt / *.in, pyproject.toml, " +
  "Pipfile, Cargo.toml, Gemfile, go.mod replace directives and CMake FetchContent_Declare / ExternalProject_Add / file(DOWNLOAD); not " +
  "read: lockfile-recorded resolutions, npm workspace: members, Composer repositories, Gradle included builds, Cargo [patch] / " +
  "[replace], go.work use, FetchContent_Populate's direct-download form, git internals (submodule commits) and generated code";
export type ReferenceGapCode = (typeof REFERENCE_GAP_CODES)[number];

export const REFERENCE_KINDS = ["GIT_SUBMODULE", "PROJECT_REFERENCE", "GIT_DEPENDENCY", "URL_DEPENDENCY", "PATH_DEPENDENCY", "BUILD_DOWNLOAD"] as const;
export type ReferenceKind = (typeof REFERENCE_KINDS)[number];

/**
 * How the declaration identifies a revision. COMMIT (a full object id), CONTENT_HASH (a declared artifact digest) and PINNED_UNREAD
 * (the format pins one, as a gitlink does, but CDAS did not read it) establish an immutable identity; the others do not.
 */
export type RevisionForm = "COMMIT" | "CONTENT_HASH" | "PINNED_UNREAD" | "NAMED_REF" | "BRANCH" | "TAG" | "RANGE" | "NONE" | "VARIABLE" | "PATH";

export interface ReferenceRecord {
  kind: ReferenceKind;
  discovery: { mechanism: string; file: string; field: string };
  /** The dependency or project name the declaration gives, when it gives one. */
  name: string | null;
  /** The target exactly as written. */
  target: string;
  /** The remote location as written (URL or host shorthand); null for a local target. */
  remote: string | null;
  /** The snapshot-relative path the target names ("" = the root); null when remote, outside the snapshot or unresolved. */
  local_path: string | null;
  revision: { declared: string | null; form: RevisionForm; note: string };
  resolution: { status: "RESOLVED_PATH" | "DECLARED_IMMUTABLE" | "UNRESOLVED"; reason: string };
  verification: { status: "BOUND_IN_SNAPSHOT" | "NOT_VERIFIED" | "NO_TARGET"; reason: string };
  snapshot: { status: "INCLUDED" | "ABSENT" | "OUTSIDE" | "UNKNOWN"; files: number; reason: string };
  /** ANALYZED only when the target's files are in the snapshot and a completed Level A analysis examined them (directive section 8). */
  analysis: { status: "ANALYZED" | "NOT_PERFORMED" | "INCONCLUSIVE"; level_a: string[]; supporting: string[]; reason: string };
  /** For a target inside the snapshot: the dependency-declaring manifests under it and their lock-coverage status. */
  own_dependencies: { status: "RECORDED" | "NONE_FOUND" | "UNKNOWN"; manifests: { manifest: string; status: string }[]; reason: string };
  gaps: { code: ReferenceGapCode; reason: string }[];
  /** Credentials written into a URL (user:password@, a token as user, a credential query parameter) were replaced by redaction tokens. */
  credentials_redacted: boolean;
}

/** The parts of a Stage 11 analysis inventory entry this module reads (AnalysisInventoryEntry is assignable). */
export interface ReferenceAnalysisInput {
  analysis_id: string;
  source_level: "A" | "B" | null;
  completed: boolean;
  scope: { examined: number; examined_units: readonly string[]; truncated: boolean };
}

export interface ReferenceEvidenceOptions {
  /** The review's analysis inventory; omitted: analysis status is INCONCLUSIVE. */
  analyses?: readonly ReferenceAnalysisInput[];
  /** The review's dependency evidence (LockCoverage is assignable); omitted: own dependencies are UNKNOWN. */
  dependencyEvidence?: readonly { manifest: string; status: string }[];
}

export interface ReferenceEvidence {
  references: ReferenceRecord[];
  /** Declaring files CDAS could not read or parse, and declarations it saw but does not read: never dropped silently. */
  notes: { file: string; reason: string }[];
}

// Targets ----------------------------------------------------------------------------------------------------------------------------

type Target =
  | { local: { path: string } | { outside: string } | { absolute: string } | { unresolved: string }; remote?: undefined }
  | { remote: string; local?: undefined };

interface Draft {
  kind: ReferenceKind;
  mechanism: string;
  file: string;
  field: string;
  name: string | null;
  written: string;
  target: Target;
  revision: ReferenceRecord["revision"];
  /** A submodule's checkout lies in the snapshot but its pinned commit is not read: content present is still not verified. */
  submodule?: boolean;
  /** The directory whose files are the target's implementation (a referenced project file's directory). */
  scopeDir?: (p: string) => string;
}

/** `written` relative to `fromDir`, normalised; it never consults the file system. */
export function localTarget(fromDir: string, written: string): { path: string } | { outside: string } | { absolute: string } {
  const w = written.replace(/\\/g, "/");
  if (/^([A-Za-z]:\/|\/|~)/.test(w)) return { absolute: written };
  const parts = fromDir === "" ? [] : fromDir.split("/");
  for (const seg of w.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg !== "..") { parts.push(seg); continue; }
    if (parts.length === 0) return { outside: written };
    parts.pop();
  }
  return { path: parts.join("/") };
}

const HEX_OID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const VARIABLE = /\$\{|\$ENV\{|\$\(/;

/** A git revision as written; `key` is the format's own field when it names the kind (rev / tag / branch). */
function gitRevision(value: string | null, key: "rev" | "tag" | "branch" | "ref" | null): ReferenceRecord["revision"] {
  if (value === null || value.trim() === "") return { declared: null, form: "NONE", note: "no revision: the remote's default branch at retrieval time" };
  const v = value.trim();
  if (VARIABLE.test(v)) return { declared: value, form: "VARIABLE", note: "a variable CDAS does not evaluate" };
  if (key === "branch") return { declared: value, form: "BRANCH", note: "a branch moves" };
  if (key === "tag") return { declared: value, form: "TAG", note: "a tag can be moved or deleted" };
  if (HEX_OID.test(v)) return { declared: value, form: "COMMIT", note: "a full commit object id" };
  return { declared: value, form: "NAMED_REF", note: "a branch, tag or abbreviated id: it does not establish one commit" };
}

const PATH_REVISION: ReferenceRecord["revision"] = { declared: null, form: "PATH", note: "a path names whatever is at that location" };

function hashRevision(algoAndHex: string | null, note: string): ReferenceRecord["revision"] {
  if (algoAndHex === null) return { declared: null, form: "NONE", note: `no content hash: ${note}` };
  if (VARIABLE.test(algoAndHex)) return { declared: algoAndHex, form: "VARIABLE", note: "a variable CDAS does not evaluate" };
  return { declared: algoAndHex, form: "CONTENT_HASH", note: "a declared content hash (not checked: the artifact is not retrieved)" };
}

const IMMUTABLE = new Set<RevisionForm>(["COMMIT", "CONTENT_HASH", "PINNED_UNREAD"]);

const CREDENTIAL_PARAM = /([?&;][^=&;#\s]*(?:token|key|secret|sig|signature|password|passwd|auth|credential)[^=&;#\s]*=)([^&;#\s]+)/gi;

/**
 * `s` with credentials written into URLs replaced by redaction tokens: the password of `user:password@`, a lone user part of an
 * http(s) URL (a token in that position), and credential-named query parameters. An ssh user (`ssh://git@host`) is kept.
 */
export function redactUrlCredentials(s: string): string {
  // Idempotent: a value that is already a redaction token is kept, so redacted evidence can be re-checked with this function.
  const redact = (v: string): string => (/^\[REDACTED(?::[0-9a-f]{8})?\]$/.test(v) ? v : redactSecretValue(v));
  return s
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, (_m, scheme: string, info: string) => {
      if (redact(info) === info) return `${scheme}${info}@`;
      const colon = info.indexOf(":");
      if (colon >= 0) return `${scheme}${info.slice(0, colon)}:${redact(info.slice(colon + 1))}@`;
      return /ssh/i.test(scheme) ? `${scheme}${info}@` : `${scheme}${redact(info)}@`;
    })
    .replace(CREDENTIAL_PARAM, (_m, k: string, v: string) => `${k}${redact(v)}`);
}

// Records ----------------------------------------------------------------------------------------------------------------------------

function finish(d: Draft, files: readonly string[], opts: ReferenceEvidenceOptions): ReferenceRecord {
  const under = (p: string): string[] => files.filter((f) => p === "" || f === p || f.startsWith(`${p}/`));
  let local_path: string | null = null;
  let remote: string | null = null;
  let snapshot: ReferenceRecord["snapshot"];
  let resolution: ReferenceRecord["resolution"];
  let targetFiles: string[] = [];
  let scope = "";
  if (d.target.local !== undefined) {
    const t = d.target.local;
    if ("path" in t) {
      local_path = t.path;
      targetFiles = under(t.path);
      scope = d.scopeDir !== undefined ? d.scopeDir(t.path) : t.path;
      resolution = { status: "RESOLVED_PATH", reason: `resolves to ${t.path === "" ? "the snapshot root" : t.path} in the snapshot` };
      snapshot = targetFiles.length > 0
        ? { status: "INCLUDED", files: targetFiles.length, reason: `${targetFiles.length} bound file(s) at the target` }
        : { status: "ABSENT", files: 0, reason: "inside the snapshot, but no bound file is at the target" };
    } else if ("outside" in t) {
      resolution = { status: "RESOLVED_PATH", reason: "a relative path that leaves the snapshot root" };
      snapshot = { status: "OUTSIDE", files: 0, reason: "the path resolves outside the bound snapshot" };
    } else if ("absolute" in t) {
      resolution = { status: "UNRESOLVED", reason: "an absolute path: CDAS does not map absolute paths onto the snapshot" };
      snapshot = { status: "UNKNOWN", files: 0, reason: "whether an absolute path lies in the snapshot is not established" };
    } else {
      resolution = { status: "UNRESOLVED", reason: t.unresolved };
      snapshot = { status: "UNKNOWN", files: 0, reason: "the target cannot be determined from the declaration" };
    }
  } else {
    remote = d.target.remote;
    resolution = IMMUTABLE.has(d.revision.form)
      ? { status: "DECLARED_IMMUTABLE", reason: `the declaration names one ${d.revision.form === "COMMIT" ? "commit" : "artifact"}; CDAS did not retrieve it` }
      : { status: "UNRESOLVED", reason: `${d.revision.note}; CDAS did not resolve it` };
    snapshot = { status: "OUTSIDE", files: 0, reason: "a remote target: CDAS does not retrieve it" };
  }
  if (d.submodule === true) resolution = { status: "UNRESOLVED", reason: "the pinned commit is not read (Phase 1 invokes no git and reads no git internals)" };

  const verification: ReferenceRecord["verification"] = snapshot.status === "ABSENT" && d.submodule !== true
    ? { status: "NO_TARGET", reason: "nothing at the target to verify" }
    : snapshot.status === "INCLUDED" && d.submodule !== true
      ? { status: "BOUND_IN_SNAPSHOT", reason: "the target's files are bound to the source snapshot; that content is the target's identity" }
      : { status: "NOT_VERIFIED", reason: d.submodule === true
        ? "the checkout (if any) is not compared with the pinned commit, which CDAS did not read"
        : snapshot.status === "OUTSIDE" ? "the target is outside the snapshot and CDAS did not retrieve it" : "the target is not established" };

  const gaps: ReferenceRecord["gaps"] = [];
  if (snapshot.status === "ABSENT") gaps.push({ code: "REF_TARGET_ABSENT", reason: `${local_path ?? d.written}: ${snapshot.reason}` });
  if (snapshot.status === "OUTSIDE") gaps.push({ code: "REF_OUT_OF_SCOPE", reason: snapshot.reason });
  if (verification.status !== "BOUND_IN_SNAPSHOT" && snapshot.status !== "ABSENT" && !IMMUTABLE.has(d.revision.form))
    gaps.push({ code: "REF_MUTABLE", reason: d.revision.note });
  if (verification.status === "NOT_VERIFIED") gaps.push({ code: "REF_UNVERIFIED", reason: verification.reason });

  const target = redactUrlCredentials(d.written);
  const shownRemote = remote === null ? null : redactUrlCredentials(remote);
  return {
    kind: d.kind, discovery: { mechanism: d.mechanism, file: d.file, field: d.field }, name: d.name, target, remote: shownRemote, local_path,
    revision: d.revision, resolution, verification, snapshot,
    analysis: analysisOf(snapshot.status === "INCLUDED" ? under(scope) : null, opts.analyses),
    own_dependencies: ownDependencies(snapshot.status === "INCLUDED" ? scope : null, opts.dependencyEvidence),
    gaps,
    credentials_redacted: target !== d.written || shownRemote !== remote,
  };
}

/** Which completed analyses examined the target's files. Level A decides ANALYZED; Level B is listed but never sufficient. */
function analysisOf(targetFiles: string[] | null, analyses: readonly ReferenceAnalysisInput[] | undefined): ReferenceRecord["analysis"] {
  if (targetFiles === null) return { status: "NOT_PERFORMED", level_a: [], supporting: [], reason: "the target is not in the snapshot; its implementation was not reviewed" };
  if (analyses === undefined) return { status: "INCONCLUSIVE", level_a: [], supporting: [], reason: "no analysis inventory was supplied" };
  const t = new Set(targetFiles);
  const hits = (a: ReferenceAnalysisInput): string[] => a.scope.examined_units.filter((u) => t.has(u));
  const done = analyses.filter((a) => a.completed);
  const levelA = done.filter((a) => a.source_level === "A");
  const level_a = sortedUnique(levelA.filter((a) => hits(a).length > 0).map((a) => a.analysis_id));
  const supporting = sortedUnique(done.filter((a) => a.source_level !== "A" && hits(a).length > 0).map((a) => a.analysis_id));
  const partial = levelA.filter((a) => a.scope.truncated || a.scope.examined_units.length < a.scope.examined).map((a) => a.analysis_id);
  const examined = new Set(levelA.flatMap(hits)).size;
  if (level_a.length > 0)
    return { status: "ANALYZED", level_a, supporting, reason: `${partial.length > 0 ? "at least " : ""}${examined} of ${t.size} target file(s) examined by a completed Level A analysis` };
  if (partial.length > 0) return { status: "INCONCLUSIVE", level_a, supporting, reason: `examined-unit lists are capped for ${sortedUnique(partial).join(", ")}` };
  return { status: "NOT_PERFORMED", level_a, supporting, reason: "no completed Level A analysis examined the target's files" };
}

function ownDependencies(dir: string | null, evidence: ReferenceEvidenceOptions["dependencyEvidence"]): ReferenceRecord["own_dependencies"] {
  if (dir === null) return { status: "UNKNOWN", manifests: [], reason: "the target is not in the snapshot" };
  if (evidence === undefined) return { status: "UNKNOWN", manifests: [], reason: "no dependency evidence was supplied" };
  const manifests = evidence.filter((e) => dir === "" || e.manifest.startsWith(`${dir}/`)).map((e) => ({ manifest: e.manifest, status: e.status }))
    .sort((a, b) => (a.manifest < b.manifest ? -1 : a.manifest > b.manifest ? 1 : 0));
  return manifests.length > 0
    ? { status: "RECORDED", manifests, reason: "the target's dependency-declaring manifests, with their lock coverage" }
    : { status: "NONE_FOUND", manifests, reason: "no dependency-declaring manifest CDAS recognises under the target" };
}

// Readers ----------------------------------------------------------------------------------------------------------------------------

type Out = { drafts: Draft[]; notes: ReferenceEvidence["notes"] };
const lineOf = (text: string, index: number): number => text.slice(0, index).split("\n").length;

/** `.gitmodules`: one record per submodule section; the pinned commit lives in a gitlink CDAS does not read. */
function gitmodules(file: string, text: string, out: Out): void {
  const sections: { name: string; line: number; keys: Record<string, string> }[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const l = raw.replace(/^\s*[#;].*$/, "").trim();
    const h = /^\[\s*submodule\s+"([^"]*)"\s*\]$/.exec(l);
    if (h !== null) { sections.push({ name: h[1]!, line: i + 1, keys: {} }); return; }
    const kv = /^([A-Za-z][\w-]*)\s*=\s*(.*)$/.exec(l);
    if (kv !== null && sections.length > 0) sections[sections.length - 1]!.keys[kv[1]!.toLowerCase()] = kv[2]!.replace(/^"(.*)"$/, "$1");
  });
  for (const s of sections) {
    const path = s.keys["path"];
    if (path === undefined) { out.notes.push({ file, reason: `line ${s.line}: submodule "${s.name}" has no path` }); continue; }
    const t = localTarget(dirOf(file), path);
    out.drafts.push({
      kind: "GIT_SUBMODULE", mechanism: ".gitmodules", file, field: `line ${s.line}: submodule "${s.name}"`, name: s.name,
      written: s.keys["url"] !== undefined ? `${path} <- ${s.keys["url"]}` : path, target: { local: t }, submodule: true,
      revision: { declared: null, form: "PINNED_UNREAD", note: `the gitlink pins a commit, which CDAS did not read${s.keys["branch"] !== undefined ? `; branch = ${s.keys["branch"]} applies only to \`git submodule update --remote\`` : ""}` },
    });
  }
}

/** MSBuild ProjectReference. Items in an imported .props / .targets resolve against each importing project, so they stay unresolved. */
function projectReferences(file: string, text: string, out: Out): void {
  const imported = /\.(props|targets)$/i.test(file);
  for (const r of msbuildItems(text, "ProjectReference", file)) {
    const target: Target["local"] = VARIABLE.test(r.name) ? { unresolved: "an MSBuild property CDAS does not evaluate" }
      : imported ? { unresolved: "an item in an imported file resolves against each importing project's directory" }
        : localTarget(dirOf(file), r.name);
    out.drafts.push({ kind: "PROJECT_REFERENCE", mechanism: "MSBuild ProjectReference", file, field: "ProjectReference Include", name: null, written: r.name,
      target: { local: target }, revision: PATH_REVISION, scopeDir: dirOf });
  }
}

/** npm: `file:` / `link:` / `portal:` paths, git specs (including host shorthands), http(s) tarballs. */
function npm(file: string, text: string, out: Out): void {
  const m = parseJson(text);
  if (m === null) { out.notes.push({ file, reason: "not a JSON object; references not read" }); return; }
  for (const field of NPM_DEP_FIELDS) {
    if (!isRecord(m[field])) continue;
    for (const [name, spec] of Object.entries(m[field])) {
      if (typeof spec !== "string") continue;
      const s = spec.trim();
      const decl = { file, field, name, written: spec };
      const p = /^(file|link|portal):(.*)$/.exec(s);
      if (p !== null) { out.drafts.push({ ...decl, kind: "PATH_DEPENDENCY", mechanism: `npm ${p[1]}:`, target: { local: localTarget(dirOf(file), p[2]!) }, revision: PATH_REVISION }); continue; }
      const [loc, frag] = s.includes("#") ? [s.slice(0, s.indexOf("#")), s.slice(s.indexOf("#") + 1)] : [s, null];
      const rev = frag !== null && frag.startsWith("semver:")
        ? { declared: frag, form: "RANGE" as const, note: "a semver range over the repository's tags" } : gitRevision(frag, null);
      if (/^git(\+[a-z]+)?:|^(github|gitlab|bitbucket|gist):|^ssh:/.test(s) || /^https?:\/\/.*\.git$/.test(loc) || (/^[^\s@/:]+\/[^\s]+$/.test(s) && !s.startsWith(".")))
        out.drafts.push({ ...decl, kind: "GIT_DEPENDENCY", mechanism: "npm git spec", target: { remote: loc }, revision: rev });
      else if (/^https?:\/\//.test(s))
        out.drafts.push({ ...decl, kind: "URL_DEPENDENCY", mechanism: "npm tarball URL", target: { remote: s }, revision: hashRevision(null, "an npm manifest URL carries no integrity") });
    }
  }
}

/** One Python direct reference (`name @ x`, a requirements URL / path line, `-e x`); `hashes` are pip `--hash` options. */
function pythonDirect(file: string, field: string, name: string | null, x: string, hashes: string[], out: Out): void {
  const [loc, frag] = x.includes("#") ? [x.slice(0, x.indexOf("#")), x.slice(x.indexOf("#") + 1)] : [x, ""];
  const egg = /(?:^|&)egg=([A-Za-z0-9._-]+)/.exec(frag);
  const nm = name ?? (egg !== null ? pyName(egg[1]!) : null);
  const fragHash = /(?:^|&)(sha256|sha384|sha512|md5)=([0-9a-fA-F]+)/.exec(frag);
  const hash = fragHash !== null ? `${fragHash[1]}=${fragHash[2]}` : hashes.length > 0 ? hashes.join(" ") : null;
  const vcs = /^(git|hg|svn|bzr)\+([a-z]+:\/\/[^/]*\/[^@]*)(?:@(.+))?$/.exec(loc);
  const decl = { file, field, name: nm, written: x };
  if (vcs !== null) {
    out.drafts.push({ ...decl, kind: vcs[1] === "git" ? "GIT_DEPENDENCY" : "URL_DEPENDENCY", mechanism: `pip ${vcs[1]}+ URL`,
      target: { remote: `${vcs[1]}+${vcs[2]}` }, revision: vcs[1] === "git" ? gitRevision(vcs[3] ?? null, null)
        : vcs[3] !== undefined ? { declared: vcs[3], form: "NAMED_REF", note: `a ${vcs[1]} revision CDAS does not classify` } : { declared: null, form: "NONE", note: "no revision" } });
  } else if (/^file:/i.test(loc)) {
    out.drafts.push({ ...decl, kind: "PATH_DEPENDENCY", mechanism: "file: URL", target: { local: { absolute: loc } }, revision: PATH_REVISION });
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(loc)) {
    out.drafts.push({ ...decl, kind: "URL_DEPENDENCY", mechanism: "direct URL", target: { remote: loc }, revision: hashRevision(hash, "nothing fixes the artifact the URL serves") });
  } else {
    // A local project may carry extras (`-e .[dev]`); they select optional dependencies, not a location.
    out.drafts.push({ ...decl, kind: "PATH_DEPENDENCY", mechanism: "local path requirement", target: { local: localTarget(dirOf(file), loc.replace(/\[[^\]]*\]$/, "")) }, revision: PATH_REVISION });
  }
}

function requirements(file: string, text: string, out: Out): void {
  text.replace(/\\\r?\n/g, " ").split(/\r?\n/).forEach((raw, i) => {
    const l = raw.replace(/(^|\s)#(?!egg=|sha|md5|subdirectory=).*$/, "").trim();
    if (l === "") return;
    const hashes = [...l.matchAll(/--hash[=\s]+(\S+)/g)].map((h) => h[1]!);
    const field = `line ${i + 1}`;
    const e = /^(-e|--editable)(?:\s+|=)(\S+)/.exec(l);
    if (e !== null) { pythonDirect(file, field, null, e[2]!, hashes, out); return; }
    if (l.startsWith("-")) return; // -r / -c includes, index and option lines
    if (/^([a-z][a-z0-9+.-]*:\/\/|[a-z]+\+|file:|\.{1,2}(\/|\\|$)|\/|[A-Za-z]:\\)/i.test(l)) { pythonDirect(file, field, null, l.split(/\s/)[0]!, hashes, out); return; }
    const at = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*@\s*(\S+)/.exec(l);
    if (at !== null) pythonDirect(file, field, pyName(at[1]!), at[2]!, hashes, out);
  });
}

/** A Poetry / uv / Pipfile / Cargo source table: git (+ rev / tag / branch / ref), path, url, file. */
function sourceTable(file: string, field: string, name: string, v: Record<string, unknown>, mech: string, out: Out): void {
  const str = (k: string): string | null => (typeof v[k] === "string" ? v[k] as string : null);
  const git = str("git");
  if (git !== null) {
    const key = (["rev", "tag", "branch", "ref"] as const).find((k) => str(k) !== null) ?? null;
    out.drafts.push({ kind: "GIT_DEPENDENCY", mechanism: `${mech} git`, file, field, name, written: `git=${git}${key !== null ? ` ${key}=${str(key)!}` : ""}`,
      target: { remote: git }, revision: gitRevision(key === null ? null : str(key), key) });
    return;
  }
  const fileKey = str("file");
  const fileIsUrl = fileKey !== null && /^[a-z][a-z0-9+.-]*:\/\//i.test(fileKey);
  const path = str("path") ?? (fileKey !== null && !fileIsUrl ? fileKey : null);
  if (path !== null) {
    out.drafts.push({ kind: "PATH_DEPENDENCY", mechanism: `${mech} path`, file, field, name, written: `path=${path}`, target: { local: localTarget(dirOf(file), path) }, revision: PATH_REVISION });
    return;
  }
  const url = str("url") ?? (fileIsUrl ? fileKey : null);
  if (url === null) {
    if (v["workspace"] === true && mech === "uv") out.notes.push({ file, reason: `${field}.${name}: a uv workspace member, resolved by name; not read in Phase 1` });
    return;
  }
  out.drafts.push({ kind: "URL_DEPENDENCY", mechanism: `${mech} url`, file, field, name, written: `url=${url}`, target: { remote: url },
    revision: hashRevision(null, `a ${mech} URL source declares no hash`) });
}

function pyproject(file: string, text: string, out: Out): void {
  const t = toml(text, file);
  if (!t.ok) { out.notes.push({ file, reason: `${t.reason}; references not read` }); return; }
  const doc = t.value;
  const rec = (v: unknown): Record<string, unknown> => (isRecord(v) ? v : {});
  const project = rec(doc["project"]);
  const tool = rec(doc["tool"]);
  const poetry = rec(tool["poetry"]);
  const uv = rec(tool["uv"]);
  const pdm = rec(tool["pdm"]);
  const reqs = (v: unknown, field: string): void => {
    if (!Array.isArray(v)) return;
    for (const r of v) {
      if (typeof r !== "string") continue;
      const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*@\s*([^\s;]+)/.exec(r);
      if (m !== null) pythonDirect(file, field, pyName(m[1]!), m[2]!, [], out);
    }
  };
  const lists = (v: unknown, field: string): void => { for (const [g, l] of Object.entries(rec(v))) reqs(l, `${field}.${g}`); };
  const tables = (v: unknown, field: string, mech: string): void => {
    for (const [k, spec] of Object.entries(rec(v)))
      for (const s of Array.isArray(spec) ? spec : [spec]) if (isRecord(s)) sourceTable(file, field, pyName(k), s, mech, out);
  };
  reqs(project["dependencies"], "project.dependencies");
  lists(project["optional-dependencies"], "project.optional-dependencies");
  lists(doc["dependency-groups"], "dependency-groups");
  reqs(uv["dev-dependencies"], "tool.uv.dev-dependencies");
  lists(pdm["dev-dependencies"], "tool.pdm.dev-dependencies");
  tables(poetry["dependencies"], "tool.poetry.dependencies", "Poetry");
  tables(poetry["dev-dependencies"], "tool.poetry.dev-dependencies", "Poetry");
  for (const [g, grp] of Object.entries(rec(poetry["group"]))) tables(rec(grp)["dependencies"], `tool.poetry.group.${g}.dependencies`, "Poetry");
  tables(uv["sources"], "tool.uv.sources", "uv");
}

function pipfile(file: string, text: string, out: Out): void {
  const t = toml(text, file);
  if (!t.ok) { out.notes.push({ file, reason: `${t.reason}; references not read` }); return; }
  for (const field of ["packages", "dev-packages"])
    for (const [k, v] of Object.entries(isRecord(t.value[field]) ? t.value[field] : {})) if (isRecord(v)) sourceTable(file, field, pyName(k), v, "Pipfile", out);
}

function cargo(file: string, text: string, out: Out): void {
  const t = toml(text, file);
  if (!t.ok) { out.notes.push({ file, reason: `${t.reason}; references not read` }); return; }
  const tables = (v: unknown, field: string): void => {
    if (!isRecord(v)) return;
    for (const [k, s] of Object.entries(v)) if (isRecord(s)) sourceTable(file, field, typeof s["package"] === "string" ? s["package"] : k, s, "Cargo", out);
  };
  const doc = t.value;
  for (const f of ["dependencies", "dev-dependencies", "build-dependencies"]) tables(doc[f], f);
  for (const [k, tg] of Object.entries(isRecord(doc["target"]) ? doc["target"] : {}))
    if (isRecord(tg)) for (const f of ["dependencies", "dev-dependencies", "build-dependencies"]) tables(tg[f], `target.${k}.${f}`);
  if (isRecord(doc["workspace"])) tables(doc["workspace"]["dependencies"], "workspace.dependencies");
}

/** Gemfile `gem` lines with git / github / gitlab / bitbucket / path options. The Gemfile is code: only literal lines are read. */
function gemfile(file: string, text: string, out: Out): void {
  for (const m of text.matchAll(/^\s*gem\s+(['"])([^'"]+)\1([^\r\n]*)/gm)) {
    const opts: Record<string, string> = {};
    for (const o of m[3]!.matchAll(/(?:^|[\s,])(?::(\w+)\s*=>|(\w+):)\s*(['"])([^'"]*)\3/g)) opts[(o[1] ?? o[2])!] = o[4]!;
    const field = `line ${lineOf(text, m.index)}: gem`;
    const name = m[2]!;
    const host = (["git", "github", "gitlab", "bitbucket"] as const).find((k) => opts[k] !== undefined);
    if (host !== undefined) {
      const key = (["ref", "tag", "branch"] as const).find((k) => opts[k] !== undefined) ?? null;
      const remote = host === "git" ? opts["git"]! : `${host}: ${opts[host]!}`;
      out.drafts.push({ kind: "GIT_DEPENDENCY", mechanism: `Gemfile ${host}:`, file, field, name, written: m[3]!.trim().replace(/^,\s*/, ""),
        target: { remote }, revision: gitRevision(key === null ? null : opts[key]!, key) });
    } else if (opts["path"] !== undefined) {
      out.drafts.push({ kind: "PATH_DEPENDENCY", mechanism: "Gemfile path:", file, field, name, written: opts["path"], target: { local: localTarget(dirOf(file), opts["path"]) }, revision: PATH_REVISION });
    }
  }
  for (const b of text.matchAll(/^\s*(git|github|path)\s+(['"])([^'"]+)\2[^\r\n]*\bdo\b/gm))
    out.notes.push({ file, reason: `line ${lineOf(text, b.index)}: a \`${b[1]}\` block (${b[3]}) applies to the gems inside it; CDAS does not read block forms` });
}

/** go.mod `replace` directives whose target is a local directory. */
function gomod(file: string, text: string, out: Out): void {
  const mod = readGoMod(file, text);
  if (!mod.ok) { out.notes.push({ file, reason: `${mod.reason}; references not read` }); return; }
  for (const r of mod.value.replace)
    if (r.toVersion === null && /^(\.{1,2}(\/|$)|\/)/.test(r.to))
      out.drafts.push({ kind: "PATH_DEPENDENCY", mechanism: "go.mod replace", file, field: `replace ${r.from}${r.fromVersion !== null ? ` ${r.fromVersion}` : ""}`, name: r.from,
        written: r.to, target: { local: localTarget(dirOf(file), r.to) }, revision: PATH_REVISION });
}

// CMake ------------------------------------------------------------------------------------------------------------------------------

/** The file with comments blanked (line breaks kept, so offsets keep their line numbers). */
function cmakeStrip(text: string): string {
  let out = "";
  for (let i = 0; i < text.length;) {
    const c = text[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === "#") {
      const br = /^#\[(=*)\[/.exec(text.slice(i, i + 64));
      const end = br !== null ? text.indexOf(`]${br[1]}]`, i) : text.indexOf("\n", i);
      const stop = end < 0 ? text.length : br !== null ? end + br[1]!.length + 2 : end;
      out += text.slice(i, stop).replace(/[^\n]/g, " ");
      i = stop;
    } else { out += c; i++; }
  }
  return out;
}

function cmakeCalls(text: string): { command: string; line: number; args: string[] }[] {
  const s = cmakeStrip(text);
  const calls: { command: string; line: number; args: string[] }[] = [];
  for (const m of s.matchAll(/\b(FetchContent_Declare|ExternalProject_Add|file)\s*\(/gi)) {
    let depth = 1;
    let j = m.index + m[0].length;
    for (; j < s.length && depth > 0; j++) {
      if (s[j] === '"') { j++; while (j < s.length && s[j] !== '"') j += s[j] === "\\" ? 2 : 1; } else if (s[j] === "(") depth++; else if (s[j] === ")") depth--;
    }
    const body = s.slice(m.index + m[0].length, j - 1);
    const args = [...body.matchAll(/"((?:\\.|[^"\\])*)"|\[(=*)\[([\s\S]*?)\]\2\]|[^\s()"]+/g)].map((a) => a[1] !== undefined ? a[1].replace(/\\(.)/g, "$1") : a[3] ?? a[0]);
    calls.push({ command: m[1]!.toLowerCase(), line: lineOf(text, m.index), args });
  }
  return calls;
}

/** A CMake location: a URL is remote; ${CMAKE_CURRENT_LIST_DIR} (and in a CMakeLists.txt ${CMAKE_CURRENT_SOURCE_DIR}) is the file's directory. */
function cmakeLocation(file: string, v: string): Target {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v) && !/^file:/i.test(v)) return { remote: v };
  const here = base(file) === "CMakeLists.txt" ? /^\$\{CMAKE_CURRENT_(LIST|SOURCE)_DIR\}(\/|$)/ : /^\$\{CMAKE_CURRENT_LIST_DIR\}(\/|$)/;
  if (here.test(v)) { const rest = v.replace(here, ""); if (!VARIABLE.test(rest)) return { local: localTarget(dirOf(file), rest === "" ? "." : rest) }; }
  if (/^file:/i.test(v)) return { local: { absolute: v } };
  if (VARIABLE.test(v)) return { local: { unresolved: "the location contains a variable CDAS does not evaluate" } };
  return { local: { unresolved: "a relative location: CDAS does not establish the directory CMake resolves it against" } };
}

const CMAKE_KEYWORD = /^[A-Z][A-Z0-9_]*$/;

function cmake(file: string, text: string, out: Out): void {
  for (const c of cmakeCalls(text)) {
    if (c.command === "file") {
      if (c.args[0] !== "DOWNLOAD") continue;
      const url = c.args[1];
      if (url === undefined) { out.notes.push({ file, reason: `line ${c.line}: file(DOWNLOAD) with no URL` }); continue; }
      const at = (k: string): string | null => { const i = c.args.indexOf(k); return i >= 0 && c.args[i + 1] !== undefined ? c.args[i + 1]! : null; };
      const md5 = at("EXPECTED_MD5");
      out.drafts.push({ kind: "BUILD_DOWNLOAD", mechanism: "CMake file(DOWNLOAD)", file, field: `line ${c.line}: file(DOWNLOAD)`,
        name: c.args[2] ?? null, written: url, target: cmakeLocation(file, url),
        revision: hashRevision(at("EXPECTED_HASH") ?? (md5 !== null ? `MD5=${md5}` : null), "nothing fixes the content the URL serves") });
      continue;
    }
    const mech = c.command === "fetchcontent_declare" ? "CMake FetchContent" : "CMake ExternalProject";
    const name = c.args[0] ?? null;
    const vals = (k: string): string[] => {
      const i = c.args.indexOf(k);
      if (i < 0) return [];
      const vs: string[] = [];
      for (let j = i + 1; j < c.args.length && !CMAKE_KEYWORD.test(c.args[j]!); j++) vs.push(c.args[j]!);
      return vs;
    };
    const field = `line ${c.line}: ${c.command === "fetchcontent_declare" ? "FetchContent_Declare" : "ExternalProject_Add"}(${name ?? ""})`;
    const git = vals("GIT_REPOSITORY")[0];
    const urls = vals("URL");
    const other = ["SVN_REPOSITORY", "HG_REPOSITORY", "CVS_REPOSITORY"].find((k) => vals(k).length > 0);
    if (git !== undefined) {
      out.drafts.push({ kind: "BUILD_DOWNLOAD", mechanism: `${mech} git`, file, field, name, written: git, target: cmakeLocation(file, git),
        revision: gitRevision(vals("GIT_TAG")[0] ?? null, null) });
    } else if (urls.length > 0) {
      const hash = vals("URL_HASH")[0] ?? (vals("URL_MD5")[0] !== undefined ? `MD5=${vals("URL_MD5")[0]!}` : null);
      out.drafts.push({ kind: "BUILD_DOWNLOAD", mechanism: `${mech} URL`, file, field, name, written: urls.join(" "), target: cmakeLocation(file, urls[0]!),
        revision: hashRevision(hash, "nothing fixes the content the URL serves") });
      if (urls.length > 1) out.notes.push({ file, reason: `${field}: ${urls.length} URLs (mirrors); the record names the first` });
    } else if (other !== undefined) {
      out.drafts.push({ kind: "BUILD_DOWNLOAD", mechanism: `${mech} ${other.replace("_REPOSITORY", "").toLowerCase()}`, file, field, name, written: vals(other)[0]!,
        target: cmakeLocation(file, vals(other)[0]!), revision: { declared: null, form: "NONE", note: `a ${other} source; CDAS does not classify its revision` } });
    } else if (vals("DOWNLOAD_COMMAND").length > 0) {
      out.notes.push({ file, reason: `${field}: a custom DOWNLOAD_COMMAND; CDAS does not establish what it retrieves` });
    } else if (c.command === "fetchcontent_declare") {
      out.notes.push({ file, reason: `${field}: no GIT_REPOSITORY or URL CDAS reads (SOURCE_DIR or find_package only?); not recorded as a download` });
    }
  }
}

// Entry point ------------------------------------------------------------------------------------------------------------------------

const READERS: { match: (p: string) => boolean; read: (file: string, text: string, out: Out) => void }[] = [
  { match: (p) => base(p) === ".gitmodules", read: gitmodules },
  { match: (p) => /\.(csproj|fsproj|vbproj|vcxproj)$/i.test(p) || /^Directory\.Build\.(props|targets)$/i.test(base(p)), read: projectReferences },
  { match: (p) => base(p) === "package.json", read: npm },
  { match: (p) => /^requirements[^/]*\.(txt|in)$/.test(base(p)), read: requirements },
  { match: (p) => base(p) === "pyproject.toml", read: pyproject },
  { match: (p) => base(p) === "Pipfile", read: pipfile },
  { match: (p) => base(p) === "Cargo.toml", read: cargo },
  { match: (p) => base(p) === "Gemfile", read: gemfile },
  { match: (p) => base(p) === "go.mod", read: gomod },
  { match: (p) => base(p) === "CMakeLists.txt" || /\.cmake$/i.test(p), read: cmake },
];

/**
 * Reference evidence for a bound tree. `files` are the snapshot's bound paths (posix, relative); `read` returns a bound file's text.
 * Files under node_modules are installed packages, not declarations of the reviewed source, and are not read.
 */
export function collectReferenceEvidence(files: readonly string[], read: BoundReader, opts: ReferenceEvidenceOptions = {}): ReferenceEvidence {
  const out: Out = { drafts: [], notes: [] };
  for (const file of [...files].sort()) {
    if (file.split("/").includes("node_modules")) continue;
    const reader = READERS.find((r) => r.match(file));
    if (reader === undefined) continue;
    const r = read(file);
    if ("problem" in r) { out.notes.push({ file, reason: `${r.problem}; references not read` }); continue; }
    reader.read(file, r.text, out);
  }
  const key = (x: ReferenceRecord): string => [x.discovery.file, x.discovery.field, x.kind, x.name ?? "", x.target].join("\u0000");
  const references = out.drafts.map((d) => finish(d, files, opts)).sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
  const nkey = (n: { file: string; reason: string }): string => `${n.file}\u0000${n.reason}`;
  return { references, notes: out.notes.map((n) => ({ file: n.file, reason: redactUrlCredentials(n.reason) })).sort((a, b) => (nkey(a) < nkey(b) ? -1 : nkey(a) > nkey(b) ? 1 : 0)) };
}
