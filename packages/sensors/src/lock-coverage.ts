/**
 * Dependency evidence of every manifest that declares dependencies (lock-evidence.ts holds the five facts). This file holds the npm
 * rules and the orchestrator; lock-ecosystems.ts holds the others.
 *
 * npm: a root package-lock.json / npm-shrinkwrap.json (lockfileVersion >= 2) covers a nested package.json only when the root
 * package.json `workspaces` include its directory AND the lock's `packages["<dir>"]` entry records exactly the dependencies the
 * manifest declares (names and specs, per field). A lock beside the manifest covers it the same way through `packages[""]`, unless a
 * workspace root also claims it (AMBIGUOUS). The graph is RESOLVED only when every edge reachable from the project's entry resolves,
 * by Node's lookup, to a locked, versioned package. yarn.lock, pnpm-lock.yaml and lockfileVersion 1 are linked but their graph is
 * UNSUPPORTED; their workspace membership is UNSUPPORTED.
 *
 * Paths are the bound POSIX paths compared case-sensitively (the tree's own spelling); the result does not depend on file order.
 */

import { npmWorkspaceMatch } from "@cdas/core";
import { cargoAssessor, composerAssessor, gemAssessor, goAssessor, gradleAssessor, malformedDeclaration, nugetAssessor, pythonAssessor, bound, linked, unlinked, type Assessment, type Assessor } from "./lock-ecosystems.js";
import { ancestors, base, dirOf, filesIn, isRecord, join, parseJson, PENDING_PARSE, relTo, sortedUnique, type AssessCtx, type BoundReader, type DeclarationEvidence, type LockCoverage, type NoDeclarationRecord } from "./lock-evidence.js";
import { NPM_DEP_FIELDS, npmGraph } from "./lock-graph.js";
import { constraint, npmClass, type DeclaredConstraint } from "./lock-constraints.js";

export type { BoundReader, LockCoverage, LockCoverageStatus, GraphStatus, LockParseStatus, NoDeclarationRecord } from "./lock-evidence.js";
export type { DeclaredConstraint, ConstraintClass } from "./lock-constraints.js";
export { withParseEvidence, scannerInventoryFile } from "./lock-evidence.js";

const NPM_LOCKS = /^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/;
const NPM_JSON_LOCKS = new Set(["package-lock.json", "npm-shrinkwrap.json"]);

/** Declared constraints of an npm manifest (all dependency fields), as written. */
function npmDeclared(m: Record<string, unknown>, file: string): DeclaredConstraint[] {
  return NPM_DEP_FIELDS.flatMap((k) => (isRecord(m[k]) ? Object.entries(m[k]) : [])
    .map(([n, spec]) => constraint(n, typeof spec === "string" ? spec : JSON.stringify(spec), npmClass(spec), file, k)));
}

export { npmWorkspaceMatch };

/** A parsed v2/v3 JSON lock. */
type NpmLock = { lock: string; version: number; pkgs: Record<string, unknown> | null };

function readNpmLock(ctx: AssessCtx, lock: string): NpmLock | { problem: string } {
  const lr = ctx.read(lock);
  if ("problem" in lr) return { problem: lr.problem };
  const lj = parseJson(lr.text);
  if (lj === null) return { problem: `${lock} is not a JSON object` };
  const v = lj["lockfileVersion"];
  if (typeof v !== "number") return { problem: `${lock} has no numeric lockfileVersion` };
  return { lock, version: v, pkgs: v >= 2 && isRecord(lj["packages"]) ? lj["packages"] : null };
}

/** One ancestor npm lock directory's claim on a nested manifest directory. */
type Claim =
  | { kind: "MEMBER"; lock: string; pkgs: Record<string, unknown>; rel: string; root: string }
  | { kind: "NONE"; lock: string; reason: string }
  | Problem;
type Problem = { kind: "UNSUPPORTED" | "MALFORMED" | "AMBIGUOUS"; lock: string | null; reason: string };

function npmAncestorClaim(lockDir: string, locks: string[], memberDir: string, ctx: AssessCtx): Claim {
  if (locks.length > 1) return { kind: "AMBIGUOUS", lock: null, reason: `${lockDir || "."} holds several lockfiles (${locks.join(", ")})` };
  const lock = locks[0]!;
  if (!NPM_JSON_LOCKS.has(base(lock))) return { kind: "UNSUPPORTED", lock, reason: `${lock}: CDAS does not evaluate ${base(lock)} workspace membership` };
  const rootManifest = join(lockDir, "package.json");
  if (!ctx.present.has(rootManifest)) return { kind: "NONE", lock, reason: `${lock} has no package.json beside it declaring workspaces` };
  const rm = ctx.read(rootManifest);
  if ("problem" in rm) return { kind: "MALFORMED", lock, reason: rm.problem };
  const rj = parseJson(rm.text);
  if (rj === null) return { kind: "MALFORMED", lock, reason: `${rootManifest} is not a JSON object` };
  const rel = relTo(lockDir, memberDir);
  const ws = npmWorkspaceMatch(rj["workspaces"], rel);
  if (!ws.ok) return { kind: "UNSUPPORTED", lock, reason: `${rootManifest}: ${ws.reason}` };
  const l = readNpmLock(ctx, lock);
  if ("problem" in l) return { kind: "MALFORMED", lock, reason: l.problem };
  if (l.pkgs === null) return { kind: "UNSUPPORTED", lock, reason: `${lock}: lockfileVersion ${l.version} has no "packages" map; workspace coverage cannot be shown` };
  const hasEntry = isRecord(l.pkgs[rel]);
  if (ws.member && hasEntry) return { kind: "MEMBER", lock, pkgs: l.pkgs, rel, root: rootManifest };
  if (ws.member) return { kind: "NONE", lock, reason: `${rel} is a workspace of ${rootManifest}, but ${lock} has no "packages" entry for it (lockfile out of date)` };
  if (hasEntry) return { kind: "AMBIGUOUS", lock, reason: `${lock} has an entry for ${rel}, but ${rootManifest} workspaces do not include it` };
  return { kind: "NONE", lock, reason: `${rel} is not a workspace of ${rootManifest}` };
}

/** The lock entry must record exactly what the manifest declares, field by field; otherwise the lock is out of date. */
function npmStale(lock: string, at: string, entry: Record<string, unknown>, path: string, manifest: Record<string, unknown>): string | null {
  const absent: string[] = [];
  const differ: string[] = [];
  for (const field of NPM_DEP_FIELDS) {
    const m = isRecord(manifest[field]) ? manifest[field] : {};
    const e = isRecord(entry[field]) ? entry[field] : {};
    for (const [n, spec] of Object.entries(m)) {
      if (!(n in e)) absent.push(n);
      else if (e[n] !== spec) differ.push(`${field} ${n} is ${JSON.stringify(spec)} in ${path} but ${JSON.stringify(e[n])} in ${lock}`);
    }
    for (const n of Object.keys(e)) if (!(n in m)) differ.push(`${lock} still records ${field} ${n}, which ${path} no longer declares`);
  }
  if (absent.length) return `${lock} entry for ${at || "."} lacks declared dependencies ${[...new Set(absent)].sort().join(", ")} (lockfile out of date)`;
  if (differ.length) return `${differ.sort().join("; ")} (lockfile out of date)`;
  return null;
}

function npmLinked(declaration: DeclarationEvidence, l: { lock: string; pkgs: Record<string, unknown> }, key: string, path: string, manifest: Record<string, unknown>, covered: string, paths: string[] = []): Assessment {
  const stale = npmStale(l.lock, key, l.pkgs[key] as Record<string, unknown>, path, manifest);
  if (stale !== null) return unlinked(declaration, "MISSING", l.lock, stale, paths);
  return linked(declaration, l.lock, [], npmGraph(l.lock, l.pkgs, key), covered, paths);
}

export const npmAssessor: Assessor = {
  ecosystem: "npm",
  isManifest: (p) => base(p) === "package.json",
  assess(path, text, ctx) {
    const mj = parseJson(text);
    if (mj === null) return malformedDeclaration([path], `${path} is not a JSON object`);
    const declared = npmDeclared(mj, path);
    if (declared.length === 0) return { none: `${path} declares nothing in ${NPM_DEP_FIELDS.join(", ")} (bundled and install-script downloads are not assessed)` };
    const declaration = bound([path], declared);
    const d = dirOf(path);
    const same = filesIn(ctx, d, NPM_LOCKS);
    const claims = ancestors(d).flatMap((a) => { const ls = filesIn(ctx, a, NPM_LOCKS); return ls.length ? [npmAncestorClaim(a, ls, d, ctx)] : []; });
    const members = claims.filter((c): c is Extract<Claim, { kind: "MEMBER" }> => c.kind === "MEMBER");
    const blocking = claims.filter((c): c is Problem => c.kind === "MALFORMED" || c.kind === "AMBIGUOUS");
    const unsupported = claims.filter((c): c is Problem => c.kind === "UNSUPPORTED");
    if (same.length > 1) return unlinked(declaration, "AMBIGUOUS", null, `several lockfiles beside the manifest: ${same.join(", ")}`, same);
    if (same.length === 1) {
      const lock = same[0]!;
      if (members.length > 0) return unlinked(declaration, "AMBIGUOUS", lock, `${lock} sits beside a workspace member of ${members.map((m) => m.lock).join(", ")} (npm uses the workspace root's lock)`, members.map((m) => m.lock));
      if (!NPM_JSON_LOCKS.has(base(lock))) return linked(declaration, lock, [], { status: "UNSUPPORTED", reason: `CDAS does not read dependency edges from ${base(lock)}` }, "lockfile beside the manifest");
      const l = readNpmLock(ctx, lock);
      if ("problem" in l) return unlinked(declaration, "MALFORMED", lock, l.problem);
      if (l.pkgs === null) return linked(declaration, lock, [], { status: "UNSUPPORTED", reason: `${lock}: lockfileVersion ${l.version} has no "packages" map; CDAS reads dependency edges from lockfileVersion 2 and 3 only` }, "lockfile beside the manifest");
      if (!isRecord(l.pkgs[""])) return unlinked(declaration, "MALFORMED", lock, `${lock} has no root ("") package entry`);
      return npmLinked(declaration, { lock, pkgs: l.pkgs }, "", path, mj, "lockfile beside the manifest");
    }
    if (blocking.length > 0) return unlinked(declaration, blocking[0]!.kind, blocking[0]!.lock, blocking.map((b) => b.reason).join("; "));
    if (members.length > 1) return unlinked(declaration, "AMBIGUOUS", null, `claimed as a workspace by several roots: ${members.map((m) => m.lock).join(", ")}`, members.map((m) => m.lock));
    if (members.length === 1) {
      const m = members[0]!;
      return npmLinked(declaration, m, m.rel, path, mj, `workspace member of ${m.root}; ${m.lock} entry records every declared dependency`, [m.root]);
    }
    if (unsupported.length > 0) return unlinked(declaration, "UNSUPPORTED", unsupported[0]!.lock, unsupported.map((u) => u.reason).join("; "));
    const none = claims.filter((c): c is Extract<Claim, { kind: "NONE" }> => c.kind === "NONE");
    return unlinked(declaration, "MISSING", none[0]?.lock ?? null, none.length ? none.map((c) => c.reason).join("; ") : "no lockfile");
  },
};

const ASSESSORS: readonly Assessor[] = [npmAssessor, goAssessor, gradleAssessor, nugetAssessor, pythonAssessor, cargoAssessor, composerAssessor, gemAssessor];

/**
 * Evidence for every manifest that declares dependencies. `files` are the scanned (bound, non-dependency-tree) paths; `read` returns
 * a bound file's text or the reason it cannot be trusted (unreadable, or changed after binding). Parse evidence is PENDING until
 * withParseEvidence attaches what the completed scanners reported.
 */
export function assessLockCoverage(files: readonly string[], read: BoundReader): LockCoverage[] {
  return assessDependencyEvidence(files, read).coverage;
}

/**
 * assessLockCoverage, plus the manifests that declare no dependencies requiring resolution (recorded with the limits of the reading,
 * never dropped; they need no lockfile and are never a gap).
 */
export function assessDependencyEvidence(files: readonly string[], read: BoundReader): { coverage: LockCoverage[]; noDeclarations: NoDeclarationRecord[] } {
  const sorted = [...files].sort();
  const ctx: AssessCtx = { files: sorted, present: new Set(sorted), read };
  const coverage: LockCoverage[] = [];
  const noDeclarations: NoDeclarationRecord[] = [];
  for (const path of sorted) {
    const a = ASSESSORS.find((x) => x.isManifest(path));
    if (a === undefined) continue;
    const mr = read(path);
    const r = "problem" in mr ? malformedDeclaration([path], mr.problem) : a.assess(path, mr.text, ctx);
    if (r === null) continue;
    if ("none" in r) { noDeclarations.push({ manifest: path, ecosystem: a.ecosystem, files: sortedUnique(r.files ?? [path]), reason: r.none }); continue; }
    coverage.push({ manifest: path, ecosystem: a.ecosystem, declaration: r.declaration, lockfile: r.lockfile, status: r.status, reason: r.reason, paths: r.paths, lockParsed: { ...PENDING_PARSE }, graph: r.graph });
  }
  return { coverage, noDeclarations };
}


