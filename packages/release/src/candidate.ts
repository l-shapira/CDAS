import {
  existsSync,
  readdirSync,
  readFileSync,
  lstatSync,
  readlinkSync,
} from "node:fs";
import { join, relative, resolve } from "node:path";
import { canonicalJson, sha256Hex, type Clock, systemClock, logSwallowed, checkedSpawnSync, isCodebaseFile } from "@cdas/core";
import { ReleaseCandidate, SourceMode, DecisionRequest } from "./schemas.js";

export interface ManifestFileEntry {
  path: string; // POSIX relative path
  mode: "0644" | "0755" | "symlink";
  sha256: string;
  symlink_target?: string;
}

export interface CandidateResolutionOptions {
  root: string;
  scope?: string; // "REPO" or "COMPONENT:<relPath>"
  targetEnvironment: string;
  stage13ReceiptId: string;
  stage13ReceiptDigest: string;
  artifactDigest: string;
  configDigest: string;
  candidateId?: string;
  clock?: Clock;
}

/**
 * Normalizes a relative path to POSIX format.
 */
function toPosix(pathStr: string): string {
  return pathStr.replace(/\\/g, "/");
}

/**
 * Checks if a relative POSIX path matches any excluded glob or directory.
 */
function isExcluded(posixPath: string): boolean {
  return (
    posixPath === "node_modules" ||
    posixPath.startsWith("node_modules/") ||
    posixPath === ".git" ||
    posixPath.startsWith(".git/") ||
    posixPath === ".cdas" ||
    posixPath.startsWith(".cdas/") ||
    posixPath.startsWith("temp/") ||
    posixPath === "temp" ||
    posixPath === "release-journal.jsonl" ||
    posixPath === "journal-head.json" ||
    posixPath === "journal.lock" ||
    posixPath === "prepare.wal" ||
    posixPath.endsWith(".lock") ||
    posixPath.endsWith(".wal") ||
    posixPath === "receipts" ||
    posixPath.startsWith("receipts/") ||
    posixPath === "challenges" ||
    posixPath.startsWith("challenges/") ||
    posixPath.includes("/receipts/") ||
    posixPath.includes("/challenges/") ||
    posixPath.includes("/journal-head.json") ||
    posixPath.includes("/release-journal.jsonl")
  );
}

/**
 * Recursively walks a directory producing a deterministic, lexically sorted manifest of files.
 */
export function buildDirectoryManifest(
  dirRoot: string,
  subPathPrefix?: string,
  options: { includeNonCodeFiles?: boolean } = {},
): ManifestFileEntry[] {
  const baseDir = resolve(dirRoot);
  const targetDir = subPathPrefix ? resolve(baseDir, subPathPrefix) : baseDir;
  if (!existsSync(targetDir)) {
    throw new Error(`Directory '${targetDir}' does not exist`);
  }

  const entries: ManifestFileEntry[] = [];

  function walk(currentDir: string): void {
    const items = readdirSync(currentDir).sort();
    for (const item of items) {
      const fullPath = join(currentDir, item);
      const relPosix = toPosix(relative(baseDir, fullPath));

      if (isExcluded(relPosix)) continue;
      const lstat = lstatSync(fullPath);
      if (lstat.isDirectory()) {
        walk(fullPath);
        continue;
      }
      // Release source identity is scoped to the existing CDAS codebase filetype
      // classifier. Large exports, datasets, archives and other non-code files
      // must never be opened merely to create a source receipt. Artifact hashing
      // opts in to all files because a built artifact is a different input.
      if (!options.includeNonCodeFiles && !isCodebaseFile(relPosix)) continue;

      if (lstat.isSymbolicLink()) {
        const target = readlinkSync(fullPath);
        entries.push({
          path: relPosix,
          mode: "symlink",
          sha256: sha256Hex(target),
          symlink_target: target,
        });
      } else if (lstat.isFile()) {
        const content = readFileSync(fullPath);
        const isExec = (lstat.mode & 0o111) !== 0;
        entries.push({
          path: relPosix,
          mode: isExec ? "0755" : "0644",
          sha256: sha256Hex(content),
        });
      }
    }
  }

  walk(targetDir);

  // If subPathPrefix is specified (component release), include root workspace dependencies/configs
  if (subPathPrefix && subPathPrefix !== ".") {
    const rootConfigFiles = ["package.json", "package-lock.json", "tsconfig.json", "tsconfig.base.json"];
    for (const cfg of rootConfigFiles) {
      const cfgPath = join(baseDir, cfg);
      if (isCodebaseFile(cfg) && existsSync(cfgPath)) {
        const lstat = lstatSync(cfgPath);
        if (!lstat.isFile()) continue;
        const content = readFileSync(cfgPath);
        entries.push({
          path: toPosix(cfg),
          mode: (lstat.mode & 0o111) !== 0 ? "0755" : "0644",
          sha256: sha256Hex(content),
        });
      }
    }
  }

  // Lexically sort entries by path for deterministic hashing
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return entries;
}

/**
 * Resolves Git repository state (HEAD commit, modified/untracked files).
 */
export function resolveGitState(repoRoot: string): {
  gitCommit: string | null;
  isDirty: boolean;
  untrackedCount: number;
} {
  const gitDir = join(repoRoot, ".git");
  if (!existsSync(gitDir)) {
    return { gitCommit: null, isDirty: false, untrackedCount: 0 };
  }

  try {
    const head = checkedSpawnSync("candidate.git_head", "reading the Git HEAD commit for the release candidate", "git", ["rev-parse", "HEAD"], {
      cwd: repoRoot, timeout: 60_000, retryOnTimeout: true,
    });
    if (!head.ok) throw new Error(head.explanation);
    const headCommit = head.stdout.trim();

    const status = checkedSpawnSync("candidate.git_status", "reading the Git working-tree status for the release candidate", "git", ["--no-optional-locks", "-c", "core.fsmonitor=false", "status", "--porcelain"], {
      cwd: repoRoot, timeout: 120_000, maxBuffer: 512 * 1024 * 1024, retryOnTimeout: true,
    });
    if (!status.ok) throw new Error(status.explanation);
    const statusOutput = status.stdout.trim();

    const isDirty = statusOutput.length > 0;
    const lines = statusOutput ? statusOutput.split("\n") : [];
    const untrackedCount = lines.filter((l) => l.startsWith("??")).length;

    return {
      gitCommit: /^[0-9a-f]{40}$/.test(headCommit) ? headCommit : null,
      isDirty,
      untrackedCount,
    };
  } catch (e) { logSwallowed("candidate.resolve_git_state_failed", e);
    return { gitCommit: null, isDirty: false, untrackedCount: 0 };
  }
}

/**
 * Resolves a canonical ReleaseCandidate contract binding source snapshot,
 * manifest digest, Git state, Stage 13 receipt, and artifact digest.
 */
export function resolveReleaseCandidate(
  options: CandidateResolutionOptions
): { candidate: ReleaseCandidate; manifest: ManifestFileEntry[] } {
  const root = resolve(options.root);

  if (!options.stage13ReceiptId || options.stage13ReceiptId === "NONE") {
    throw new Error("INVALID_CANDIDATE: stage13ReceiptId must be a non-empty string");
  }
  if (!options.stage13ReceiptDigest) {
    throw new Error("INVALID_CANDIDATE: stage13ReceiptDigest is required");
  }
  if (!options.artifactDigest) {
    throw new Error("INVALID_CANDIDATE: artifactDigest is required");
  }
  if (!options.configDigest) {
    throw new Error("INVALID_CANDIDATE: configDigest is required");
  }

  const gitDir = join(root, ".git");
  const isGit = existsSync(gitDir);

  const gitState = isGit
    ? resolveGitState(root)
    : { gitCommit: null, isDirty: false, untrackedCount: 0 };

  const sourceMode: SourceMode = isGit ? "GIT" : "LOCAL_SNAPSHOT";

  let componentPrefix: string | undefined = undefined;
  if (options.scope && options.scope.startsWith("COMPONENT:")) {
    componentPrefix = options.scope.slice("COMPONENT:".length);
  }

  const manifest = buildDirectoryManifest(root, componentPrefix);
  const manifestDigest = sha256Hex(canonicalJson(manifest));

  // Compute the signed working-tree identity. Keep the existing wire field for signed receipt compatibility.
  const snapshotPreimage = {
    source_mode: sourceMode,
    git_commit: gitState.gitCommit,
    is_dirty: gitState.isDirty,
    manifest_digest: manifestDigest,
    scope: options.scope ?? "REPO",
  };
  const sourceSnapshotDigest = sha256Hex(canonicalJson(snapshotPreimage));

  const candidateId =
    options.candidateId ?? `CAND-${sha256Hex(sourceSnapshotDigest + options.targetEnvironment).slice(0, 16)}`;

  const candidate: ReleaseCandidate = {
    schema: "cdas.release_candidate.v1",
    candidate_id: candidateId,
    codebase_id: `codebase-${sha256Hex(toPosix(root)).slice(0, 12)}`,
    source_mode: sourceMode,
    source_snapshot_digest: sourceSnapshotDigest,
    manifest_digest: manifestDigest,
    git_commit: gitState.gitCommit,
    config_digest: options.configDigest,
    stage13_receipt_id: options.stage13ReceiptId,
    stage13_receipt_digest: options.stage13ReceiptDigest,
    artifact_digest: options.artifactDigest,
    target_environment: options.targetEnvironment,
    release_scope: options.scope ?? "REPO",
    created_at: (options.clock ?? systemClock).nowIso(),
  };

  return { candidate, manifest };
}

export interface TrustedReviewDisplayModel {
  title: string;
  candidate_id: string;
  target_environment: string;
  release_scope: string;
  source_mode: string;
  source_snapshot_digest: string;
  stage13_receipt_id: string;
  stage13_receipt_digest: string;
  artifact_digest: string;
  config_digest: string;
  policy_id: string;
  policy_version: number;
  policy_digest: string;
  decision: string;
  justification: string;
  waivers_count: number;
  waivers_digest: string;
  waiver_ids: string[];
  reviewer_id: string;
  public_key_id: string;
  challenge_nonce: string;
  expires_at: string;
  review_display_hash: string;
}

/**
 * Derives the canonical trusted review display model directly from the decision request,
 * guaranteeing that what is signed cryptographically binds the exact fields presented to the human reviewer.
 */
export function renderTrustedReviewDisplay(request: DecisionRequest): TrustedReviewDisplayModel {
  const model: Omit<TrustedReviewDisplayModel, "review_display_hash"> = {
    title: `CDAS AUTHORIZATION REVIEW - Candidate: ${request.candidate_id}`,
    candidate_id: request.candidate_id,
    target_environment: request.target_environment,
    release_scope: request.release_scope,
    source_mode: request.source_mode,
    source_snapshot_digest: request.source_snapshot_digest,
    stage13_receipt_id: request.stage13_receipt_id,
    stage13_receipt_digest: request.stage13_receipt_digest,
    artifact_digest: request.artifact_digest,
    config_digest: request.config_digest,
    policy_id: request.policy_id,
    policy_version: request.policy_version,
    policy_digest: request.policy_digest,
    decision: request.decision,
    justification: request.justification,
    waivers_count: request.waivers.length,
    waivers_digest: request.waivers_digest,
    waiver_ids: request.waivers.map((w) => w.waiver_id).sort(),
    reviewer_id: request.reviewer_id,
    public_key_id: request.public_key_id,
    challenge_nonce: request.nonce,
    expires_at: request.expires_at,
  };
  const review_display_hash = sha256Hex(canonicalJson(model));
  return {
    ...model,
    review_display_hash,
  };
}
