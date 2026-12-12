import { createHash, randomUUID } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import * as path from "node:path";
import { logSwallowed } from "@cdas/core";
import { resolveReportsDir, type LoadedConfig } from "./config.js";

/**
 * Requirement 7.7: Receipt capture in CDAS reports.
 * Record only; nothing depends on it.
 * When a report is written, include the receipt(s) that exist for that run, copied as they are:
 * receipt_id, source_mode, source_digest, review_sha256, and each scanner's record_sha256 and target_revision.
 * If no receipt exists, write "receipt: none" and nothing else.
 * Rules:
 * - It is a copy. Nothing reads it back.
 * - It is NOT included in any report digest or in any other hash.
 * - Removing the section must change nothing else in the report or in any result.
 * - Do not change receipt creation, receipt fields or the in-memory registry.
 */

export interface ReportScannerReceiptSummary {
  record_sha256?: string;
  target_revision?: string;
}

export interface ReportCapturedReceipt {
  receipt_id: string;
  source_mode: string;
  source_digest: string;
  review_sha256: string;
  scanners?: ReportScannerReceiptSummary[];
}

export function formatReportReceiptSection(receipts?: ReportCapturedReceipt[] | null): string {
  if (!receipts || receipts.length === 0) {
    return "receipt: none\n";
  }
  const lines: string[] = ["RECEIPTS:"];
  for (const r of receipts) {
    lines.push(`  receipt_id: ${r.receipt_id}`);
    lines.push(`  source_mode: ${r.source_mode}`);
    lines.push(`  source_digest: ${r.source_digest}`);
    lines.push(`  review_sha256: ${r.review_sha256}`);
    if (r.scanners && r.scanners.length > 0) {
      lines.push("  scanners:");
      for (const s of r.scanners) {
        if (s.record_sha256) lines.push(`    - record_sha256: ${s.record_sha256}`);
        if (s.target_revision) lines.push(`      target_revision: ${s.target_revision}`);
      }
    }
  }
  return lines.join("\n") + "\n";
}

export function stripReceiptSection(reportContent: string): string {
  const stripped = reportContent
    .replace(/^RECEIPTS:\r?\n(?:[ \t]+.*\r?\n?)*/gm, "")
    .replace(/^receipt: none\r?\n?/gm, "");
  return stripped.trimEnd() + "\n";
}

export function computeReportDigest(content: string): string {
  const stripped = stripReceiptSection(content);
  return createHash("sha256").update(stripped, "utf8").digest("hex");
}

function refuseReportInsideReviewedRoot(reportsDir: string, root: string | undefined): void {
  if (!root || !path.isAbsolute(root)) return;
  const rel = path.relative(path.resolve(root), path.resolve(reportsDir));
  if (rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel))) {
    throw new Error(`REPORTS_DIR_INSIDE_REVIEWED_ROOT: reports would be written under '${root}'; configure temp_dir outside the repository`);
  }
}

/** First line of a file (at most 1 KiB read), or null when the file is missing or unreadable. */
function firstLineOf(file: string): string | null {
  let fd: number | null = null;
  try {
    fd = openSync(file, "r");
    const buf = Buffer.alloc(1024);
    const got = readSync(fd, buf, 0, buf.length, 0);
    return buf.toString("utf8", 0, got).split(/\r?\n/)[0] ?? "";
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") logSwallowed("reports.sidecar_header_unreadable", e, { file }, "INFO");
    return null;
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch (e) { logSwallowed("reports.sidecar_close_failed", e, { file }, "INFO"); } }
  }
}

/**
 * Writes one sidecar file (a tool's full result) under the reports folder, at `relPath` = "<report>.details/<tool>.txt".
 * The path must be relative, free of ".." and stay inside the reports folder, or it is refused (throws). The file is not
 * rewritten when it already starts with `header` (the report is rebuilt after every tool call and most sidecars do not change).
 * No receipt section is added: a sidecar is plain result text.
 */
export function writeReportSidecar(
  relPath: string,
  header: string,
  text: string,
  options?: { config?: LoadedConfig | { reports_dir?: unknown } | null | undefined; root?: string | undefined },
): "WRITTEN" | "UNCHANGED" {
  if (relPath === "" || path.isAbsolute(relPath) || relPath.split(/[\\/]+/).includes("..")) throw new Error(`sidecar path refused: ${relPath}`);
  if (!text.startsWith(`${header}\n`)) throw new Error("sidecar text must start with its header line");
  const resolved = resolveReportsDir(options?.config, options?.root);
  refuseReportInsideReviewedRoot(resolved.dir, options?.root);
  const filePath = path.resolve(resolved.dir, relPath);
  const rel = path.relative(path.resolve(resolved.dir), filePath);
  if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) throw new Error(`sidecar path leaves the reports folder: ${relPath}`);
  if (firstLineOf(filePath) === header) return "UNCHANGED";
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, text, "utf8");
  return "WRITTEN";
}

/** Writes a complete machine-readable report artifact (for example the full DEDE discovery payload). */
export function writeReportArtifactSidecar(
  relPath: string,
  text: string,
  options?: { config?: LoadedConfig | { reports_dir?: unknown } | null | undefined; root?: string | undefined },
): "WRITTEN" | "UNCHANGED" {
  if (relPath === "" || path.isAbsolute(relPath) || relPath.split(/[\\/]+/).includes("..")) throw new Error(`sidecar path refused: ${relPath}`);
  const resolved = resolveReportsDir(options?.config, options?.root);
  refuseReportInsideReviewedRoot(resolved.dir, options?.root);
  const filePath = path.resolve(resolved.dir, relPath);
  const rel = path.relative(path.resolve(resolved.dir), filePath);
  if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) throw new Error(`sidecar path leaves the reports folder: ${relPath}`);
  if (existsSync(filePath) && readFileSync(filePath, "utf8") === text) return "UNCHANGED";
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, text, "utf8");
  return "WRITTEN";
}

export function writeReport(
  filename: string,
  content: string,
  options?: {
    config?: LoadedConfig | { reports_dir?: unknown } | null | undefined;
    root?: string | undefined;
    receipts?: ReportCapturedReceipt[] | null | undefined;
  },
): string {
  const resolved = resolveReportsDir(options?.config, options?.root);
  refuseReportInsideReviewedRoot(resolved.dir, options?.root);
  if (!existsSync(resolved.dir)) {
    mkdirSync(resolved.dir, { recursive: true });
  }
  const receiptSection = formatReportReceiptSection(options?.receipts);
  const fullContent = `${content.trimEnd()}\n\n${receiptSection}`;
  const filePath = path.resolve(resolved.dir, filename);
  const temporary = `${filePath}.${process.pid}.${randomUUID()}.tmp`;
  try {
    writeFileSync(temporary, fullContent, { encoding: "utf8", flag: "wx" });
    renameSync(temporary, filePath);
  } catch (e) {
    try { if (existsSync(temporary)) unlinkSync(temporary); } catch (cleanupError) { logSwallowed("reports.temporary_cleanup_failed", cleanupError, { temporary }, "INFO"); }
    throw e;
  }
  return filePath;
}
