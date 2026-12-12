import { createHash } from "node:crypto";

/**
 * Stage 16b work item 1 (D2): the always-on leak oracle. A pure, signature-based scan of a response body for
 * information-disclosure classes (STRIDE I, OWASP A05 Security Misconfiguration / A09 Logging & Monitoring Failures).
 * Resolved (user, 2026-11-01, finish16.md item 1): a leak is reported as a SEPARATE finding, never folded into a case's
 * own verdict (see withLeak in oracle.ts). This module only detects and redacts; it assigns no verdict.
 */

export const LEAK_SCHEMA = "cdas.leak_finding.v1";

export const LEAK_CLASSES = [
  "DOTNET_STACK_TRACE",
  "NODE_STACK_TRACE",
  "PYTHON_STACK_TRACE",
  "DB_ERROR_TEXT",
  "ABSOLUTE_SERVER_PATH",
  "PRIVATE_KEY_MATERIAL",
  "CONNECTION_STRING",
  "FRAMEWORK_DEBUG_PAGE",
] as const;
export type LeakClass = (typeof LEAK_CLASSES)[number];

/** Bounded excerpt kept as evidence: a short prefix plus a hash, never the full match (no secret is stored in the clear). */
const EXCERPT_PREFIX_CHARS = 80;

export interface LeakFinding {
  class: LeakClass;
  /** Why the signature matched (fixed, human-readable; never repository content). */
  why: string;
  /** A bounded, non-secret excerpt: the first EXCERPT_PREFIX_CHARS characters of the match, then "...". */
  excerpt: string;
  /** SHA-256 of the full matched text, so an identical leak across responses is recognizable without storing it again. */
  match_sha256: string;
}

interface Signature {
  class: LeakClass;
  why: string;
  pattern: RegExp;
}

/**
 * Fixed, CDAS-owned signature table (never repository-supplied). One pattern may match several times; each match becomes
 * its own finding, capped per class per response so a single verbose page cannot flood the result.
 */
const SIGNATURES: readonly Signature[] = [
  { class: "DOTNET_STACK_TRACE", why: ".NET stack trace (\"at Namespace.Type.Method\" / \"System.Exception\" frames)", pattern: /\bat\s+[\w.]+\.[\w<>`\[\]]+\([^)\n]*\)(?:\s+in\s+[^\n]+:line\s+\d+)?/g },
  { class: "DOTNET_STACK_TRACE", why: "an unhandled .NET exception type name", pattern: /\bSystem\.[A-Za-z.]*Exception\b[^\n]{0,200}/g },
  { class: "NODE_STACK_TRACE", why: "a Node/V8 stack trace (\"at ... (file:line:col)\")", pattern: /\bat\s+[\w$.<>\[\] ]+\s+\((?:\/|[A-Za-z]:\\)[^\n)]+:\d+:\d+\)/g },
  { class: "PYTHON_STACK_TRACE", why: "a Python traceback (\"Traceback (most recent call last)\" / \"File \"...\", line\")", pattern: /Traceback \(most recent call last\):[\s\S]{0,400}?File "[^"\n]+", line \d+/g },
  { class: "DB_ERROR_TEXT", why: "database driver error text (SQL syntax, constraint or connection error)", pattern: /\b(?:ORA-\d{5}|SQLSTATE\[\w+\]|Npgsql\.[\w.]*Exception|MySqlException|System\.Data\.SqlClient\.SqlException|SQLITE_(?:ERROR|CONSTRAINT|BUSY)|duplicate key value violates unique constraint|syntax error at or near)\b[^\n]{0,200}/g },
  { class: "ABSOLUTE_SERVER_PATH", why: "an absolute server filesystem path (Unix home/var/app or Windows drive-letter path)", pattern: /(?:\/(?:home|usr|var|etc|opt|app|srv)\/[\w./-]{3,}|[A-Za-z]:\\(?:Users|Program Files|inetpub|Windows)\\[\w\\.-]{3,})/g },
  { class: "PRIVATE_KEY_MATERIAL", why: "a PEM private key or certificate block", pattern: /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{0,2000}?-----END (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g },
  { class: "CONNECTION_STRING", why: "a database/service connection string with embedded credentials", pattern: /\b(?:[A-Za-z][\w+]*:\/\/[^\s"'<>]+:[^\s"'<>@]+@[^\s"'<>]+|(?:Server|Host|Data Source)=[^;\n]+;[^\n]*(?:Password|Pwd)=[^;\n]+)/gi },
  { class: "FRAMEWORK_DEBUG_PAGE", why: "a framework developer/debug exception page marker", pattern: /\b(?:YSOD|An unhandled exception occurred while processing the request|Werkzeug Debugger|Whoops, looks like something went wrong|DEBUG = True|Server Error in '\/' Application)\b/g },
];

/** A class's matches above this count in one response are capped (the class and count are still reported once). */
const MAX_PER_CLASS = 5;

const excerptOf = (text: string): string => (text.length > EXCERPT_PREFIX_CHARS ? `${text.slice(0, EXCERPT_PREFIX_CHARS)}...` : text);
const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");

/** Scans a response body for leak signatures. Pure and deterministic: same body -> same findings, same order. */
export function detectLeaks(body: string): LeakFinding[] {
  const out: LeakFinding[] = [];
  for (const sig of SIGNATURES) {
    let count = 0;
    for (const m of body.matchAll(sig.pattern)) {
      if (count >= MAX_PER_CLASS) break;
      const text = m[0];
      out.push({ class: sig.class, why: sig.why, excerpt: excerptOf(text), match_sha256: sha256(text) });
      count++;
    }
  }
  return out;
}
