import type { SourceReader } from "./source.js";
import { logSwallowed } from "@cdas/core";

/**
 * Stage 16c: auth-architecture classification. Static and lexical only, same discipline as `db-signals.ts` — a
 * match is evidence of a *kind* of construct, never proof of what actually runs. This gates which identity-
 * synthesis sources (self-registration, DB seeding, token minting, seed credentials) can even be attempted for a
 * given repo: a third-party identity provider/BaaS cannot be reached from the no-network sandbox and its signing
 * key is never in the repo, so self-registration and token minting are foreclosed by construction whenever one is
 * detected. What remains possible depends on whether the repo ALSO keeps its own local identity table that its own
 * authorization logic reads (common even when login itself is delegated) — found separately by
 * `detectLocalIdentityTable`. Reads only the files `createReader`/`runInventory` already exposes, so this works
 * identically for a local, non-git directory and a cloned repo (user, 2026-11-02: "coding all of this for local
 * codebase, not just github repos") — nothing here depends on git metadata.
 */

export type AuthProviderId = "clerk" | "auth0" | "firebase_auth" | "okta" | "supabase_auth" | "cognito";

export interface AuthProviderVocab {
  id: AuthProviderId;
  packages: { npm?: readonly string[]; nuget?: readonly string[]; pip?: readonly string[] };
  /** Hostname fragment that identifies this provider in a literal config value (env var, appsettings, compose). */
  domainHint: RegExp;
}

export const AUTH_PROVIDERS: readonly AuthProviderVocab[] = [
  { id: "clerk", packages: { npm: ["@clerk/clerk-sdk-node", "@clerk/nextjs", "@clerk/clerk-react", "@clerk/backend"] }, domainHint: /\bclerk\.(accounts\.dev|com)\b/i },
  { id: "auth0", packages: { npm: ["auth0", "@auth0/auth0-react", "@auth0/nextjs-auth0", "express-openid-connect"], nuget: ["Auth0.AspNetCore.Authentication"], pip: ["auth0-python"] }, domainHint: /\bauth0\.com\b/i },
  { id: "firebase_auth", packages: { npm: ["firebase", "firebase-admin"], pip: ["firebase-admin"] }, domainHint: /\bfirebaseapp\.com\b|\bidentitytoolkit\.googleapis\.com\b/i },
  { id: "okta", packages: { npm: ["@okta/okta-sdk-nodejs", "@okta/okta-auth-js"], nuget: ["Okta.AspNetCore"], pip: ["okta"] }, domainHint: /\bokta\.com\b/i },
  { id: "supabase_auth", packages: { npm: ["@supabase/supabase-js", "@supabase/auth-helpers-nextjs", "@supabase/auth-js"], pip: ["supabase"] }, domainHint: /\bsupabase\.co\b/i },
  { id: "cognito", packages: { npm: ["amazon-cognito-identity-js", "@aws-sdk/client-cognito-identity-provider"], pip: ["boto3"] }, domainHint: /\bcognito-idp\.[a-z0-9-]+\.amazonaws\.com\b/i },
] as const;

export type AuthSignalSource = "dependency" | "domain-hint";

export interface AuthProviderSignal {
  provider: AuthProviderId;
  source: AuthSignalSource;
  path: string;
  line: number | null;
  evidence: string;
}

const base = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
const ext = (p: string): string => { const b = base(p); const i = b.lastIndexOf("."); return i > 0 ? b.slice(i + 1).toLowerCase() : ""; };
const INFO_EXT = new Set(["ini", "inf", "bat", "yaml", "yml", "json", "env", "cfg", "conf", "toml"]);
function isInfoFile(path: string): boolean {
  const b = base(path);
  if (/^\.env(\..+)?$/i.test(b)) return true;
  return INFO_EXT.has(ext(path));
}

function scanInfoFile(path: string, text: string, out: AuthProviderSignal[]): void {
  text.split(/\r?\n/).forEach((raw, i) => {
    for (const p of AUTH_PROVIDERS) if (p.domainHint.test(raw)) out.push({ provider: p.id, source: "domain-hint", path, line: i + 1, evidence: raw.trim() });
  });
}

function scanPackageJson(path: string, text: string, out: AuthProviderSignal[]): void {
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch (e) { logSwallowed("auth_signals.scan_package_json_failed", e, {}, "INFO"); return; }
  if (typeof parsed !== "object" || parsed === null) return;
  const deps: Record<string, unknown> = {
    ...(parsed as Record<string, unknown>).dependencies as Record<string, unknown> | undefined,
    ...(parsed as Record<string, unknown>).devDependencies as Record<string, unknown> | undefined,
  };
  for (const name of Object.keys(deps ?? {})) {
    for (const p of AUTH_PROVIDERS) if (p.packages.npm?.includes(name)) out.push({ provider: p.id, source: "dependency", path, line: null, evidence: `npm package ${name}` });
  }
}

function scanCsproj(path: string, text: string, out: AuthProviderSignal[]): void {
  const re = /<PackageReference\s+Include="([^"]+)"/gi;
  for (const m of text.matchAll(re)) {
    const name = m[1]!;
    for (const p of AUTH_PROVIDERS) if (p.packages.nuget?.some((n) => n.toLowerCase() === name.toLowerCase())) out.push({ provider: p.id, source: "dependency", path, line: null, evidence: `nuget package ${name}` });
  }
}

function scanRequirementsTxt(path: string, text: string, out: AuthProviderSignal[]): void {
  for (const raw of text.split(/\r?\n/)) {
    const name = raw.split(/[=<>!~\s;#]/)[0]?.trim().toLowerCase();
    if (!name) continue;
    for (const p of AUTH_PROVIDERS) if (p.packages.pip?.some((n) => n.toLowerCase() === name)) out.push({ provider: p.id, source: "dependency", path, line: null, evidence: `pip package ${name}` });
  }
}

/** Static, lexical third-party identity-provider/BaaS signals. Deterministic order: by path, then line. */
export function detectAuthProviders(reader: SourceReader): AuthProviderSignal[] {
  const out: AuthProviderSignal[] = [];
  for (const path of reader.files) {
    const b = base(path);
    let text: string | null = null;
    if (isInfoFile(path)) text = reader.read(path);
    else if (b === "package.json" || /\.csproj$/i.test(b) || /^(requirements|constraints)([-_.][^/]*)?\.txt$/i.test(b)) text = reader.read(path);
    if (text === null) continue;
    if (isInfoFile(path)) scanInfoFile(path, text, out);
    if (b === "package.json") scanPackageJson(path, text, out);
    if (/\.csproj$/i.test(b)) scanCsproj(path, text, out);
    if (/^(requirements|constraints)([-_.][^/]*)?\.txt$/i.test(b)) scanRequirementsTxt(path, text, out);
  }
  const key = (s: AuthProviderSignal): string => `${s.provider}|${s.source}|${s.path}|${s.line ?? ""}|${s.evidence}`;
  return [...new Map(out.map((s) => [key(s), s])).values()]
    .sort((a, b2) => (a.path === b2.path ? (a.line ?? 0) - (b2.line ?? 0) : a.path < b2.path ? -1 : 1));
}

/**
 * Whether the repo's OWN code defines a local identity/role table or model — e.g. a Prisma `model User {`, a
 * TypeORM/EF Core entity named User/Account/Role, or a SQL migration creating a `users`/`accounts`/`roles` table.
 * Found separately from `detectAuthProviders` because the two are independent: a repo can delegate login to a
 * third-party provider while still keeping its own shadow table its authorization middleware reads directly.
 */
export interface LocalIdentityTableSignal { path: string; line: number | null; evidence: string }

const IDENTITY_TABLE_RE = [
  /\bmodel\s+(User|Account|Role)\s*\{/, // Prisma schema.prisma
  /@Entity\s*\(\s*\)[\s\S]{0,80}?\bclass\s+(User|Account|Role)\b/, // TypeORM
  /\bDbSet<\s*(User|Account|Role)\w*\s*>/, // EF Core
  /\bCREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?["'`]?(users|accounts|roles)["'`]?/i, // raw SQL migration
];

function scanIdentityTableFile(path: string, text: string, out: LocalIdentityTableSignal[]): void {
  const lines = text.split(/\r?\n/);
  for (const re of IDENTITY_TABLE_RE) {
    const m = re.exec(text);
    if (!m) continue;
    const upTo = text.slice(0, m.index);
    const line = upTo.split(/\r?\n/).length;
    out.push({ path, line, evidence: (lines[line - 1] ?? m[0]).trim().slice(0, 200) });
  }
}

const IDENTITY_TABLE_EXT = new Set(["prisma", "ts", "js", "cs", "sql"]);
export function detectLocalIdentityTable(reader: SourceReader): LocalIdentityTableSignal[] {
  const out: LocalIdentityTableSignal[] = [];
  for (const path of reader.files) {
    if (!IDENTITY_TABLE_EXT.has(ext(path))) continue;
    const text = reader.read(path);
    if (text === null) continue;
    scanIdentityTableFile(path, text, out);
  }
  const key = (s: LocalIdentityTableSignal): string => `${s.path}|${s.line ?? ""}`;
  return [...new Map(out.map((s) => [key(s), s])).values()]
    .sort((a, b) => (a.path === b.path ? (a.line ?? 0) - (b.line ?? 0) : a.path < b.path ? -1 : 1));
}

/**
 * Stage 16c, synthesis source 2 (DB-seeding). Best-effort column names near a `LocalIdentityTableSignal`'s own
 * matched construct — static/lexical only, same evidence-not-proof discipline as the rest of this file. Scans the
 * block body immediately following the match (a Prisma `model { ... }`, a TypeORM/EF Core class's following `{...}`
 * is NOT attempted — those need real type parsing, out of scope here — or a SQL `CREATE TABLE (...)` column list).
 * Returns null when no column list can be found at all; the caller must never invent a column name past what this
 * finds, and must fall back to NOT_TESTED rather than guess a schema CDAS cannot see.
 */
export interface IdentityTableSchema { signal: LocalIdentityTableSignal; table: string; columns: readonly string[] }

/** Best-effort table name from the signal's own evidence line: the literal name for a raw SQL `CREATE TABLE`, or the
 * matched model/entity/class name for an ORM construct (its actual runtime table name may differ via a mapping
 * attribute CDAS does not resolve here — flagged as a guess, never asserted as fact, by the AUTHORIZATION_ONLY_SHADOW_IDENTITY caller). */
function identityTableName(evidence: string): string | null {
  const sql = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["'`]?(users|accounts|roles)["'`]?/i.exec(evidence);
  if (sql) return sql[1]!.toLowerCase();
  const orm = /\b(User|Account|Role)\b/.exec(evidence);
  return orm ? orm[1]! : null;
}

function blockBody(text: string, fromIndex: number, open: string, close: string): string | null {
  const i = text.indexOf(open, fromIndex);
  if (i === -1) return null;
  let depth = 1;
  for (let j = i + 1; j < text.length; j++) {
    if (text[j] === open) depth++;
    else if (text[j] === close) { depth--; if (depth === 0) return text.slice(i + 1, j); }
  }
  return null;
}

const COLUMN_LINE_RE = /^\s*[`"[]?([A-Za-z_][A-Za-z0-9_]*)[`"\]]?\s+[A-Za-z]/;
const SQL_RESERVED = new Set(["primary", "foreign", "key", "constraint", "unique", "check", "index"]);

export function detectIdentityTableSchema(reader: SourceReader, signal: LocalIdentityTableSignal): IdentityTableSchema | null {
  const text = reader.read(signal.path);
  if (text === null) return null;
  const table = identityTableName(signal.evidence);
  if (table === null) return null;
  let matchIndex = -1;
  for (const re of IDENTITY_TABLE_RE) { const m = re.exec(text); if (m !== null) { matchIndex = m.index; break; } }
  if (matchIndex === -1) return null;
  const isSql = /\bCREATE\s+TABLE\b/i.test(signal.evidence);
  const body = isSql ? blockBody(text, matchIndex, "(", ")") : blockBody(text, matchIndex, "{", "}");
  if (body === null) return null;
  const columns = [...new Set(
    body.split(/\r?\n|,/)
      .map((raw) => COLUMN_LINE_RE.exec(raw)?.[1])
      .filter((n): n is string => n !== undefined && !SQL_RESERVED.has(n.toLowerCase())),
  )];
  return columns.length > 0 ? { signal, table, columns } : null;
}

export type AuthArchitecture = "first_party" | "third_party_with_local_table" | "third_party_no_local_table";

export interface AuthArchitectureResult {
  architecture: AuthArchitecture;
  providers: readonly AuthProviderSignal[];
  localIdentityTable: readonly LocalIdentityTableSignal[];
}

/**
 * Classifies which identity-synthesis sources can even be attempted (user, 2026-11-02):
 * - `first_party`: no third-party IdP/BaaS signal found. All 4 synthesis sources (self-registration, DB seeding,
 *   token minting, seed credentials) remain candidates, decided by the existing per-source gates.
 * - `third_party_with_local_table`: a third-party IdP/BaaS is named, but the repo's own code also defines a local
 *   identity/role table. Self-registration and token minting are foreclosed (no network to the IdP; its signing
 *   key is never in the repo) — only DB-seeding a shadow row into that local table remains possible, and must be
 *   reported as `AUTHORIZATION_ONLY_SHADOW_IDENTITY` (it proves the app's authorization check, never its login path).
 * - `third_party_no_local_table`: a third-party IdP/BaaS is named and no local identity table was found. No source
 *   can synthesize a working identity; per user direction this is reported as a LIMITED minimal result (whatever
 *   unauthenticated-only probing is still possible), never a blank NOT_TESTED refusal.
 */
export function classifyAuthArchitecture(reader: SourceReader): AuthArchitectureResult {
  const providers = detectAuthProviders(reader);
  const localIdentityTable = detectLocalIdentityTable(reader);
  const architecture: AuthArchitecture = providers.length === 0 ? "first_party"
    : localIdentityTable.length > 0 ? "third_party_with_local_table" : "third_party_no_local_table";
  return { architecture, providers, localIdentityTable };
}
