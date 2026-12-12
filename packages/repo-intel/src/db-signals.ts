import type { SourceReader } from "./source.js";
import { logSwallowed } from "@cdas/core";

/**
 * Stage 16c: database-engine detection. Every signal is static and lexical, the same discipline as `flow-vocab.ts`
 * and `webhooks.ts` — a match is evidence of a *kind* of construct, never proof that the engine is actually reachable.
 * Scope (user, 2026-11-01, D-Q1/D-Q3): the DB engine, connection method and any version are derived entirely from the
 * target's own code — connection strings, driver/ORM imports, and docker-compose service blocks — read only from
 * plaintext info/setup files (`.env*`, `.ini`, `.inf`, `.bat`, `.yaml`/`.yml`, `.json`), never from a secrets-manager
 * call CDAS cannot resolve in the no-network sandbox. Image version pinning is explicitly NOT done here (D-Q2):
 * this module only reports what the repo names (or that it names nothing); `packages/runner`'s companion layer
 * decides what image reference to actually pull.
 */

export type DbEngineId = "postgres" | "mysql" | "mongodb" | "redis" | "mssql" | "sqlite";

export interface DbEngineVocab {
  id: DbEngineId;
  /** Official Docker Hub repository name used when the repo names no version (D-Q2 vendor-latest fallback). Empty for file-based engines that never run as a companion container. */
  officialImage: string;
  /** Matches the repository portion of a docker-compose `image:` value. */
  composeImage: RegExp;
  packages: { npm?: readonly string[]; nuget?: readonly string[]; pip?: readonly string[] };
  /** Env/config var *names* strongly tied to this engine (e.g. `POSTGRES_PASSWORD`). */
  envNamePattern: RegExp;
  /** URL/connection-string scheme or ADO.NET keyword that identifies this engine in a literal value. */
  connectionStringHint: RegExp;
}

export const DB_ENGINES: readonly DbEngineVocab[] = [
  {
    id: "postgres", officialImage: "postgres", composeImage: /^(?:[^/]+\/)?(postgres|postgis)$/i,
    packages: { npm: ["pg", "postgres", "pg-promise"], nuget: ["Npgsql", "Npgsql.EntityFrameworkCore.PostgreSQL"], pip: ["psycopg2", "psycopg2-binary", "asyncpg"] },
    envNamePattern: /^(POSTGRES|PG|PGSQL)_/i, connectionStringHint: /postgres(ql)?:\/\//i,
  },
  {
    id: "mysql", officialImage: "mysql", composeImage: /^(?:[^/]+\/)?(mysql|mariadb)$/i,
    packages: { npm: ["mysql", "mysql2"], nuget: ["MySql.Data", "MySql.EntityFrameworkCore", "Pomelo.EntityFrameworkCore.MySql"], pip: ["mysqlclient", "pymysql", "mysql-connector-python"] },
    envNamePattern: /^(MYSQL|MARIADB)_/i, connectionStringHint: /mysql:\/\//i,
  },
  {
    id: "mongodb", officialImage: "mongo", composeImage: /^(?:[^/]+\/)?mongo$/i,
    packages: { npm: ["mongodb", "mongoose"], nuget: ["MongoDB.Driver"], pip: ["pymongo", "motor"] },
    envNamePattern: /^MONGO(DB)?_/i, connectionStringHint: /mongodb(\+srv)?:\/\//i,
  },
  {
    id: "redis", officialImage: "redis", composeImage: /^(?:[^/]+\/)?redis$/i,
    packages: { npm: ["redis", "ioredis"], nuget: ["StackExchange.Redis"], pip: ["redis"] },
    envNamePattern: /^REDIS_/i, connectionStringHint: /redis:\/\//i,
  },
  {
    id: "mssql", officialImage: "mcr.microsoft.com/mssql/server", composeImage: /^mcr\.microsoft\.com\/mssql\/server$/i,
    packages: { npm: ["mssql", "tedious"], nuget: ["Microsoft.EntityFrameworkCore.SqlServer", "System.Data.SqlClient", "Microsoft.Data.SqlClient"], pip: ["pyodbc"] },
    envNamePattern: /^(MSSQL|SQLSERVER)_/i, connectionStringHint: /(^|;)\s*(Server|Data Source)\s*=/i,
  },
  {
    id: "sqlite", officialImage: "", composeImage: /^$/,
    packages: { npm: ["sqlite3", "better-sqlite3"], nuget: ["Microsoft.EntityFrameworkCore.Sqlite"], pip: ["sqlite3"] },
    envNamePattern: /^SQLITE_/i, connectionStringHint: /sqlite:\/\//i,
  },
] as const;

export type DbSignalSource = "compose-image" | "connection-string" | "env-var-name" | "dependency";

export interface DbSignal {
  engine: DbEngineId;
  source: DbSignalSource;
  path: string;
  line: number | null;
  evidence: string;
  /** The version/tag the repo itself names (e.g. "16" from `postgres:16`); null when the repo names none. */
  versionHint: string | null;
}

export interface DbCandidate {
  engine: DbEngineId;
  /** From the repo's own docker-compose tag only (D-Q2); null means "no version named, use vendor-latest". */
  versionHint: string | null;
  /** The image repository the repo's compose file names when it is not the engine's official image (for example `mariadb` for the mysql engine); absent otherwise. */
  imageRepo?: string;
  signals: readonly DbSignal[];
}

const base = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
const ext = (p: string): string => { const b = base(p); const i = b.lastIndexOf("."); return i > 0 ? b.slice(i + 1).toLowerCase() : ""; };

/** Plaintext info/setup files only (D-Q3) — never a path that would require resolving a secrets-manager call. */
const INFO_EXT = new Set(["ini", "inf", "bat", "yaml", "yml", "json", "env", "cfg", "conf", "toml"]);
function isInfoFile(path: string): boolean {
  const b = base(path);
  if (/^\.env(\..+)?$/i.test(b)) return true;
  return INFO_EXT.has(ext(path));
}

/** Mask credentials in a connection-string line before it is kept as evidence; the engine/host shape is what matters, not the secret. */
function redact(line: string): string {
  return line
    .replace(/:\/\/([^/@\s]+):([^@\s]+)@/g, "://***:***@")
    .replace(/(password|pwd)\s*=\s*[^;"'\s]+/gi, "$1=***");
}

function splitImageRef(ref: string): { repo: string; tag: string | null } {
  const noDigest = ref.split("@")[0]!;
  const lastColon = noDigest.lastIndexOf(":");
  const lastSlash = noDigest.lastIndexOf("/");
  if (lastColon > lastSlash) return { repo: noDigest.slice(0, lastColon), tag: noDigest.slice(lastColon + 1) };
  return { repo: noDigest, tag: null };
}

function scanInfoFile(path: string, text: string, out: DbSignal[]): void {
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, i) => {
    const line = i + 1;
    const imageMatch = /image:\s*["']?([^"'\s#]+)["']?/i.exec(raw);
    if (imageMatch) {
      const { repo, tag } = splitImageRef(imageMatch[1]!);
      for (const eng of DB_ENGINES) if (eng.composeImage.source !== "^$" && eng.composeImage.test(repo)) {
        out.push({ engine: eng.id, source: "compose-image", path, line, evidence: raw.trim(), versionHint: tag });
      }
    }
    for (const eng of DB_ENGINES) {
      if (eng.connectionStringHint.test(raw)) out.push({ engine: eng.id, source: "connection-string", path, line, evidence: redact(raw.trim()), versionHint: null });
    }
    const nameMatch = /^\s*["']?([A-Za-z_][A-Za-z0-9_.]*)["']?\s*[:=]/.exec(raw);
    if (nameMatch) {
      const name = nameMatch[1]!.toUpperCase().replace(/\./g, "_");
      for (const eng of DB_ENGINES) if (eng.envNamePattern.test(name)) out.push({ engine: eng.id, source: "env-var-name", path, line, evidence: nameMatch[1]!, versionHint: null });
    }
  });
}

function scanPackageJson(path: string, text: string, out: DbSignal[]): void {
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch (e) { logSwallowed("db_signals.scan_package_json_failed", e, {}, "INFO"); return; }
  if (typeof parsed !== "object" || parsed === null) return;
  const deps: Record<string, unknown> = {
    ...(parsed as Record<string, unknown>).dependencies as Record<string, unknown> | undefined,
    ...(parsed as Record<string, unknown>).devDependencies as Record<string, unknown> | undefined,
  };
  for (const name of Object.keys(deps ?? {})) {
    for (const eng of DB_ENGINES) if (eng.packages.npm?.includes(name)) out.push({ engine: eng.id, source: "dependency", path, line: null, evidence: `npm package ${name}`, versionHint: null });
  }
}

function scanCsproj(path: string, text: string, out: DbSignal[]): void {
  const re = /<PackageReference\s+Include="([^"]+)"/gi;
  for (const m of text.matchAll(re)) {
    const name = m[1]!;
    for (const eng of DB_ENGINES) if (eng.packages.nuget?.some((p) => p.toLowerCase() === name.toLowerCase())) out.push({ engine: eng.id, source: "dependency", path, line: null, evidence: `nuget package ${name}`, versionHint: null });
  }
}

function scanRequirementsTxt(path: string, text: string, out: DbSignal[]): void {
  for (const raw of text.split(/\r?\n/)) {
    const name = raw.split(/[=<>!~\s;#]/)[0]?.trim().toLowerCase();
    if (!name) continue;
    for (const eng of DB_ENGINES) if (eng.packages.pip?.some((p) => p.toLowerCase() === name)) out.push({ engine: eng.id, source: "dependency", path, line: null, evidence: `pip package ${name}`, versionHint: null });
  }
}

/** Static, lexical database-engine signals found in the repo's own files. Deterministic order: by path, then line. */
export function detectDbEngines(reader: SourceReader): DbSignal[] {
  const out: DbSignal[] = [];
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
  const key = (s: DbSignal): string => `${s.engine}|${s.source}|${s.path}|${s.line ?? ""}|${s.evidence}`;
  return [...new Map(out.map((s) => [key(s), s])).values()]
    .sort((a, b2) => (a.path === b2.path ? (a.line ?? 0) - (b2.line ?? 0) : a.path < b2.path ? -1 : 1));
}

/** Groups signals per engine; `versionHint` is taken only from a compose-image signal (the repo's own named tag), never invented. */
export function dbCandidatesFromSignals(signals: readonly DbSignal[]): DbCandidate[] {
  const byEngine = new Map<DbEngineId, DbSignal[]>();
  for (const s of signals) {
    const arr = byEngine.get(s.engine);
    if (arr) arr.push(s); else byEngine.set(s.engine, [s]);
  }
  return [...byEngine.entries()]
    .map(([engine, sigs]) => {
      const named = sigs.find((s) => s.source === "compose-image" && s.versionHint);
      const repo = named ? imageRepoOf(named.evidence) : null;
      const official = DB_ENGINES.find((e) => e.id === engine)?.officialImage ?? "";
      // The tag belongs to the image the repo names (mariadb:11 is a MariaDB tag, not a MySQL one), so keep that image when it is not the official one.
      return { engine, versionHint: named?.versionHint ?? null, ...(repo && repo.toLowerCase() !== official.toLowerCase() ? { imageRepo: repo } : {}), signals: sigs };
    })
    .sort((a, b) => (a.engine < b.engine ? -1 : 1));
}

/** The repository part of a compose `image: repo:tag` evidence line, or null when it cannot be read. */
function imageRepoOf(evidence: string): string | null {
  const m = /image:\s*["']?([^"'\s#]+)["']?/i.exec(evidence);
  return m ? splitImageRef(m[1]!).repo || null : null;
}
