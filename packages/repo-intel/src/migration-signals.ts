import type { SourceReader } from "./source.js";

/**
 * Stage 16c (D-Q1): migration-runner detection. Static and lexical only — the same discipline as `db-signals.ts`:
 * a marker file's presence names which migration runner the repo itself uses; the command to invoke it unattended
 * is the runner's own documented non-interactive form, never invented. Scope is the repo's own code and project
 * files, read only through `SourceReader` (no git metadata, works identically on a local non-git directory).
 */

export type MigrationRunnerId = "prisma" | "typeorm" | "efcore" | "knex";

export interface MigrationRunner {
  id: MigrationRunnerId;
  /** Marker file(s) whose presence identifies this runner; the `cwd` is that file's containing directory. */
  markerExts: readonly string[];
  markerRe: RegExp;
  /** The non-interactive command that applies pending migrations, run with `cwd` set to the marker's directory. */
  command: (markerPath: string) => string[];
}

const dirOf = (p: string): string => { const i = p.lastIndexOf("/"); return i === -1 ? "." : p.slice(0, i); };

export const MIGRATION_RUNNERS: readonly MigrationRunner[] = [
  {
    id: "prisma", markerExts: ["prisma"], markerRe: /\.prisma$/i,
    command: (p) => ["npx", "prisma", "migrate", "deploy", "--schema", p],
  },
  {
    id: "knex", markerExts: ["js", "cjs", "ts"], markerRe: /(^|\/)knexfile\.(js|cjs|ts)$/i,
    command: (p) => ["npx", "knex", "migrate:latest", "--knexfile", p],
  },
  {
    id: "typeorm", markerExts: ["js", "cjs", "ts"], markerRe: /(^|\/)(ormconfig\.(js|json)|data-source\.(js|ts))$/i,
    command: (p) => ["npx", "typeorm-ts-node-commonjs", "migration:run", "-d", p],
  },
  {
    id: "efcore", markerExts: ["csproj"], markerRe: /\.csproj$/i,
    command: (p) => ["dotnet", "ef", "database", "update", "--project", p],
  },
];

export interface MigrationSignal {
  runner: MigrationRunnerId;
  /** The marker file that identified this runner, relative to the repo root. */
  path: string;
}

/** Finds every migration-runner marker present in the repo, same discipline as `detectDbEngines`. */
export function detectMigrationRunners(reader: SourceReader): MigrationSignal[] {
  const out: MigrationSignal[] = [];
  for (const path of reader.files) {
    for (const runner of MIGRATION_RUNNERS) {
      if (!runner.markerRe.test(path)) continue;
      if (runner.id === "efcore") {
        // A .csproj only counts as an EF Core marker when it references the design-time package AND the repo has a Migrations/ folder under it.
        const text = reader.read(path);
        if (!text || !/EntityFrameworkCore\.Design/i.test(text)) continue;
        const hasMigrations = reader.files.some((f) => f.startsWith(`${dirOf(path)}/Migrations/`));
        if (!hasMigrations) continue;
      }
      out.push({ runner: runner.id, path });
    }
  }
  return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

export interface MigrationPlan {
  runner: MigrationRunnerId;
  /** Non-interactive command that applies this signal's pending migrations. */
  command: readonly string[];
  /** The marker file that drove detection, for audit. */
  path: string;
}

/** Picks the first detected migration runner and builds its unattended command. Returns null when none is found;
 * the caller never invents a migration command for a runner it did not detect. */
export function detectMigrationPlan(reader: SourceReader): MigrationPlan | null {
  const signals = detectMigrationRunners(reader);
  const first = signals[0];
  if (!first) return null;
  const runner = MIGRATION_RUNNERS.find((r) => r.id === first.runner)!;
  return { runner: first.runner, command: runner.command(first.path), path: first.path };
}
