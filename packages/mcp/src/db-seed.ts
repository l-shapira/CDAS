import type { IdentityTableSchema } from "@cdas/repo-intel";
import { runDbSetupCommand, type DbCompanionHandle, type DockerCli } from "@cdas/runner";

/**
 * Stage 16c, synthesis source 2 (DB-seeding a shadow identity row). Only reachable for `third_party_with_local_table`
 * repos (per `classifyAuthArchitecture`): self-registration and token minting are foreclosed there (no network to the
 * IdP; its signing key is never in the repo), so a row inserted directly into the repo's own local identity/role
 * table is the only identity-synthesis source that remains. The result MUST be labeled `AUTHORIZATION_ONLY_SHADOW_IDENTITY`
 * by the caller — it proves the app's authorization check reading that table, never its (delegated) login path.
 *
 * Column recognition is intentionally narrow and literal: a column name must contain one of a few well-known
 * fragments (email/username/password/role) to get a synthesized value; every other column CDAS found but does not
 * recognize is left out of the INSERT entirely (never guessed, never defaulted to an invented value) — if that
 * leaves the statement without even an email/username-shaped column, seeding is refused with a reason, never sent
 * as a best-effort guess with holes in it.
 */

export interface ShadowIdentitySeed { email: string; username: string; passwordColumnValue: string; role: string }

/** Fixed, deterministic — never a real credential, never randomly generated (same discipline as self-registration). */
export const SHADOW_IDENTITY: ShadowIdentitySeed = {
  email: "cdas-synth-shadow@cdas-probe.test", username: "cdas-synth-shadow", passwordColumnValue: "cdas-synth-shadow-not-a-real-hash", role: "user",
};

const IDENTIFIER_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export interface SeedPlan { table: string; assignments: Array<{ column: string; value: string }> }

/** Builds the column/value assignments this schema supports, or null (with a reason) when no email/username-shaped
 * column was found at all — the minimum needed for the row to be a distinguishable identity. */
export function buildSeedPlan(schema: IdentityTableSchema): { plan: SeedPlan | null; reason: string | null } {
  if (!IDENTIFIER_RE.test(schema.table)) return { plan: null, reason: `${schema.signal.path}: table/model name "${schema.table}" is not a safe SQL identifier; refusing to seed` };
  const assignments: Array<{ column: string; value: string }> = [];
  let hasIdentifier = false;
  for (const column of schema.columns) {
    if (!IDENTIFIER_RE.test(column)) continue;
    const c = column.toLowerCase();
    if (c.includes("email")) { assignments.push({ column, value: SHADOW_IDENTITY.email }); hasIdentifier = true; }
    else if (c.includes("username") || c === "name" || c === "user_name") { assignments.push({ column, value: SHADOW_IDENTITY.username }); hasIdentifier = true; }
    else if (c.includes("password")) { assignments.push({ column, value: SHADOW_IDENTITY.passwordColumnValue }); }
    else if (c.includes("role")) { assignments.push({ column, value: SHADOW_IDENTITY.role }); }
  }
  if (!hasIdentifier) return { plan: null, reason: `${schema.signal.path}: no email/username-shaped column was found in "${schema.table}"; refusing to seed an unidentifiable row` };
  return { plan: { table: schema.table, assignments }, reason: null };
}

const sqlLiteral = (v: string): string => `'${v.replace(/'/g, "''")}'`;

/** The one-shot seed command for each relational engine this companion speaks (never attempted for redis/sqlite — neither
 * has a row/table concept a shadow identity can be seeded into; those repos stay NOT_TESTED for this source, same as DB-provisioning). */
export function seedCommandFor(engine: "postgres" | "mysql" | "mssql" | "mongodb", plan: SeedPlan): string[] {
  if (engine === "mongodb") {
    const doc = Object.fromEntries(plan.assignments.map((a) => [a.column, a.value]));
    return ["mongosh", "--quiet", "--eval", `db.getSiblingDB('postgres').${plan.table}.insertOne(${JSON.stringify(doc)})`];
  }
  const cols = plan.assignments.map((a) => `"${a.column}"`).join(", ");
  const vals = plan.assignments.map((a) => sqlLiteral(a.value)).join(", ");
  const sql = `INSERT INTO "${plan.table}" (${cols}) VALUES (${vals});`;
  if (engine === "postgres") return ["psql", "-U", "postgres", "-c", sql];
  if (engine === "mysql") return ["mysql", "-u", "root", "-e", sql];
  return ["/opt/mssql-tools/bin/sqlcmd", "-S", "localhost", "-U", "sa", "-P", "cdas-Synthesized1!", "-Q", sql];
}

export interface SeedShadowIdentityResult { seeded: boolean; evidence: string }

/** Runs the seed command inside the already-provisioned, already-ready companion. Never throws: a failed INSERT is
 * reported with the companion's own stderr, never as a thrown error that would abort the surrounding review. */
export async function seedShadowIdentity(
  cli: DockerCli, companion: DbCompanionHandle, engine: "postgres" | "mysql" | "mssql" | "mongodb", schema: IdentityTableSchema,
): Promise<SeedShadowIdentityResult & { reason: string | null }> {
  const { plan, reason } = buildSeedPlan(schema);
  if (plan === null) return { seeded: false, evidence: "", reason };
  const cmd = seedCommandFor(engine, plan);
  const run = await runDbSetupCommand(cli, companion.name, cmd, 20_000, 65_536);
  if (run.outcome !== "EXITED" || run.exit_code !== 0) {
    return { seeded: false, evidence: "", reason: `${schema.signal.path}: seed command did not complete (${run.outcome}, exit ${String(run.exit_code)}): ${run.stderr.split(/\r?\n/)[0] ?? ""}` };
  }
  return { seeded: true, evidence: `inserted into "${plan.table}" (${plan.assignments.map((a) => a.column).join(", ")})`, reason: null };
}
