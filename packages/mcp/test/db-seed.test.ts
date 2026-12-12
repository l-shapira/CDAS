import { describe, expect, it } from "vitest";
import type { IdentityTableSchema } from "@cdas/repo-intel";
import { buildSeedPlan, SHADOW_IDENTITY, seedCommandFor } from "../src/db-seed.js";

const schema = (table: string, columns: string[]): IdentityTableSchema =>
  ({ signal: { path: "schema.prisma", line: 1, evidence: `model ${table} {` }, table, columns });

describe("buildSeedPlan", () => {
  it("builds assignments for recognized email/username/password/role columns", () => {
    const { plan, reason } = buildSeedPlan(schema("User", ["id", "email", "password", "role"]));
    expect(reason).toBeNull();
    expect(plan!.table).toBe("User");
    expect(plan!.assignments.map((a) => a.column)).toEqual(["email", "password", "role"]);
    expect(plan!.assignments.find((a) => a.column === "email")!.value).toBe(SHADOW_IDENTITY.email);
  });

  it("falls back to a username column when no email column exists", () => {
    const { plan } = buildSeedPlan(schema("User", ["id", "username"]));
    expect(plan!.assignments).toEqual([{ column: "username", value: SHADOW_IDENTITY.username }]);
  });

  it("refuses to seed when no email/username-shaped column was found", () => {
    const { plan, reason } = buildSeedPlan(schema("User", ["id", "created_at"]));
    expect(plan).toBeNull();
    expect(reason).toMatch(/no email\/username-shaped column/);
  });

  it("refuses to seed when the table name is not a safe SQL identifier", () => {
    const { plan, reason } = buildSeedPlan(schema('User"; DROP TABLE x; --', ["email"]));
    expect(plan).toBeNull();
    expect(reason).toMatch(/not a safe SQL identifier/);
  });

  it("skips an unrecognized column rather than guessing a value for it", () => {
    const { plan } = buildSeedPlan(schema("User", ["email", "favorite_color"]));
    expect(plan!.assignments).toEqual([{ column: "email", value: SHADOW_IDENTITY.email }]);
  });
});

describe("seedCommandFor", () => {
  const plan = { table: "User", assignments: [{ column: "email", value: SHADOW_IDENTITY.email }] };

  it("builds a psql command for postgres", () => {
    expect(seedCommandFor("postgres", plan)).toEqual(["psql", "-U", "postgres", "-c", `INSERT INTO "User" ("email") VALUES ('${SHADOW_IDENTITY.email}');`]);
  });

  it("builds a mysql command for mysql", () => {
    const cmd = seedCommandFor("mysql", plan);
    expect(cmd[0]).toBe("mysql");
    expect(cmd).toContain("-e");
  });

  it("builds a sqlcmd command for mssql", () => {
    const cmd = seedCommandFor("mssql", plan);
    expect(cmd[0]).toBe("/opt/mssql-tools/bin/sqlcmd");
  });

  it("builds a mongosh insertOne for mongodb", () => {
    const cmd = seedCommandFor("mongodb", plan);
    expect(cmd[0]).toBe("mongosh");
    expect(cmd.join(" ")).toContain("insertOne");
  });

  it("escapes a single quote in a seeded value for SQL engines", () => {
    const withQuote = { table: "User", assignments: [{ column: "email", value: "o'brien@test" }] };
    const cmd = seedCommandFor("postgres", withQuote);
    expect(cmd[cmd.length - 1]).toContain("'o''brien@test'");
  });
});
