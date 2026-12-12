import { describe, expect, it } from "vitest";
import type { SourceReader } from "../src/source.js";
import { detectMigrationPlan, detectMigrationRunners } from "../src/migration-signals.js";

function stubReader(files: Record<string, string>): SourceReader {
  return {
    root: "/repo",
    binding: {} as SourceReader["binding"],
    files: Object.keys(files).sort(),
    has: (p) => p in files,
    read: (p) => files[p] ?? null,
    head: (p, n) => (files[p] ?? "").slice(0, n),
  };
}

describe("detectMigrationRunners", () => {
  it("finds a Prisma schema", () => {
    const reader = stubReader({ "prisma/schema.prisma": "model User {\n  id String @id\n}\n" });
    expect(detectMigrationRunners(reader)).toEqual([{ runner: "prisma", path: "prisma/schema.prisma" }]);
  });

  it("finds a Knex knexfile", () => {
    const reader = stubReader({ "knexfile.js": "module.exports = { client: 'pg' };\n" });
    expect(detectMigrationRunners(reader)).toEqual([{ runner: "knex", path: "knexfile.js" }]);
  });

  it("finds a TypeORM data-source", () => {
    const reader = stubReader({ "src/data-source.ts": "export const AppDataSource = new DataSource({});\n" });
    expect(detectMigrationRunners(reader)).toEqual([{ runner: "typeorm", path: "src/data-source.ts" }]);
  });

  it("finds an EF Core project only when it references the Design package and has a Migrations folder", () => {
    const withBoth = stubReader({
      "Api/Api.csproj": '<Project><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore.Design" /></ItemGroup></Project>',
      "Api/Migrations/001_Init.cs": "// migration",
    });
    expect(detectMigrationRunners(withBoth)).toEqual([{ runner: "efcore", path: "Api/Api.csproj" }]);

    const noMigrationsFolder = stubReader({
      "Api/Api.csproj": '<Project><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore.Design" /></ItemGroup></Project>',
    });
    expect(detectMigrationRunners(noMigrationsFolder)).toEqual([]);

    const noDesignPackage = stubReader({
      "Api/Api.csproj": "<Project></Project>",
      "Api/Migrations/001_Init.cs": "// migration",
    });
    expect(detectMigrationRunners(noDesignPackage)).toEqual([]);
  });

  it("finds nothing for a repo with no migration runner", () => {
    const reader = stubReader({ "index.js": "console.log('hello');\n" });
    expect(detectMigrationRunners(reader)).toEqual([]);
  });
});

describe("detectMigrationPlan", () => {
  it("builds the unattended Prisma command", () => {
    const reader = stubReader({ "prisma/schema.prisma": "model User {\n  id String @id\n}\n" });
    expect(detectMigrationPlan(reader)).toEqual({
      runner: "prisma", path: "prisma/schema.prisma",
      command: ["npx", "prisma", "migrate", "deploy", "--schema", "prisma/schema.prisma"],
    });
  });

  it("returns null when no migration runner is detected", () => {
    const reader = stubReader({ "index.js": "console.log('hello');\n" });
    expect(detectMigrationPlan(reader)).toBeNull();
  });
});
