import { describe, expect, it } from "vitest";
import type { SourceReader } from "../src/source.js";
import { classifyAuthArchitecture, detectAuthProviders, detectIdentityTableSchema, detectLocalIdentityTable } from "../src/auth-signals.js";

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

describe("detectAuthProviders", () => {
  it("finds a clerk dependency signal", () => {
    const reader = stubReader({ "package.json": JSON.stringify({ dependencies: { "@clerk/nextjs": "^5.0.0" } }) });
    expect(detectAuthProviders(reader)).toEqual([{ provider: "clerk", source: "dependency", path: "package.json", line: null, evidence: "npm package @clerk/nextjs" }]);
  });

  it("finds an auth0 domain-hint signal in an env file", () => {
    const reader = stubReader({ ".env": "AUTH0_DOMAIN=my-tenant.auth0.com\n" });
    const signals = detectAuthProviders(reader);
    expect(signals.some((s) => s.provider === "auth0" && s.source === "domain-hint")).toBe(true);
  });

  it("finds a supabase nuget-style dependency via pip", () => {
    const reader = stubReader({ "requirements.txt": "supabase==2.0.0\n" });
    expect(detectAuthProviders(reader)).toEqual([{ provider: "supabase_auth", source: "dependency", path: "requirements.txt", line: null, evidence: "pip package supabase" }]);
  });

  it("finds nothing for a repo with no third-party identity provider", () => {
    const reader = stubReader({ "package.json": JSON.stringify({ dependencies: { express: "^4.0.0" } }) });
    expect(detectAuthProviders(reader)).toEqual([]);
  });
});

describe("detectLocalIdentityTable", () => {
  it("finds a Prisma User model", () => {
    const reader = stubReader({ "schema.prisma": "model User {\n  id String @id\n}\n" });
    const signals = detectLocalIdentityTable(reader);
    expect(signals).toHaveLength(1);
    expect(signals[0]!.path).toBe("schema.prisma");
  });

  it("finds a raw SQL CREATE TABLE users migration", () => {
    const reader = stubReader({ "migrations/001_init.sql": "CREATE TABLE IF NOT EXISTS users (id serial primary key);\n" });
    expect(detectLocalIdentityTable(reader)).toHaveLength(1);
  });

  it("finds an EF Core DbSet<User>", () => {
    const reader = stubReader({ "AppDbContext.cs": "public class AppDbContext : DbContext { public DbSet<User> Users { get; set; } }" });
    expect(detectLocalIdentityTable(reader)).toHaveLength(1);
  });

  it("finds nothing when there is no identity table signal", () => {
    const reader = stubReader({ "index.js": "console.log('hello');\n" });
    expect(detectLocalIdentityTable(reader)).toEqual([]);
  });
});

describe("detectIdentityTableSchema", () => {
  it("extracts column names from a Prisma model body", () => {
    const reader = stubReader({ "schema.prisma": "model User {\n  id String @id\n  email String @unique\n  password String\n  role String\n}\n" });
    const signal = detectLocalIdentityTable(reader)[0]!;
    const schema = detectIdentityTableSchema(reader, signal);
    expect(schema).not.toBeNull();
    expect(schema!.table).toBe("User");
    expect(schema!.columns).toEqual(["id", "email", "password", "role"]);
  });

  it("extracts column names from a raw SQL CREATE TABLE column list", () => {
    const reader = stubReader({ "migrations/001_init.sql": "CREATE TABLE IF NOT EXISTS users (\n  id serial primary key,\n  email text not null,\n  password_hash text\n);\n" });
    const signal = detectLocalIdentityTable(reader)[0]!;
    const schema = detectIdentityTableSchema(reader, signal);
    expect(schema).not.toBeNull();
    expect(schema!.table).toBe("users");
    expect(schema!.columns).toEqual(["id", "email", "password_hash"]);
  });

  it("returns null when no block body can be found", () => {
    const reader = stubReader({ "schema.prisma": "model User {\n  id String @id\n}\n" });
    const signal = { path: "schema.prisma", line: 1, evidence: "model User {" };
    const stub: ReturnType<typeof stubReader> = { ...reader, read: () => null };
    expect(detectIdentityTableSchema(stub, signal)).toBeNull();
  });
});

describe("classifyAuthArchitecture", () => {
  it("classifies first_party when no third-party provider is found", () => {
    const reader = stubReader({ "schema.prisma": "model User {\n  id String @id\n}\n" });
    expect(classifyAuthArchitecture(reader).architecture).toBe("first_party");
  });

  it("classifies third_party_with_local_table when both a provider and a local table are found", () => {
    const reader = stubReader({
      "package.json": JSON.stringify({ dependencies: { "@clerk/nextjs": "^5.0.0" } }),
      "schema.prisma": "model User {\n  id String @id\n}\n",
    });
    const result = classifyAuthArchitecture(reader);
    expect(result.architecture).toBe("third_party_with_local_table");
    expect(result.providers).toHaveLength(1);
    expect(result.localIdentityTable).toHaveLength(1);
  });

  it("classifies third_party_no_local_table when a provider is found with no local identity table", () => {
    const reader = stubReader({ "package.json": JSON.stringify({ dependencies: { "@clerk/nextjs": "^5.0.0" } }) });
    const result = classifyAuthArchitecture(reader);
    expect(result.architecture).toBe("third_party_no_local_table");
    expect(result.localIdentityTable).toEqual([]);
  });
});
