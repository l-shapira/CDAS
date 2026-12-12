import { describe, expect, it } from "vitest";
import type { SourceReader } from "../src/source.js";
import { dbCandidatesFromSignals, detectDbEngines } from "../src/db-signals.js";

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

describe("detectDbEngines", () => {
  it("finds a postgres engine and version from a docker-compose image tag", () => {
    const reader = stubReader({
      "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n    ports: [\"5432:5432\"]\n",
    });
    const signals = detectDbEngines(reader);
    expect(signals).toEqual([
      { engine: "postgres", source: "compose-image", path: "docker-compose.yml", line: 3, evidence: "image: postgres:16", versionHint: "16" },
    ]);
  });

  it("names no version when the compose image has no tag (vendor-latest is a runner decision, not asserted here)", () => {
    const reader = stubReader({ "docker-compose.yml": "image: mongo\n" });
    const signals = detectDbEngines(reader);
    expect(signals).toEqual([{ engine: "mongodb", source: "compose-image", path: "docker-compose.yml", line: 1, evidence: "image: mongo", versionHint: null }]);
  });

  it("finds a connection-string signal and redacts embedded credentials", () => {
    const reader = stubReader({ ".env": "DATABASE_URL=postgres://user:s3cr3t@localhost:5432/app\n" });
    const signals = detectDbEngines(reader);
    const cs = signals.find((s) => s.source === "connection-string");
    expect(cs?.engine).toBe("postgres");
    expect(cs?.evidence).not.toContain("s3cr3t");
    expect(cs?.evidence).toContain("***:***@");
  });

  it("finds an env-var-name signal for a vendor-prefixed variable", () => {
    const reader = stubReader({ ".env": "MYSQL_ROOT_PASSWORD=whatever\n" });
    const signals = detectDbEngines(reader);
    expect(signals.some((s) => s.engine === "mysql" && s.source === "env-var-name" && s.evidence === "MYSQL_ROOT_PASSWORD")).toBe(true);
  });

  it("finds a dependency signal from package.json", () => {
    const reader = stubReader({ "package.json": JSON.stringify({ dependencies: { pg: "^8.0.0", express: "^4.0.0" } }) });
    const signals = detectDbEngines(reader);
    expect(signals).toEqual([{ engine: "postgres", source: "dependency", path: "package.json", line: null, evidence: "npm package pg", versionHint: null }]);
  });

  it("finds a dependency signal from a .csproj PackageReference", () => {
    const reader = stubReader({ "App.csproj": '<Project><ItemGroup><PackageReference Include="Npgsql" Version="8.0.0" /></ItemGroup></Project>' });
    const signals = detectDbEngines(reader);
    expect(signals).toEqual([{ engine: "postgres", source: "dependency", path: "App.csproj", line: null, evidence: "nuget package Npgsql", versionHint: null }]);
  });

  it("finds a dependency signal from requirements.txt", () => {
    const reader = stubReader({ "requirements.txt": "psycopg2-binary==2.9.9\nflask==3.0.0\n" });
    const signals = detectDbEngines(reader);
    expect(signals).toEqual([{ engine: "postgres", source: "dependency", path: "requirements.txt", line: null, evidence: "pip package psycopg2-binary", versionHint: null }]);
  });

  it("is empty when nothing in the repo signals a DB", () => {
    const reader = stubReader({ "README.md": "# hello\n", "package.json": JSON.stringify({ dependencies: { express: "^4.0.0" } }) });
    expect(detectDbEngines(reader)).toEqual([]);
  });

  it("is deterministic and de-duplicated across repeated runs", () => {
    const reader = stubReader({ "docker-compose.yml": "image: postgres:16\nimage: postgres:16\n" });
    const a = detectDbEngines(reader);
    const b = detectDbEngines(reader);
    expect(a).toEqual(b);
    // two identical lines at different line numbers are two signals, not deduplicated away
    expect(a).toHaveLength(2);
  });
});

describe("dbCandidatesFromSignals", () => {
  it("groups signals by engine and surfaces only a compose-named version", () => {
    const reader = stubReader({
      "docker-compose.yml": "image: postgres:16\n",
      "package.json": JSON.stringify({ dependencies: { pg: "^8.0.0" } }),
    });
    const candidates = dbCandidatesFromSignals(detectDbEngines(reader));
    expect(candidates).toEqual([
      {
        engine: "postgres",
        versionHint: "16",
        signals: [
          { engine: "postgres", source: "compose-image", path: "docker-compose.yml", line: 1, evidence: "image: postgres:16", versionHint: "16" },
          { engine: "postgres", source: "dependency", path: "package.json", line: null, evidence: "npm package pg", versionHint: null },
        ],
      },
    ]);
  });

  it("keeps the image the repo names when it is not the official one (mariadb:11 is not a mysql tag)", () => {
    const reader = stubReader({ "docker-compose.yml": "services:\n  db:\n    image: mariadb:11\n" });
    const c = dbCandidatesFromSignals(detectDbEngines(reader));
    expect(c).toHaveLength(1);
    expect(c[0]).toMatchObject({ engine: "mysql", versionHint: "11", imageRepo: "mariadb" });
  });

  it("does not set imageRepo when the repo names the official image", () => {
    const reader = stubReader({ "docker-compose.yml": "image: mysql:8\n" });
    const c = dbCandidatesFromSignals(detectDbEngines(reader));
    expect(c[0]!.imageRepo).toBeUndefined();
  });

  it("leaves versionHint null when only a dependency signals the engine", () => {
    const reader = stubReader({ "package.json": JSON.stringify({ dependencies: { mongoose: "^8.0.0" } }) });
    const candidates = dbCandidatesFromSignals(detectDbEngines(reader));
    expect(candidates).toEqual([{ engine: "mongodb", versionHint: null, signals: [{ engine: "mongodb", source: "dependency", path: "package.json", line: null, evidence: "npm package mongoose", versionHint: null }] }]);
  });
});
