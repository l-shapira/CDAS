import { describe, expect, it } from "vitest";
import type { SourceReader } from "../src/source.js";
import { detectSeedCredentials } from "../src/seed-credentials.js";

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

describe("detectSeedCredentials", () => {
  it("finds an email/password pair in a seed script", () => {
    const reader = stubReader({ "scripts/seed.js": "await User.create({ email: 'admin@example.com', password: 'SeedAdminPw1!' });\n" });
    const signals = detectSeedCredentials(reader);
    expect(signals).toHaveLength(1);
    expect(signals[0]).toMatchObject({ username: "admin@example.com", password: "SeedAdminPw1!", source: "seed_file", path: "scripts/seed.js" });
  });

  it("finds a password/username pair in reversed order", () => {
    const reader = stubReader({ "db/fixtures.ts": "const u = { password: 'FixturePw1!', username: 'fixture-admin' };\n" });
    const signals = detectSeedCredentials(reader);
    expect(signals).toHaveLength(1);
    expect(signals[0]).toMatchObject({ username: "fixture-admin", password: "FixturePw1!" });
  });

  it("finds a documented framework default from a compose file running that exact image", () => {
    const reader = stubReader({ "docker-compose.yml": "services:\n  grafana:\n    image: grafana/grafana:10.0.0\n" });
    const signals = detectSeedCredentials(reader);
    expect(signals).toHaveLength(1);
    expect(signals[0]).toMatchObject({ username: "admin", password: "admin", source: "framework_default", path: "docker-compose.yml" });
  });

  it("does not match an unrelated image against the framework-default table", () => {
    const reader = stubReader({ "docker-compose.yml": "services:\n  app:\n    image: node:20-alpine\n" });
    expect(detectSeedCredentials(reader)).toEqual([]);
  });

  it("finds nothing when there are no seed files or compose files", () => {
    const reader = stubReader({ "index.js": "console.log('hello');\n" });
    expect(detectSeedCredentials(reader)).toEqual([]);
  });

  it("caps the number of candidates at max", () => {
    const reader = stubReader({
      "scripts/seed.js": Array.from({ length: 10 }, (_, i) => `User.create({ email: 'u${i}@example.com', password: 'Pw${i}1!aaaa' });`).join("\n"),
    });
    expect(detectSeedCredentials(reader, 3)).toHaveLength(3);
  });
});
