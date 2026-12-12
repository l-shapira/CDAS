import { testTempPath } from "../../store/test/helpers.js";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { DbProvisionOutcome } from "../src/db-provision.js";
import { identitySynthesisFor, identitySynthesisOrLog } from "../src/adversary.js";
import { configureRunLog, defaultLogDir } from "../src/run-log.js";
import { withReviewExport } from "./dede-test-context.js";

const TMP = testTempPath(import.meta.url, "identity-synthesis-tests");
const dirs: string[] = [];
function repo(files: Record<string, string>): string {
  mkdirSync(TMP, { recursive: true });
  const d = mkdtempSync(join(TMP, "r-"));
  dirs.push(d);
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(d, rel, ".."), { recursive: true });
    writeFileSync(join(d, rel), content);
  }
  return d;
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  configureRunLog({ enabled: () => true, dir: () => defaultLogDir() });
});

const today = () => new Date().toISOString().slice(0, 10);
const readLog = (dir: string) => { const f = join(dir, `${today()}.log`); return existsSync(f) ? readFileSync(f, "utf8") : ""; };

const EXPRESS_SERVER = [
  "const express = require('express');",
  "const app = express();",
  "app.post('/login', (req, res) => res.json({}));",
  "app.get('/health', (req, res) => res.send('ok'));",
  "app.listen(8081);",
].join("\n");

describe("identitySynthesisFor: priority order (token mint > seed credentials > architecture fallback)", () => {
  it("a literal signing secret with a protected endpoint wins over everything, regardless of architecture", async () => {
    const root = repo({
      "package.json": JSON.stringify({ name: "svc", dependencies: { express: "^4.0.0" } }),
      "server.js": [
        "const express = require('express');",
        "const app = express();",
        "app.post('/login', (req, res) => res.json({}));",
        "app.get('/api/me', auth, (req, res) => res.send('ok'));",
        "app.listen(8081);",
      ].join("\n"),
      "auth.js": "jwt.sign(payload, \"repo-own-signing-secret-value\")",
    });
    const synth = await withReviewExport(root, () => identitySynthesisFor(root, undefined));
    expect(synth.identityTokenMint).toBeDefined();
    expect(synth.identityTokenMint!.secret).toBe("repo-own-signing-secret-value");
    expect(synth.identitySeedCredentials).toBeUndefined();
    expect(synth.identitySelfRegistration).toBeUndefined();
    expect(synth.seedShadow).toBeUndefined();
  });

  it("no signing secret, but a login endpoint and seed credentials exist: seed-credential discovery is used", async () => {
    const root = repo({
      "package.json": JSON.stringify({ name: "svc", dependencies: { express: "^4.0.0" } }),
      "server.js": [
        "const express = require('express');",
        "const app = express();",
        "app.post('/login', (req, res) => res.json({}));",
        "app.get('/api/me', auth, (req, res) => res.send('ok'));",
        "app.listen(8081);",
      ].join("\n"),
      "scripts/seed.js": "User.create({ email: 'seed-admin@example.com', password: 'SeedAdminPw1!aaaa' });",
    });
    const synth = await withReviewExport(root, () => identitySynthesisFor(root, undefined));
    expect(synth.identityTokenMint).toBeUndefined();
    expect(synth.identitySeedCredentials).toBeDefined();
    expect(synth.identitySeedCredentials!.candidates).toHaveLength(1);
    expect(synth.identitySeedCredentials!.candidates[0]).toMatchObject({ username: "seed-admin@example.com", password: "SeedAdminPw1!aaaa" });
    expect(synth.identitySelfRegistration).toBeUndefined();
    expect(synth.seedShadow).toBeUndefined();
  });

  it("neither a signing secret nor seed credentials: falls through to the architecture-gated fallback", async () => {
    const root = repo({ "package.json": JSON.stringify({ name: "svc", dependencies: { express: "^4.0.0" } }), "server.js": EXPRESS_SERVER });
    const synth = await withReviewExport(root, () => identitySynthesisFor(root, undefined));
    expect(synth.identityTokenMint).toBeUndefined();
    expect(synth.identitySeedCredentials).toBeUndefined();
    expect(synth.identitySelfRegistration).toBeDefined();
  });
});

describe("identitySynthesisFor: mutually-exclusive dispatch (classifyAuthArchitecture)", () => {
  it("first_party (no third-party auth provider): returns self-registration endpoints, never a seed callback", async () => {
    const root = repo({ "package.json": JSON.stringify({ name: "svc", dependencies: { express: "^4.0.0" } }), "server.js": EXPRESS_SERVER });
    const synth = await withReviewExport(root, () => identitySynthesisFor(root, undefined));
    expect(synth.seedShadow).toBeUndefined();
    expect(synth.identitySelfRegistration).toBeDefined();
    expect(synth.identitySelfRegistration!.endpoints.map((e) => `${e.method} ${e.path}`).sort()).toEqual(["GET /health", "POST /login"]);
  });

  it("third_party_with_local_table (a provider dependency plus a local identity table with a seedable schema): returns a seed callback, never self-registration", () => {
    const root = repo({
      "package.json": JSON.stringify({ name: "svc", dependencies: { "@clerk/nextjs": "^5.0.0" } }),
      "schema.prisma": "model User {\n  id String @id\n  email String @unique\n  password String\n  role String\n}\n",
    });
    const synth = identitySynthesisFor(root, undefined);
    expect(synth.identitySelfRegistration).toBeUndefined();
    expect(synth.seedShadow).toBeTypeOf("function");
  });

  it("third_party_with_local_table but the schema has no email/username-shaped column: refuses, neither source applies", () => {
    const root = repo({
      "package.json": JSON.stringify({ name: "svc", dependencies: { "@clerk/nextjs": "^5.0.0" } }),
      "schema.prisma": "model Session {\n  id String @id\n  created_at String\n}\n",
    });
    const synth = identitySynthesisFor(root, undefined);
    expect(synth.identitySelfRegistration).toBeUndefined();
    expect(synth.seedShadow).toBeUndefined();
  });

  it("third_party_no_local_table (a provider dependency, no local identity table): neither source applies", () => {
    const root = repo({ "package.json": JSON.stringify({ name: "svc", dependencies: { "@clerk/nextjs": "^5.0.0" } }) });
    const synth = identitySynthesisFor(root, undefined);
    expect(synth.identitySelfRegistration).toBeUndefined();
    expect(synth.seedShadow).toBeUndefined();
  });

  it("throws when the root cannot be scanned as a repository (e.g. root is a file, not a directory)", () => {
    const root = repo({ "x.txt": "x" });
    const fileRoot = join(root, "x.txt");
    expect(() => identitySynthesisFor(fileRoot, undefined)).toThrow();
  });
});

describe("the seedShadow callback", () => {
  it("refuses for redis/sqlite companions (no row/table concept) without touching Docker, and labels the refusal", async () => {
    const root = repo({
      "package.json": JSON.stringify({ name: "svc", dependencies: { "@clerk/nextjs": "^5.0.0" } }),
      "schema.prisma": "model User {\n  id String @id\n  email String @unique\n}\n",
    });
    const synth = identitySynthesisFor(root, undefined);
    const notTested: string[] = [];
    const companion = { engine: "redis", handle: { name: "c" }, env: {} } as unknown as DbProvisionOutcome;
    await synth.seedShadow!(undefined as never, companion, notTested);
    expect(notTested).toHaveLength(1);
    expect(notTested[0]).toMatch(/^AUTHORIZATION_ONLY_SHADOW_IDENTITY_NOT_SEEDED: redis has no row\/table concept/);
  });
});

describe("identitySynthesisOrLog: the catch testAuthorizationTool actually calls", () => {
  it("falls back to no synthesis and logs identity_synthesis.error (WARN) when classification throws", () => {
    const dir = mkdtempSync(join(TMP, "log-"));
    dirs.push(dir);
    configureRunLog({ enabled: () => true, dir: () => dir });
    const root = repo({ "x.txt": "x" });
    const fileRoot = join(root, "x.txt");

    const synth = identitySynthesisOrLog(fileRoot, undefined);

    expect(synth).toEqual({ identitySelfRegistration: undefined, identityTokenMint: undefined, identitySeedCredentials: undefined, seedShadow: undefined });
    const line = readLog(dir);
    expect(line).toContain("identity_synthesis.error");
    expect(line).toMatch(/^\S+ WARN/m);
    expect(line).toMatch(/error=/);
  });

  it("returns identitySynthesisFor's own result unchanged when classification succeeds (no log line)", () => {
    const dir = mkdtempSync(join(TMP, "log-"));
    dirs.push(dir);
    configureRunLog({ enabled: () => true, dir: () => dir });
    const root = repo({ "package.json": JSON.stringify({ name: "svc", dependencies: { express: "^4.0.0" } }), "server.js": EXPRESS_SERVER });

    const synth = identitySynthesisOrLog(root, undefined);

    expect(synth.seedShadow).toBeUndefined();
    expect(synth.identitySelfRegistration).toBeDefined();
    expect(readLog(dir)).not.toContain("identity_synthesis.error");
  });
});
