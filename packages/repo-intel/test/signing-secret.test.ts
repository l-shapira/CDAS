import { describe, expect, it } from "vitest";
import type { SourceReader } from "../src/source.js";
import { detectSigningSecret } from "../src/signing-secret.js";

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

describe("detectSigningSecret", () => {
  it("finds a literal JWT_SECRET in .env", () => {
    const reader = stubReader({ ".env": "PORT=3000\nJWT_SECRET=super-secret-literal-value\n" });
    const signal = detectSigningSecret(reader);
    expect(signal).toEqual({ secret: "super-secret-literal-value", algorithm: "HS256", path: ".env", line: 2, evidence: "JWT_SECRET=super-secret-literal-value" });
  });

  it("finds a literal in jwt.sign's second argument", () => {
    const reader = stubReader({ "auth.js": "const jwt = require('jsonwebtoken');\nfunction sign(u) { return jwt.sign({ sub: u.id }, \"my-real-signing-secret\"); }\n" });
    const signal = detectSigningSecret(reader);
    expect(signal?.secret).toBe("my-real-signing-secret");
    expect(signal?.path).toBe("auth.js");
  });

  it("finds a literal fallback alongside process.env.JWT_SECRET", () => {
    const reader = stubReader({ "config.js": "const secret = process.env.JWT_SECRET || \"dev-fallback-secret-value\";\n" });
    const signal = detectSigningSecret(reader);
    expect(signal?.secret).toBe("dev-fallback-secret-value");
  });

  it("ignores an obvious placeholder value", () => {
    const reader = stubReader({ ".env.example": "JWT_SECRET=your-secret-here\n" });
    expect(detectSigningSecret(reader)).toBeNull();
  });

  it("ignores a too-short value", () => {
    const reader = stubReader({ ".env": "JWT_SECRET=abc\n" });
    expect(detectSigningSecret(reader)).toBeNull();
  });

  it("finds nothing when there is no literal secret anywhere", () => {
    const reader = stubReader({ "index.js": "console.log('hello');\n", "package.json": "{}" });
    expect(detectSigningSecret(reader)).toBeNull();
  });

  it("env files are scanned before source files (deterministic order)", () => {
    const reader = stubReader({
      "auth.js": "jwt.sign(payload, \"source-file-secret-value\")",
      ".env": "JWT_SECRET=env-file-secret-value\n",
    });
    expect(detectSigningSecret(reader)?.secret).toBe("env-file-secret-value");
  });
});
