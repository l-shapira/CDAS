import type { SourceReader } from "./source.js";

/**
 * Stage 16c, synthesis source 3 (token minting). Static and lexical only, same discipline as `auth-signals.ts`: a
 * match is evidence that the repo's own code (or its own `.env`/`.env.example`) holds an HS256 JWT signing secret as
 * a plain literal, never proof that the running service actually trusts a token minted with it. Scoped to HS256
 * because that is the only algorithm a repo's own literal can reproduce without an RSA/EC private key file (which,
 * if found, is a materially bigger claim than "a literal in a config/env file" and is left for a later stage).
 */

export interface SigningSecretSignal {
  secret: string;
  algorithm: "HS256";
  path: string;
  line: number;
  evidence: string;
}

const ENV_LINE_RE = /^\s*(?:export\s+)?((?:JWT|JSON_WEB_TOKEN)_?SECRET|SECRET_KEY|TOKEN_SECRET|AUTH_SECRET)\s*=\s*(.+?)\s*$/i;
/** `jwt.sign(<payload>, "<literal>"` / `jwt.sign(<payload>, '<literal>'` (jsonwebtoken's own call shape); the payload is never parsed. */
const JWT_SIGN_CALL_RE = /\bjwt\.sign\s*\([^,]+,\s*(['"])((?:(?!\1)[^\\]|\\.)+)\1/g;
/** `process.env.JWT_SECRET || "<literal>"` / `?? '<literal>'`: a literal fallback secret kept alongside the env lookup. */
const ENV_FALLBACK_RE = /\bprocess\.env\.(?:JWT|JSON_WEB_TOKEN)_?SECRET\s*(?:\|\|\|?|\?\?)\s*(['"])((?:(?!\1)[^\\]|\\.)+)\1/g;

const stripQuotes = (v: string): string => {
  const m = /^(['"])((?:(?!\1)[^\\]|\\.)*)\1$/.exec(v);
  return m ? m[2]!.replace(/\\(.)/g, "$1") : v;
};

const isPlaceholder = (v: string): boolean => v === "" || /^(your|change|replace|example|placeholder|xxx+|\*+|<.*>|\$\{.*\}|TODO)/i.test(v) || v.length < 8;

const base = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
const isEnvFile = (p: string): boolean => /^\.env(\..+)?$/i.test(base(p)) || base(p) === "env.example" || base(p) === ".env.example";
const isSourceFile = (p: string): boolean => /\.(?:c|m)?[jt]sx?$/.test(p);

/**
 * The first HS256 secret found, in a fixed scan order (env files before source, each sorted by path) so the result
 * is deterministic across runs of the same bound subject. Returns null when no literal secret is found anywhere.
 */
export function detectSigningSecret(reader: SourceReader): SigningSecretSignal | null {
  const envFiles = reader.files.filter(isEnvFile).slice().sort();
  for (const path of envFiles) {
    const text = reader.read(path);
    if (text === null) continue;
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const m = ENV_LINE_RE.exec(lines[i]!);
      if (!m) continue;
      const value = stripQuotes(m[2]!);
      if (isPlaceholder(value)) continue;
      return { secret: value, algorithm: "HS256", path, line: i + 1, evidence: lines[i]!.trim() };
    }
  }
  const sourceFiles = reader.files.filter(isSourceFile).slice().sort();
  for (const path of sourceFiles) {
    const text = reader.read(path);
    if (text === null) continue;
    for (const re of [JWT_SIGN_CALL_RE, ENV_FALLBACK_RE]) {
      re.lastIndex = 0;
      for (let m = re.exec(text); m !== null; m = re.exec(text)) {
        const value = m[2]!;
        if (isPlaceholder(value)) continue;
        const line = text.slice(0, m.index).split(/\r?\n/).length;
        return { secret: value, algorithm: "HS256", path, line, evidence: m[0] };
      }
    }
  }
  return null;
}
