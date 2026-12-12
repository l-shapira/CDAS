import type { SourceReader } from "./source.js";

/**
 * Stage 16c, synthesis source 4 (seed-credential discovery). Static and lexical only, same discipline as
 * `signing-secret.ts`: a match is evidence of a literal credential the repo itself ships for its own test/seed/dev
 * use, or a documented factory default of a framework the repo's own `docker-compose*.yml` runs — never proof that
 * the running service actually accepts it. Two sources, both bounded and deterministic:
 *   1. a repo-declared seed/fixture file pairing an email/username literal with a password literal;
 *   2. a short, fixed table of well-known, publicly documented factory-default credentials, matched only when the
 *      repo's own compose file names that exact image (never guessed from a dependency alone).
 */

export interface SeedCredentialSignal {
  username: string;
  password: string;
  source: "seed_file" | "framework_default";
  path: string;
  line: number;
  evidence: string;
}

const base = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
const isSeedFile = (p: string): boolean => /seed|fixture/i.test(base(p)) && /\.(?:c|m)?[jt]sx?$|\.json$|\.sql$/i.test(base(p));
const isComposeFile = (p: string): boolean => /^docker-compose(\..+)?\.ya?ml$/i.test(base(p));

/** An email/username literal and a password literal, each a (possibly unquoted-key) JS/JSON object property, within 400 chars of each other (either order). */
const IDENT_VAL = "(?:email|username)['\"`]?\\s*:\\s*['\"`]([^'\"`]{3,100})['\"`]";
const PASSWORD_VAL = "password['\"`]?\\s*:\\s*['\"`]([^'\"`]{3,100})['\"`]";
const PAIR_RE = new RegExp(`['"\`]?${IDENT_VAL}[\\s\\S]{0,400}?['"\`]?${PASSWORD_VAL}|['"\`]?${PASSWORD_VAL}[\\s\\S]{0,400}?['"\`]?${IDENT_VAL}`, "g");

/** Publicly documented factory-default credentials of the exact image, matched only when the repo's own compose file runs it. */
const FRAMEWORK_DEFAULTS: readonly { imageHint: RegExp; username: string; password: string; name: string }[] = [
  { imageHint: /^grafana\/grafana\b/i, username: "admin", password: "admin", name: "Grafana" },
  { imageHint: /^rabbitmq\b.*management/i, username: "guest", password: "guest", name: "RabbitMQ management" },
  { imageHint: /^mongo-express\b/i, username: "admin", password: "pass", name: "mongo-express" },
  { imageHint: /quay\.io\/keycloak\/keycloak\b|^jboss\/keycloak\b/i, username: "admin", password: "admin", name: "Keycloak" },
];

function scanSeedFile(path: string, text: string, out: SeedCredentialSignal[]): void {
  PAIR_RE.lastIndex = 0;
  for (let m = PAIR_RE.exec(text); m !== null; m = PAIR_RE.exec(text)) {
    const username = m[1] ?? m[4];
    const password = m[2] ?? m[3];
    if (username === undefined || password === undefined) continue;
    const line = text.slice(0, m.index).split(/\r?\n/).length;
    out.push({ username, password, source: "seed_file", path, line, evidence: m[0].slice(0, 200) });
  }
}

function scanCompose(path: string, text: string, out: SeedCredentialSignal[]): void {
  text.split(/\r?\n/).forEach((raw, i) => {
    const m = /^\s*image:\s*["']?([^"'\s#]+)["']?/.exec(raw);
    if (!m) return;
    const image = m[1]!;
    for (const d of FRAMEWORK_DEFAULTS) {
      if (d.imageHint.test(image)) out.push({ username: d.username, password: d.password, source: "framework_default", path, line: i + 1, evidence: `${d.name} documented factory default, image ${image}: ${raw.trim()}` });
    }
  });
}

/** Every candidate found, in a fixed scan order (seed files before compose files, each sorted by path), capped so one run never reports an unbounded list. */
export function detectSeedCredentials(reader: SourceReader, max = 5): SeedCredentialSignal[] {
  const out: SeedCredentialSignal[] = [];
  for (const path of reader.files.filter(isSeedFile).slice().sort()) {
    const text = reader.read(path);
    if (text !== null) scanSeedFile(path, text, out);
    if (out.length >= max) return out.slice(0, max);
  }
  for (const path of reader.files.filter(isComposeFile).slice().sort()) {
    const text = reader.read(path);
    if (text !== null) scanCompose(path, text, out);
    if (out.length >= max) return out.slice(0, max);
  }
  return out.slice(0, max);
}
