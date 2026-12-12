// Draft a NOT_AFFECTED advisory determination (cdas.advisory_determination.v1) for one CDAS toolchain subject.
//
//   node scripts/draft-advisory-determination.mjs --subject <catalog id> --advisory <OSV id> --principal <reviewer name>
//        --days <1-30> --out <absolute directory> --justification "<text, 20+ chars>" --evidence <absolute file> [--evidence ...]
//
// Run `npx tsc -b` first (this script uses the built @cdas/core and @cdas/runner). It:
// 1. takes the subject (id, version, binary SHA-256) from the scanner catalog;
// 2. asks OSV live (api.osv.dev/v1/query) for that subject and version, requires the advisory among the answers, and records
//    its `modified` time and the SHA-256 of the record exactly as the advisory verifier computes it (hashJson);
// 3. hashes each evidence file;
// 4. checks the draft with checkDetermination and writes <out>/<determination_id>.json. Nothing is written if a check fails.
// The human reviews the file before it is shipped. Writing into packages/runner/determinations is refused, so an unreviewed
// draft is never in place to be loaded.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { hashJson } from "../packages/core/dist/index.js";
import { ADVISORY_DETERMINATION_SCHEMA, DETERMINATION_MAX_DAYS, checkDetermination, scannerAdvisorySubjects, shippedDeterminationsDir } from "../packages/runner/dist/index.js";

const fail = (m) => { console.error(`draft-advisory-determination: ${m}`); process.exit(1); };
const args = { evidence: [] };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i += 2) {
  const k = argv[i]?.replace(/^--/, ""), v = argv[i + 1];
  if (!["subject", "advisory", "principal", "days", "out", "justification", "evidence"].includes(k ?? "") || v === undefined) fail(`unexpected argument '${argv[i]}'`);
  if (k === "evidence") args.evidence.push(v); else args[k] = v;
}
for (const k of ["subject", "advisory", "principal", "days", "out", "justification"]) if (args[k] === undefined) fail(`--${k} is required`);
if (args.evidence.length === 0) fail("at least one --evidence file is required");
const days = Number(args.days);
if (!Number.isInteger(days) || days < 1 || days > DETERMINATION_MAX_DAYS) fail(`--days must be an integer from 1 to ${DETERMINATION_MAX_DAYS}`);
if (!isAbsolute(args.out) || !existsSync(args.out)) fail("--out must be an existing absolute directory");
if (resolve(args.out).toLowerCase().startsWith(resolve(shippedDeterminationsDir()).toLowerCase())) fail("--out is inside the shipped determinations folder; draft elsewhere, review, then copy it in");

const subject = scannerAdvisorySubjects().find((s) => s.id === args.subject);
if (subject === undefined) fail(`no catalog subject '${args.subject}'`);
if (subject.osv === undefined || subject.sha256 === undefined) fail(`${args.subject} has no OSV package or binary SHA-256 in the catalog`);

// CHECK, CORRECT, LOG: three tries with a time limit; a busy or unreachable service is retried, and the reason is said in words.
let res;
let lastWhy = "";
for (let attempt = 0; attempt < 3 && res === undefined; attempt++) {
  try {
    const r = await fetch("https://api.osv.dev/v1/query", { method: "POST", headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(60000),
      body: JSON.stringify({ package: { ecosystem: subject.osv.ecosystem, name: subject.osv.name }, version: subject.version }) });
    if ([408, 425, 429, 500, 502, 503, 504].includes(r.status)) { lastWhy = `OSV answered HTTP ${r.status} (busy)`; }
    else res = r;
  } catch (e) { lastWhy = `OSV could not be reached (${e?.cause?.code ?? e?.name ?? e?.message}); check the internet connection`; }
  if (res === undefined && attempt < 2) { console.error(`${lastWhy}; trying again`); await new Promise((r) => setTimeout(r, 1000 * (attempt + 1))); }
}
if (res === undefined) fail(`${lastWhy} after 3 tries`);
if (!res.ok) fail(`OSV answered HTTP ${res.status}`);
let body;
try { body = await res.json(); } catch (e) { fail(`OSV's answer was not valid JSON (${e.message}); try again later`); }
if (body.next_page_token !== undefined) fail("OSV returned more than one page; this script does not page");
const vuln = (body.vulns ?? []).find((v) => v.id === args.advisory);
if (vuln === undefined) fail(`OSV does not return ${args.advisory} for ${subject.id}@${subject.version} (returned: ${(body.vulns ?? []).map((v) => v.id).join(", ") || "none"})`);

const now = new Date();
now.setUTCMilliseconds(0);
const iso = (d) => d.toISOString().replace(".000Z", "Z");
const det = {
  schema: ADVISORY_DETERMINATION_SCHEMA,
  determination_id: `${subject.id.split(".").pop()}-${subject.version}-${args.advisory}`.replace(/[^A-Za-z0-9._-]/g, "_"),
  status: "NOT_AFFECTED",
  advisory: { id: args.advisory, source: "OSV", record_modified: vuln.modified, record_sha256: hashJson(vuln) },
  subject: { id: subject.id, version: subject.version, sha256: subject.sha256 },
  evidence: args.evidence.map((p) => {
    if (!isAbsolute(p) || !existsSync(p)) fail(`evidence ${p} is not an existing absolute file`);
    return { path: p, sha256: createHash("sha256").update(readFileSync(p)).digest("hex") };
  }),
  justification: args.justification,
  signer_principal: args.principal,
  created_at: iso(now),
  expires_at: iso(new Date(now.getTime() + days * 86_400_000)),
};
const problems = checkDetermination(det, new Date(now.getTime() + 1000));
if (problems.length > 0) fail(`the draft does not pass checkDetermination: ${problems.join("; ")}`);
const file = join(args.out, `${det.determination_id}.json`);
if (existsSync(file)) fail(`${file} already exists; move it aside first`);
writeFileSync(file, `${JSON.stringify(det, null, 2)}\n`);
console.log(`wrote ${file}`);
console.log(`  advisory ${det.advisory.id}: OSV modified ${det.advisory.record_modified}, record sha256 ${det.advisory.record_sha256}`);
console.log(`  subject ${det.subject.id}@${det.subject.version}, binary sha256 ${det.subject.sha256}`);
for (const e of det.evidence) console.log(`  evidence ${e.path} sha256 ${e.sha256}`);
console.log(`  valid ${det.created_at} .. ${det.expires_at}`);
console.log(`Review it. To ship it, copy ${det.determination_id}.json into packages/runner/determinations/, put its evidence files`);
console.log(`under packages/runner/determinations/evidence/, and change each evidence path to evidence/<file name>.`);
