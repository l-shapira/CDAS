// Fetch the exact Debian package closure for the cdas-scanners image from a fixed snapshot.debian.org timestamp, verified.
//
//   node scripts/fetch-scanner-debs.mjs <absolute output directory>
//
// 1. A resolver container (the approved CDAS node base image, network on, nothing mounted) points apt at the snapshot, runs
//    `apt-get update` (which verifies the snapshot's signed InRelease with the image's Debian keyring) and
//    `apt-get install --print-uris` for the pinned packages: every .deb in the closure with its SHA-256 from the signed index.
// 2. Each .deb is downloaded here with retries (snapshot.debian.org often answers 503) and must match that SHA-256.
// 3. <out>/debs/*.deb, <out>/debs/SHA256SUMS and <out>/debs/closure.json are written. The Dockerfile verifies SHA256SUMS again
//    and installs offline with dpkg, so a rebuild never depends on snapshot.debian.org being up.
// Exit 0 only when every file was fetched and verified. Nothing is written into the CDAS source tree.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";

export const SNAPSHOT = "20261021T000000Z";
export const BASE_IMAGE = "node@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392";
export const PINNED = ["default-jre-headless=2:1.17-74", "openjdk-17-jre-headless=17.0.20.1+1-1~deb12u1", "git=1:2.39.5-0+deb12u3", "ca-certificates=20250419~deb12u2"];

const out = process.argv[2];
if (!out || !isAbsolute(out)) { console.error("usage: node scripts/fetch-scanner-debs.mjs <absolute output directory>"); process.exit(2); }
const debDir = join(out, "debs");
try { mkdirSync(debDir, { recursive: true }); }
catch (e) { console.error(`ERROR: cannot create ${debDir} (${e.code ?? e.message}). Check the drive has free space and that you may write there.`); process.exit(5); }

// Check first, fetch only if something is missing. If an earlier run already wrote closure.json for this exact snapshot, base image and package
// list, and every package named in it is on disk with the recorded SHA-256 (and SHA256SUMS agrees), there is nothing to resolve or download.
function alreadyComplete() {
  const closurePath = join(debDir, "closure.json");
  const sumsPath = join(debDir, "SHA256SUMS");
  if (!existsSync(closurePath) || !existsSync(sumsPath)) return null;
  let doc;
  try { doc = JSON.parse(readFileSync(closurePath, "utf8")); } catch (e) { console.error(`closure.json could not be read (${e.message}); it will be rebuilt`); return null; }
  if (doc?.schema !== "cdas.scanner_debs.v1" || doc.snapshot !== SNAPSHOT || doc.base_image !== BASE_IMAGE || JSON.stringify(doc.pinned) !== JSON.stringify(PINNED) || !Array.isArray(doc.packages) || doc.packages.length === 0) return null;
  const sums = readFileSync(sumsPath, "utf8");
  for (const c of doc.packages) {
    if (typeof c?.file !== "string" || !/^[A-Za-z0-9.+~_%-]+\.deb$/.test(c.file) || !/^[0-9a-f]{64}$/.test(c?.sha256 ?? "")) return null;
    const p = join(debDir, c.file);
    if (!existsSync(p) || createHash("sha256").update(readFileSync(p)).digest("hex") !== c.sha256) return null;
    if (!sums.includes(`${c.sha256}  ${c.file}\n`)) return null;
  }
  return doc.packages.length;
}
const have = alreadyComplete();
if (have !== null) { console.error(`all ${have} packages are already on disk and verified in ${debDir}; nothing to download`); process.exit(0); }

const sources = [
  `deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT} bookworm main`,
  `deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT} bookworm-updates main`,
  `deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${SNAPSHOT} bookworm-security main`,
];
const script = [
  "set -e",
  "rm -f /etc/apt/sources.list.d/debian.sources",
  `printf '%s\\n' ${sources.map((s) => `'${s}'`).join(" ")} > /etc/apt/sources.list`,
  "apt-get -o Acquire::Retries=8 update >&2",
  `apt-get install -y --no-install-recommends --print-uris ${PINNED.join(" ")}`,
  // apt prints only MD5 sums; the SHA-256 comes from the Packages indexes apt has just verified against the signed InRelease files.
  "echo '@@INDEX'",
  // Slim images keep the indexes compressed; apt-helper cat-file decompresses them. A blank line is appended after each file.
  "for f in /var/lib/apt/lists/*_Packages*; do /usr/lib/apt/apt-helper cat-file \"$f\"; echo; done | awk '/^Filename: /{f=$2} /^Size: /{s=$2} /^SHA256: /{h=$2} /^$/{if(f!=\"\")print f, s, h; f=\"\"; s=\"\"; h=\"\"}'",
].join("\n");

console.error(`resolving the package closure on snapshot ${SNAPSHOT} ...`);
const docker = process.env.CDAS_DOCKER ?? "docker";
// CHECK, CORRECT, LOG: run docker and, when it fails, say WHY in words. If the base image is simply not on this computer yet, pull the
// pinned image (it is pinned by digest, so the bytes are exactly the approved ones) and run once more.
function runDocker(args, what) {
  try { return execFileSync(docker, args, { encoding: "utf8", maxBuffer: 128 << 20, stdio: ["ignore", "pipe", "pipe"] }); }
  catch (e) {
    const err = String(e?.stderr ?? "").trim().split(/\r?\n/).slice(-6).join(" | ");
    let why;
    if (e?.code === "ENOENT") why = `the program '${docker}' was not found on PATH. Install Docker or set CDAS_DOCKER to its full path.`;
    else if (e?.code === "ETIMEDOUT") why = "docker did not finish in time.";
    else if (/Cannot connect to the Docker daemon|error during connect|The system cannot find the file specified/i.test(err)) why = `the Docker engine is not running. Start Docker Desktop (Linux containers) and run again. Docker said: ${err}`;
    else why = `docker exited with status ${e?.status}. Docker said: ${err || e?.message}`;
    const wrapped = new Error(`${what}: ${why}`);
    wrapped.imageMissing = /Unable to find image|No such image|pull access denied/i.test(err);
    throw wrapped;
  }
}
let printed;
try {
  const runArgs = ["run", "--rm", "--pull", "never", "--entrypoint", "/bin/sh", BASE_IMAGE, "-c", script];
  try { printed = runDocker(runArgs, "resolving the package list"); }
  catch (e) {
    if (!e.imageMissing) throw e;
    console.error(`the base image is not on this computer; pulling ${BASE_IMAGE} (pinned by digest) and trying again`);
    runDocker(["pull", BASE_IMAGE], "pulling the pinned base image");
    printed = runDocker(runArgs, "resolving the package list");
  }
} catch (e) { console.error(`ERROR: ${e.message}`); process.exit(5); }
const [plan, index = ""] = printed.split("@@INDEX");
const signed = new Map();
for (const line of index.split(/\r?\n/)) {
  const [f, s, h] = line.trim().split(" ");
  if (f && /^\d+$/.test(s ?? "") && /^[0-9a-f]{64}$/.test(h ?? "")) signed.set(f, { size: Number(s), sha256: h });
}
const closure = [];
for (const line of plan.split(/\r?\n/)) {
  if (!line.startsWith("'")) continue;
  // The trailing checksum field is apt's MD5Sum and is absent for bookworm-security; it is not used either way.
  const m = /^'(http:\/\/snapshot\.debian\.org\/archive\/debian(?:-security)?\/[0-9TZ]+\/(pool\/[^']+))' (\S+\.deb) (\d+)(?: \S+)?$/.exec(line.trim());
  if (!m) { console.error(`unparsed apt URI line; refusing to continue: ${line}`); process.exit(3); }
  const entry = signed.get(decodeURIComponent(m[2]));
  if (!entry) { console.error(`no signed index entry for ${m[2]}; refusing to continue`); process.exit(3); }
  if (entry.size !== Number(m[4])) { console.error(`${m[3]}: apt and the signed index disagree on its size; refusing to continue`); process.exit(3); }
  closure.push({ url: m[1], file: m[3], size: entry.size, sha256: entry.sha256 });
}
if (closure.length === 0) { console.error("apt printed no package URIs; refusing to continue:\n" + plan.slice(-2000)); process.exit(3); }
for (const c of closure) if (!/^[A-Za-z0-9.+~_%-]+\.deb$/.test(c.file)) { console.error(`unexpected package file name ${c.file}`); process.exit(3); }
console.error(`${closure.length} packages in the closure`);

const sha = (buf) => createHash("sha256").update(buf).digest("hex");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function fetchVerified(c) {
  const dest = join(debDir, c.file);
  if (existsSync(dest) && sha(readFileSync(dest)) === c.sha256) return "cached";
  let last = "";
  for (let attempt = 0; attempt < 12; attempt++) {
    if (attempt > 0) await sleep(Math.min(60_000, 5_000 * attempt));
    try {
      const res = await fetch(c.url, { redirect: "follow" });
      if (!res.ok) { last = `HTTP ${res.status}`; continue; }
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length !== c.size || sha(buf) !== c.sha256) { last = `size/hash mismatch (${buf.length} bytes, sha256 ${sha(buf)})`; continue; }
      writeFileSync(`${dest}.part`, buf);
      renameSync(`${dest}.part`, dest);
      return `fetched (attempt ${attempt + 1})`;
    } catch (e) { last = e.message; }
  }
  throw new Error(`${c.file}: not fetched after 12 attempts: ${last}`);
}

let failed = 0;
for (const c of closure) {
  try { console.error(`${c.file}: ${await fetchVerified(c)}`); }
  catch (e) { failed++; console.error(e.message); }
}
if (failed) { console.error(`${failed} package(s) could not be fetched and verified; nothing usable was produced`); process.exit(4); }

try {
  writeFileSync(join(debDir, "SHA256SUMS"), closure.map((c) => `${c.sha256}  ${c.file}\n`).join(""));
  writeFileSync(join(debDir, "closure.json"), JSON.stringify({ schema: "cdas.scanner_debs.v1", snapshot: SNAPSHOT, base_image: BASE_IMAGE, pinned: PINNED, packages: closure }, null, 2));
} catch (e) { console.error(`ERROR: the package list could not be saved in ${debDir} (${e.code ?? e.message}). Check free space and write access.`); process.exit(5); }
console.error(`all ${closure.length} packages verified into ${debDir}`);
