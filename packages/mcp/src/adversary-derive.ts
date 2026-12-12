import { posix } from "node:path";
import { canonicalJson, logSwallowed } from "@cdas/core";
import { ADVERSARY_CONFIG_SCHEMA, type DerivedDeclaration, type ProbeEndpoint } from "@cdas/adversary";
import { classifyAuthArchitecture, createReader, DEFAULT_INVENTORY_SCOPE, FLOW_RULES, REPO_INTEL_TOOL, runInventory, type Endpoint } from "@cdas/repo-intel";
import { discoverDocker, dockerExec, mintLocalReviewPermit, NODE_IMAGES } from "@cdas/runner";
import { bindingHash } from "@cdas/store";
import { cdasPolicy } from "./inventory.js";
import { resolveCacheRoot } from "./cache-root.js";
import { loadBuiltApps } from "./environment-execution.js";
import { logStage0DedeConsumption, requireStage0Dede, stage0DiscoverySummary } from "./stage0.js";

/**
 * Stage 9 without a declaration (user rule 2026-10-31: "Adversarial reviews always need to run"). When a repository has no
 * `.cdas/adversary.json`, CDAS derives one per service from its own inventory: every statically found HTTP endpoint becomes a request of
 * one unauthenticated principal, so every family that needs no secret runs (baseline, method, content type, malformed input, missing
 * fields, resource, exploratory, crash). Nothing is invented: no accounts, tokens, signing secrets or other owners' data. What needs
 * them is listed in `not_tested` with the reason. The derived oracle accepts any answer below 500; a 5xx, a dropped connection, a hang
 * or a crash is what these cases can show without a contract.
 */
export const DERIVED_SCHEMA = "cdas.adversary_derived.v1";

/** Every status a request may answer without a declared contract (the schema allows at most 20): success, redirects and rejections. */
const ANY_NON_SERVER_ERROR = [200, 201, 202, 204, 301, 302, 303, 304, 307, 308, 400, 401, 403, 404, 405, 409, 410, 415, 422, 429];
const DOTNET_PORT = 5080;
const NODE_DEFAULT_PORT = 3000;
/** Per-review-ID cache of failed auto-build attempts so the 9 adversarial tools in one cdas_test sweep do not rebuild a failing .NET image 9 times. Never shared across review_ids. */
const attemptedDotnetBuildsByReview = new Map<string, string>();
const MAX_REQUESTS = 200;

/** What can never be derived from code; each derived run lists these as not tested. */
export const NOT_DERIVABLE = [
  "AUTHORIZATION (IDENTITY, AUTHORITY, TOKEN, APPROVAL): needs real test accounts or tokens for at least two principals; only an unauthenticated caller was derived unless identity synthesis (self-registration, DB-seeding, token minting from a repo-literal signing secret, or seed-credential discovery) found something to act on",
  "WEBHOOK signature, replay and order cases: need the signing secret and event format the service expects",
  "RACE, COLLISION, REUSE and HIJACK cases on state: need declared state probes and seeded data owned by other users",
  "DEPENDENCY failure cases: external services (database, Supabase, payment or mail providers) are not reachable from the no-network sandbox; the derived target runs without them",
];

/**
 * Stage 16c (user, 2026-11-02): `NOT_DERIVABLE[0]`'s blanket AUTHORIZATION text, replaced per-repo when
 * `classifyAuthArchitecture` finds the repo delegates login to a third-party provider with no local identity/role
 * table CDAS could seed a shadow account into — i.e. no source in this repo's own code can ever synthesize a
 * usable identity, not merely "none was derived this run". Reported `LIMITED` (not folded into the generic,
 * always-present `NOT_DERIVABLE` text) with the specific provider and the specific reason each of the four
 * identity-synthesis sources is foreclosed. For every other classification the blanket text is unchanged, since
 * self-registration and DB-seeding are foreclosed for this architecture by construction; token minting and
 * seed-credential discovery are still attempted (a repo can mint/accept its own tokens, or ship seed credentials,
 * even while delegating interactive login) and are reported by `identitySynthesisFor` itself when they find nothing.
 */
function notDerivableFor(reader: ReturnType<typeof createReader>): readonly string[] {
  const auth = classifyAuthArchitecture(reader);
  if (auth.architecture !== "third_party_no_local_table") return NOT_DERIVABLE;
  const providers = [...new Set(auth.providers.map((p) => p.provider))].join(", ");
  return [
    `LIMITED: AUTHORIZATION (IDENTITY, AUTHORITY, TOKEN, APPROVAL) ran only with an unauthenticated caller unless token `
    + `minting or seed-credential discovery found something to act on. This repo delegates login to ${providers}, which is `
    + `not reachable from the no-network sandbox, so self-registration is foreclosed (no network to the provider). No local `
    + `identity/role table was found either, so DB-seeding a shadow account is also foreclosed.`,
    ...NOT_DERIVABLE.slice(1),
  ];
}

export interface DerivedService { service: string; project: string; endpoints: number; declaration: DerivedDeclaration }
export interface DerivationResult {
  schema: typeof DERIVED_SCHEMA;
  services: DerivedService[];
  /** Endpoints or services that could not be started, each with the reason (never silently dropped). */
  not_tested: string[];
  notes: string[];
  applicability?: { status: string; reason: string; discovery: Record<string, unknown> };
}

export interface DeriveOptions {
  root: string;
  deny?: string[] | undefined;
  cacheRoot?: string | undefined;
  /** Builds the project (cdas_build) so a .NET service has a published app; called at most once, only when one is missing. */
  build?: ((root: string, deny?: string[]) => Promise<{ ok: boolean; text: string }>) | undefined;
  /** false: only the declaration is needed (case preview); nothing is built and no image is checked. */
  needRuntime?: boolean | undefined;
  /** Test seam: is this local image present (docker image inspect)? */
  imagePresent?: ((image: string) => boolean | Promise<boolean>) | undefined;
}

const dirOf = (p: string): string => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
const ancestors = (p: string): string[] => { const out: string[] = []; let d = dirOf(p); for (;;) { out.push(d); if (d === "") return out; d = dirOf(d); } };

/** A route as a declaration path: whole-segment `{name}` placeholders (ASP.NET `{id:int}`, `{*rest}`, `{id?}`; Express `:id`), each given "1". */
export function declarationPath(route: string): { path: string; params: Record<string, string> } | null {
  const params: Record<string, string> = {};
  const name = (raw: string): string => { const n = raw.replace(/[^A-Za-z0-9_]/g, "_").slice(0, 60); return /^[A-Za-z]/.test(n) ? n : `p${n}`; };
  const segs = (route.split("?")[0] ?? "").split("/").filter((s) => s !== "").map((seg) => {
    const brace = /^\{\*{0,2}([A-Za-z_][A-Za-z0-9_]*)[^}]*\}$/.exec(seg);
    const colon = /^:([A-Za-z_][A-Za-z0-9_]*)\??$/.exec(seg);
    const m = brace ?? colon;
    if (m) { const n = name(m[1]!); params[n] = "1"; return `{${n}}`; }
    if (seg === "*" || seg === "**") return "x";
    return seg.replace(/\{[^}]*\}/g, "1");
  });
  const path = `/${segs.join("/")}`;
  return /^\/[A-Za-z0-9._~\-/{}]*$/.test(path) && path.length <= 300 ? { path, params } : null;
}

const METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);

function requestsFor(endpoints: readonly Endpoint[], notTested: string[], service: string): { requests: unknown[]; notes: string[] } {
  const notes: string[] = [];
  const seen = new Set<string>();
  const requests: unknown[] = [];
  for (const e of endpoints) {
    const where = `${e.registration.path}:${e.registration.line}`;
    const route = e.route_path ?? e.path;
    if (route === null) {
      notTested.push(`${service}: endpoint at ${where} has no statically known route (${e.reasons[0] ?? "routing not enumerated"})`);
      // A raw node:http server routes inside its request handler. Its root path is the one path every such server has; probe only that
      // (nothing is invented) so the service still starts and the families that need no route knowledge (malformed input, method,
      // content type, resource, crash) run against it. The unknown routes stay listed above as not tested.
      if (/raw node:http/i.test(e.reasons[0] ?? "")) {
        for (const m of ["GET", "POST"] as const) {
          const key = `${m} /`;
          if (seen.has(key) || requests.length >= MAX_REQUESTS) continue;
          seen.add(key);
          requests.push({ id: `${m.toLowerCase()}-root-${requests.length}`, method: m, path: "/", path_params: {}, principal: "anonymous", effect: m === "GET" ? "read" : "write", body: m === "GET" ? null : {}, expect_status: ANY_NON_SERVER_ERROR });
        }
        const note = `${service}: raw node:http server with routes inside the handler; only '/' is probed (GET and POST)`;
        if (!notes.includes(note)) notes.push(note);
      }
      continue;
    }
    const method = (e.method ?? "GET").toUpperCase();
    if (!METHODS.has(method)) { notTested.push(`${service}: ${method} ${route} (${where}): the request vocabulary covers GET, POST, PUT, PATCH and DELETE`); continue; }
    const p = declarationPath(route);
    if (p === null) { notTested.push(`${service}: ${method} ${route} (${where}): the route cannot be written as a request path`); continue; }
    const key = `${method} ${p.path}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (requests.length >= MAX_REQUESTS) { notTested.push(`${service}: ${key} (${where}): over the ${MAX_REQUESTS}-request limit of one declaration`); continue; }
    if (e.method === null) notes.push(`${key}: the endpoint names no HTTP method; GET was used`);
    const slug = p.path.replace(/[{}]/g, "").replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "root";
    requests.push({
      id: `${method.toLowerCase()}-${slug}-${requests.length}`.slice(0, 64), method, path: p.path, path_params: p.params, principal: "anonymous",
      effect: method === "GET" ? "read" : "write", body: method === "GET" || method === "DELETE" ? null : {}, expect_status: ANY_NON_SERVER_ERROR,
    });
  }
  return { requests, notes };
}

function declaration(start: string[], port: number, startupMs: number, requests: unknown[]): unknown {
  return {
    schema: ADVERSARY_CONFIG_SCHEMA,
    target: { start, port, ready_path: "/", startup_timeout_ms: startupMs, request_timeout_ms: 5000 },
    principals: { anonymous: { kind: "unauthenticated", headers: {} } },
    requests,
  };
}

const defaultImagePresent = async (image: string): Promise<boolean> => {
  try {
    // Exit 1 just means "image not here yet" and is not logged; anything else (docker missing, daemon down) is logged with the reason.
    const r = await dockerExec(discoverDocker(), ["image", "inspect", image, "--format", "{{.Id}}"], 20_000);
    return r.ok && r.stdout.trim() !== "";
  }
  catch (e) { logSwallowed("adversary_derive.default_image_present_failed", e); return false; }
};

/**
 * A port the ASP.NET project sets in its own code, which then wins over ASPNETCORE_URLS: ListenLocalhost/ListenAnyIP(<port>), or a
 * local http URL literal in a file that calls UseUrls, Listen*, app.Urls or app.Run(<url>). null: the project follows ASPNETCORE_URLS.
 */
export function dotnetFixedPort(projectDir: string, files: ReadonlySet<string>, read: (p: string) => string | null): { port: number; where: string } | null {
  const inProject = [...files].filter((p) => p.endsWith(".cs") && (projectDir === "" || p.startsWith(`${projectDir}/`))).sort();
  const ok = (n: number): boolean => n >= 1024 && n <= 65535;
  for (const f of inProject) {
    const src = read(f) ?? "";
    const direct = /\bListen(?:Localhost|AnyIP)\s*\(\s*(\d{4,5})\b/.exec(src);
    if (direct && ok(Number(direct[1]))) return { port: Number(direct[1]), where: `${f}: ${direct[0]}` };
    if (!/\bUseUrls\s*\(|\bListen\w*\s*\(|\.Urls\b|\bapp\.Run(?:Async)?\s*\(\s*[A-Za-z_"]/.test(src)) continue;
    const url = /"https?:\/\/(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\*|\+|\[::\]):(\d{4,5})\/?"/.exec(src);
    if (url && ok(Number(url[1]))) return { port: Number(url[1]), where: `${f}: ${url[0]}` };
  }
  return null;
}

/** Node entry script of a package folder: package.json main, a `node <script>` start script, or a bound file that calls listen(). */
function nodeEntry(dir: string, files: ReadonlySet<string>, read: (p: string) => string | null, registration: readonly string[]): string | null {
  const at = (rel: string): string => posix.normalize(dir === "" ? rel : `${dir}/${rel}`).replace(/^\.\//, "");
  const pkgText = read(at("package.json"));
  let pkg: { main?: unknown; scripts?: Record<string, unknown> } = {};
  try { pkg = pkgText ? JSON.parse(pkgText) as typeof pkg : {}; } catch (e) { logSwallowed("adversary_derive.at_failed", e, {}, "INFO"); /* unreadable package.json: fall back to listen() */ }
  const candidates: string[] = [];
  const start = typeof pkg.scripts?.start === "string" ? /^node\s+([^\s]+\.(?:c|m)?js)\b/.exec(pkg.scripts.start) : null;
  if (start) candidates.push(at(start[1]!));
  if (typeof pkg.main === "string") candidates.push(at(pkg.main));
  // A TypeScript registration (src/ui/server.ts) runs as its compiled output when the tree holds one (dist/ui/server.js).
  for (const r of registration) {
    if (!/\.(?:c|m)?ts$/.test(r)) continue;
    const rel = (dir !== "" && r.startsWith(`${dir}/`) ? r.slice(dir.length + 1) : r).replace(/^src\//, "").replace(/\.(c|m)?ts$/, ".$1js");
    candidates.push(at(`dist/${rel}`), at(`build/${rel}`), at(`out/${rel}`));
  }
  candidates.push(...registration);
  for (const c of candidates) if (/\.(?:c|m)?js$/.test(c) && files.has(c) && /\.listen\s*\(/.test(read(c) ?? "")) return c;
  for (const c of candidates) if (/\.(?:c|m)?js$/.test(c) && files.has(c)) return c;
  return null;
}

export async function deriveDeclarations(o: DeriveOptions): Promise<DerivationResult> {
  const stage0 = requireStage0Dede(o.root);
  logStage0DedeConsumption(stage0, "adversary-applicability", "project ownership, service declarations and execution prerequisites");
  const notTested: string[] = [];
  const notes: string[] = [];
  const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...(o.deny ?? [])], tools: [REPO_INTEL_TOOL] };
  const { inventory, binding } = runInventory(o.root, { scope, policy: cdasPolicy() });
  const reader = createReader(o.root, binding);
  const files = new Set(binding.files.map((f) => f.path));
  const http = inventory.endpoints.filter((e) => e.kind === "http" && e.origin === "production");
  for (const e of inventory.endpoints.filter((x) => x.kind !== "http")) notTested.push(`${e.kind} endpoint at ${e.registration.path}:${e.registration.line}: only HTTP requests are generated`);
  for (const e of inventory.endpoints.filter((x) => x.kind === "http" && x.origin === "test")) notes.push(`test-only endpoint ${e.method ?? ""} ${e.route_path ?? e.path ?? ""} (${e.registration.path}) is not attacked`);
  const imagePresent = o.imagePresent ?? defaultImagePresent;
  const services: DerivedService[] = [];

  // .NET: one service per Web SDK project that owns endpoints; it runs as the app cdas_build published, in that build's environment image.
  const projectOf = (path: string): string | null => {
    const matches = (stage0.dede!.discovery?.associations ?? []).flatMap(a => a.files.filter(f => f.path === path && f.status === "associated").map(() => a.project));
    if (matches.length !== 1) return null;
    const project = stage0.dede!.projects.find(p => p.id === matches[0]);
    return project && project.details?.ecosystem === "dotnet" ? project.manifest.path : null;
  };
  const byProject = new Map<string, Endpoint[]>();
  for (const e of http.filter((x) => x.language === "csharp")) {
    const proj = projectOf(e.registration.path);
    if (proj === null) { notTested.push(`C# endpoint at ${e.registration.path}:${e.registration.line}: no .csproj owns it`); continue; }
    byProject.set(proj, [...(byProject.get(proj) ?? []), e]);
  }
  const effectiveCacheRoot = o.cacheRoot ?? resolveCacheRoot();
  let record = o.needRuntime === false ? null : loadBuiltApps(effectiveCacheRoot, bindingHash(binding));
  let buildTried = false;
  for (const [proj, eps] of [...byProject.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const service = proj.replace(/\.csproj$/i, "");
    const { requests, notes: rn } = requestsFor(eps, notTested, service);
    if (requests.length === 0) continue;
    const name = service.replace(/[^A-Za-z0-9._-]/g, "_");
    const dll = `${posix.basename(service)}.dll`;
    const start = ["dotnet", `.cdas-app/${name}/${dll}`];
    const fixed = dotnetFixedPort(dirOf(proj), files, (p) => reader.read(p));
    const port = fixed?.port ?? DOTNET_PORT;
    const config = declaration(start, port, 60_000, requests);
    if (o.needRuntime === false) {
      services.push({ service, project: proj, endpoints: eps.length, declaration: { root: o.root, config, runtime: { service, sandbox: null, externalDirs: [], notes: rn } } });
      continue;
    }
    let app = record?.apps.find((a) => a.project === proj);
    const buildAttemptKey = `${stage0.review_id}:${bindingHash(binding)}`;
    if (app === undefined && !buildTried && o.build) {
      buildTried = true;
      const priorFailure = attemptedDotnetBuildsByReview.get(buildAttemptKey);
      if (priorFailure !== undefined) {
        notes.push(`cdas_build was already attempted in this review for the .NET services: ${priorFailure}`);
      } else {
        const r = await o.build(o.root, o.deny);
        record = loadBuiltApps(effectiveCacheRoot, bindingHash(binding));
        app = record?.apps.find((a) => a.project === proj);
        if (app === undefined) {
          let status = "";
          try { const j = JSON.parse(r.text) as { status?: string; reasons?: string[] }; status = `${j.status ?? ""}: ${(j.reasons ?? []).join(" ")}`.trim(); } catch (e) { logSwallowed("adversary_derive.project_of_failed", e, {}, "INFO");  status = r.text.slice(0, 300); }
          attemptedDotnetBuildsByReview.set(buildAttemptKey, status);
          notes.push(`cdas_build was run to publish the .NET services for the adversarial tools: ${status}`);
        }
      }
    }
    if (app === undefined || record === null) {
      notTested.push(`${service} (${eps.length} endpoints): no published build of this project for the current source; run cdas_build (with approve_download if it asks) and run this tool again. Its endpoints were still checked statically.`);
      continue;
    }
    const permit = mintLocalReviewPermit(record.recipe, record.recipe_hash, record.image_digest);
    const image = `cdas-env:${record.recipe_hash}`;
    if (permit === null || !await imagePresent(image)) {
      notTested.push(`${service}: the cdas_build environment image ${image} is ${permit === null ? "not one CDAS can run" : "no longer present locally"}; run cdas_build again`);
      continue;
    }
    services.push({
      service, project: proj, endpoints: eps.length,
      declaration: { root: o.root, config, runtime: {
        service, sandbox: { image, memory_mb: 1024, pids: 512, environmentPermit: permit },
        externalDirs: [{ from: app.dir, to: `.cdas-app/${name}` }],
        notes: [`${service}: started as 'dotnet ${start[1]}' (published by cdas_build into the CDAS cache, environment image ${image}), listening on 127.0.0.1:${port}${fixed ? ` (the address the code sets itself, ${fixed.where}; ASPNETCORE_URLS is also set)` : " (ASPNETCORE_URLS)"}; it runs on the newest .NET runtime in that image (DOTNET_ROLL_FORWARD=Major), which can be newer than the framework the project targets`, ...rn],
      } },
    });
  }

  // Node: one service per package folder that owns endpoints; it runs its entry script in the approved Node image.
  const pkgDirs = [...files].filter((p) => posix.basename(p) === "package.json").map(dirOf);
  const byPkg = new Map<string, Endpoint[]>();
  for (const e of http.filter((x) => x.language === "node")) {
    const dir = ancestors(e.registration.path).find((d) => pkgDirs.includes(d)) ?? "";
    byPkg.set(dir, [...(byPkg.get(dir) ?? []), e]);
  }
  for (const [dir, eps] of [...byPkg.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const service = dir === "" ? "(root package)" : dir;
    const regs = [...new Set(eps.map((e) => e.registration.path))].sort();
    const entry = nodeEntry(dir, files, (p) => (files.has(p) ? reader.read(p) : null), regs);
    if (entry === null) { notTested.push(`${service} (${eps.length} endpoints): no JavaScript entry script (package.json main, 'node <script>' start script, or a file calling listen()); a TypeScript entry needs a build output in the tree`); continue; }
    const src = reader.read(entry) ?? "";
    const literal = /\.listen\s*\(\s*(\d{4,5})\b/.exec(src);
    // Port order: (1) a literal in .listen(NNNN); (2) process.env.<NAME with PORT> ?? 'NNNN' (the app's own default, used when the variable is unset); (3) NODE_DEFAULT_PORT.
    const envDefault = literal ? null : /process\.env\s*(?:\.\s*([A-Za-z_]*PORT\w*)|\[\s*['"]([A-Za-z_]*PORT\w*)['"]\s*\])\s*(?:\?\?|\|\|)\s*['"]?(\d{4,5})\b/i.exec(src);
    const envPort = envDefault && Number(envDefault[3]) >= 1024 && Number(envDefault[3]) <= 65535 ? Number(envDefault[3]) : null;
    const port = literal && Number(literal[1]) >= 1024 && Number(literal[1]) <= 65535 ? Number(literal[1]) : (envPort ?? NODE_DEFAULT_PORT);
    const portWhy = literal ? "the port the code listens on" : envPort !== null ? `the default the code uses when ${envDefault![1] ?? envDefault![2]} is not set` : "PORT is set; the code names no fixed port";
    const { requests, notes: rn } = requestsFor(eps, notTested, service);
    if (requests.length === 0) continue;
    const image = NODE_IMAGES[0]!.image;
    if (o.needRuntime !== false && !await imagePresent(image)) { notTested.push(`${service}: the approved Node image ${image} is not present locally (pulls are disabled at run time); run cdas_build once to fetch it`); continue; }
    services.push({
      service, project: dir === "" ? "package.json" : `${dir}/package.json`, endpoints: eps.length,
      declaration: { root: o.root, config: declaration(["node", entry], port, 15_000, requests), runtime: {
        service, sandbox: o.needRuntime === false ? null : { image, memory_mb: 512, pids: 128 }, externalDirs: [],
        notes: [`${service}: started as 'node ${entry}' on port ${port} (${portWhy}) in ${image}`, ...rn],
      } },
    });
  }
  for (const e of http.filter((x) => x.language === "python" || x.language === "cpp"))
    notTested.push(`${e.language} endpoint ${e.method ?? ""} ${e.route_path ?? e.path ?? ""} (${e.registration.path}:${e.registration.line}): starting ${e.language} services is not built yet; reviewed statically`);
  if (http.length === 0) notes.push("no HTTP endpoints were found statically; there is nothing to send requests to");
  const declaredProtoService = stage0.dede!.declarations?.some(fact => fact.kind === "proto.interface" && fact.value === "SERVICE_DECLARATION_PRESENT");
  const declaredServices = stage0.dede!.projects.some(project => (project.details?.services?.length ?? 0) > 0);
  const gaps = stage0.capture_errors.length > 0 || stage0.dede_environment_export!.value.problems.length > 0;
  const [status, reason] = services.length ? ["SUPPORTED_INTERFACE", "A supported service was identified"]
    : http.length || declaredServices ? ["RUNTIME_PREREQUISITE_UNAVAILABLE", "Interface evidence exists. The matching runtime or ownership prerequisite is unavailable"]
    : declaredProtoService ? ["UNSUPPORTED_INTERFACE", "DEDE found a Protobuf service declaration. The current capability requires HTTP evidence"]
    : gaps ? ["DISCOVERY_EVIDENCE_UNAVAILABLE", "Incomplete discovery prevents an interface decision"]
    : ["NO_APPLICABLE_INTERFACE", "The bound source supplied no production HTTP interface or service declaration"];
  return { schema: DERIVED_SCHEMA, services, not_tested: [...notDerivableFor(reader), ...notTested], notes,
    applicability: { status, reason, discovery: stage0DiscoverySummary(stage0) } };
}

const METHODS_FOR_PROBES = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);

/**
 * Stage 16b item 4 (the 5 inventory-dependent probe rows): every statically found, production HTTP endpoint, reduced to
 * the method/concrete-path/protected shape `packages/adversary`'s probes need (no `@cdas/repo-intel` dependency there).
 * `protected`: an auth-indicator word matched the endpoint's middlewares/handler per `FLOW_RULES.auth_words` (reusing
 * the same lexical match `analyzeDataflow` uses), the registration carries `class:Authorize`/`method:Authorize`, and
 * it is not `AllowAnonymous`. Runs on every `cdas_run_adversarial` call, declared or derived alike (D6: no opt-in).
 */
export function deriveProbeEndpoints(root: string, deny?: string[]): ProbeEndpoint[] {
  const stage0 = requireStage0Dede(root);
  logStage0DedeConsumption(stage0, "adversary-endpoint-probes", "validated discovery context required before endpoint traversal");
  const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...(deny ?? [])], tools: [REPO_INTEL_TOOL] };
  const { inventory } = runInventory(root, { scope, policy: cdasPolicy() });
  const authWords = new Set(FLOW_RULES.auth_words);
  const isAuthWord = (s: string): boolean => authWords.has(s.toLowerCase());
  const out: ProbeEndpoint[] = [];
  const seen = new Set<string>();
  for (const e of inventory.endpoints) {
    if (e.kind !== "http" || e.origin !== "production") continue;
    const route = e.route_path ?? e.path;
    if (route === null) continue;
    const method = (e.method ?? "GET").toUpperCase();
    if (!METHODS_FOR_PROBES.has(method)) continue;
    const p = declarationPath(route);
    if (p === null) continue;
    const key = `${method} ${p.path}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const anonymous = e.middlewares.some((m) => /AllowAnonymous/i.test(m));
    const guarded = e.middlewares.some((m) => /\bAuthorize\b/i.test(m) || isAuthWord(m.replace(/^(?:class|method):/, "")))
      || e.mount_chain.some((m) => isAuthWord(m));
    out.push({ method, path: p.path, protected: guarded && !anonymous });
  }
  return out;
}

/** A stable text of a derivation (no permits or absolute cache paths), for results. */
export function derivationSummary(d: DerivationResult): unknown {
  return JSON.parse(canonicalJson({
    schema: d.schema, notes: d.notes, not_tested: d.not_tested,
    services: d.services.map((s) => ({ service: s.service, project: s.project, endpoints: s.endpoints, requests: (s.declaration.config as { requests: unknown[] }).requests.length, start: (s.declaration.config as { target: { start: string[] } }).target.start })),
  }));
}
