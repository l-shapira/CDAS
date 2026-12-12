import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { canonicalJson, fetchWithRetry, guardedRename, LimitExceededError, systemClock, logSwallowed } from "@cdas/core";
import { COMPANION_IMAGES, discoverDocker, dockerExec, type DockerCli } from "@cdas/runner";
import { CONCURRENCY_FAMILIES, NUCLEI_TEMPLATES, provisionNucleiTemplates, withDerivedDeclaration, previewCases, runAdversary, runAuthorization, runBoundaryFamily, runEndpointCoverage, SEED_LOGIN_RE, WORKFLOW_FAMILIES, type MutationFamily, type SeedCandidate } from "@cdas/adversary";
import { captureInventoryBinding, classifyAuthArchitecture, createReader, DEFAULT_INVENTORY_SCOPE, detectIdentityTableSchema, detectSeedCredentials, detectSigningSecret, REPO_INTEL_TOOL } from "@cdas/repo-intel";
import { GitSafetyError } from "@cdas/store";
import { admitSubmission, type IntakeLocation } from "./intake.js";
import { buildDbTargetEnvAll, createMultiDbBeforeCreateHook, detectDbCandidates, teardownDbCompanions, type DbProvisionOutcome } from "./db-provision.js";
import { seedShadowIdentity } from "./db-seed.js";
import { runLogLogger } from "./run-log.js";
import { cdasPolicy } from "./inventory.js";
import { scratchLocation } from "./sandbox.js";
import { deriveDeclarations, derivationSummary, deriveProbeEndpoints } from "./adversary-derive.js";

export interface IdentitySynthesis {
  identitySelfRegistration: { endpoints: ReturnType<typeof deriveProbeEndpoints>; protectedEndpoint?: ReturnType<typeof deriveProbeEndpoints>[number] } | undefined;
  identityTokenMint: { secret: string; protectedEndpoint: ReturnType<typeof deriveProbeEndpoints>[number] } | undefined;
  identitySeedCredentials: { loginEndpoint: ReturnType<typeof deriveProbeEndpoints>[number]; protectedEndpoint: ReturnType<typeof deriveProbeEndpoints>[number]; candidates: readonly SeedCandidate[] } | undefined;
  seedShadow: ((cli: DockerCli, companion: DbProvisionOutcome, notTested: string[]) => Promise<void>) | undefined;
}

const NO_SYNTHESIS: IdentitySynthesis = { identitySelfRegistration: undefined, identityTokenMint: undefined, identitySeedCredentials: undefined, seedShadow: undefined };

const toCandidate = (s: SeedCredentialSignalLike): SeedCandidate => ({ username: s.username, password: s.password, evidence: `${s.source} ${s.path}:${String(s.line)}` });
interface SeedCredentialSignalLike { username: string; password: string; source: string; path: string; line: number }

/**
 * Stage 16c, all four identity-synthesis sources, in the user's stated priority: a literal signing secret in the
 * repo's own code (source 3, token minting — no network round trip at all) beats everything else when a protected
 * endpoint is known to verify it against; failing that, a credential literally present in the repo's own
 * seed/fixture files or a documented framework default (source 4, seed-credential discovery) is driven at the
 * app's own login endpoint; only when neither applies does `classifyAuthArchitecture` gate the fallback between
 * self-registration (source 1, `first_party`) and DB-seeding a shadow identity (source 2,
 * `third_party_with_local_table`). `third_party_no_local_table` forecloses sources 1 and 2 by construction
 * (`adversary-derive.ts`'s `LIMITED` relabeling already says so), but sources 3 and 4 are still attempted there:
 * a repo can mint/accept its own tokens, or ship seed credentials, even while delegating interactive login.
 */
export function identitySynthesisFor(root: string, deny: string[] | undefined): IdentitySynthesis {
  const scope = { ...DEFAULT_INVENTORY_SCOPE, deny: [...DEFAULT_INVENTORY_SCOPE.deny, ...(deny ?? [])], tools: [REPO_INTEL_TOOL] };
  const binding = captureInventoryBinding(root, { scope, policy: cdasPolicy() });
  const reader = createReader(root, binding);
  let endpoints: ReturnType<typeof deriveProbeEndpoints>;
  try { endpoints = deriveProbeEndpoints(root, deny); } catch (e) { logSwallowed("adversary.identity_synthesis_for_failed", e);  endpoints = []; }
  const protectedEndpoint = endpoints.find((e) => e.protected);

  if (protectedEndpoint) {
    const signingSecret = detectSigningSecret(reader);
    if (signingSecret) return { ...NO_SYNTHESIS, identityTokenMint: { secret: signingSecret.secret, protectedEndpoint } };
    const loginEndpoint = endpoints.find((e) => e.method === "POST" && SEED_LOGIN_RE.test(e.path));
    if (loginEndpoint) {
      const seeds = detectSeedCredentials(reader);
      if (seeds.length > 0) return { ...NO_SYNTHESIS, identitySeedCredentials: { loginEndpoint, protectedEndpoint, candidates: seeds.map(toCandidate) } };
    }
  }

  const auth = classifyAuthArchitecture(reader);
  if (auth.architecture === "first_party") {
    return { ...NO_SYNTHESIS, identitySelfRegistration: { endpoints, ...(protectedEndpoint ? { protectedEndpoint } : {}) } };
  }
  if (auth.architecture === "third_party_with_local_table" && auth.localIdentityTable.length > 0) {
    const signal = auth.localIdentityTable[0]!;
    const schema = detectIdentityTableSchema(reader, signal);
    if (schema === null) return NO_SYNTHESIS;
    return {
      ...NO_SYNTHESIS,
      seedShadow: async (cli, companion, notTested) => {
        if (companion.engine === "redis" || companion.engine === "sqlite") {
          notTested.push(`AUTHORIZATION_ONLY_SHADOW_IDENTITY_NOT_SEEDED: ${companion.engine} has no row/table concept to seed a shadow identity into`);
          return;
        }
        const result = await seedShadowIdentity(cli, companion.handle, companion.engine, schema);
        notTested.push(result.seeded
          ? `AUTHORIZATION_ONLY_SHADOW_IDENTITY: ${result.evidence} (proves the authorization check reading this table, never the delegated login path)`
          : `AUTHORIZATION_ONLY_SHADOW_IDENTITY_NOT_SEEDED: ${result.reason ?? "seeding did not complete"}`);
      },
    };
  }
  return NO_SYNTHESIS;
}

/** `identitySynthesisFor`, never thrown out of `testAuthorizationTool`: a classification failure (e.g. an unreadable
 * repository) must never abort authorization testing, but it also must not vanish without a trace — logs
 * `identity_synthesis.error` (WARN) via `runLogLogger` before falling back to no synthesis for either source. */
export function identitySynthesisOrLog(root: string, deny: string[] | undefined): IdentitySynthesis {
  try { return identitySynthesisFor(root, deny); } catch (synthErr) {
    runLogLogger.event("identity_synthesis.error", { error: (synthErr as Error)?.message ?? String(synthErr) }, "WARN");
    return NO_SYNTHESIS;
  }
}

/**
 * Stage 16c: the DB companion for the adversarial-attack path. One sandbox container hosts the whole driver run
 * (every case target inside it shares its netns), so the companion is provisioned once per tool call, not once
 * per case — mirrors `environment-execution.ts`'s `beforeStart` wiring for the build/test path. `reasonsOf` lets
 * each tool point at wherever its own result shape keeps its advisory reasons list, since the five call sites
 * return five different result shapes (AdversaryResult, AuthorizationResult, EndpointCoverage, BoundaryFamilyRun).
 */
async function withDb<T>(
  root: string, deny: string[] | undefined,
  run: (dbEnv: Record<string, string>, dbBeforeCreate?: ((cli: DockerCli) => Promise<string | null>) | undefined) => Promise<T>,
  reasonsOf: (t: T) => string[],
  /** Stage 16c, synthesis source 2: runs inside the `beforeStart` hook, right after the companion becomes ready and
   * strictly before `docker start` on the target — the one point in this path where a one-shot seed command can
   * reach an already-ready companion before the target (the thing that will read the seeded row) ever starts. */
  seed?: (cli: DockerCli, companion: DbProvisionOutcome, notTested: string[]) => Promise<void>,
): Promise<T> {
  // Every detected engine gets a companion (same rules and order as the build/test path); the seed runs against the first one that is ready.
  const candidates = detectDbCandidates(root, deny).candidates.filter((c) => c.engine !== "sqlite");
  if (candidates.length === 0) return run({});
  const cli = discoverDocker();
  const notTested: string[] = [];
  const outcomesOut: { value: DbProvisionOutcome[] } = { value: [] };
  const baseHook = createMultiDbBeforeCreateHook(cli, candidates, systemClock, notTested, outcomesOut);
  const hook = seed === undefined ? baseHook : async (dockerCli: DockerCli): Promise<string | null> => {
    const name = await baseHook(dockerCli);
    const first = outcomesOut.value[0];
    if (first) await seed(cli, first, notTested);
    return name;
  };
  let result: T;
  try {
    result = await run(buildDbTargetEnvAll(candidates), hook);
  } finally {
    // Always remove the companions, even when the run throws: they have no --rm and would otherwise stay up.
    if (outcomesOut.value.length) await teardownDbCompanions(cli, outcomesOut.value);
  }
  if (notTested.length) reasonsOf(result).push(...notTested);
  return result;
}

/**
 * Stage 8b MCP surface over `@cdas/adversary`. These tools take only a repository root and ids of things the repository
 * itself declared in `.cdas/adversary.json`. They cannot supply a request, a URL, a header, a principal, a command or any
 * sandbox setting: the declaration and `.cdas/sandbox.json` are the only inputs, both validated and bound, and execution
 * always goes through the verified sandbox. There is no alternate route around containment, and no gate decision.
 */
export interface AdversaryArgs {
  root: string;
  deny?: string[] | undefined;
  request_ids?: string[] | undefined;
  case_ids?: string[] | undefined;
  families?: (MutationFamily | "BASELINE")[] | undefined;
  /** Stage 9d: required by every tool that executes repository code (an acknowledged, unchanged submission of `root`). */
  submission_id?: string | undefined;
}

let tmpFileSeq = 0;

/** Where the adversary tools run: the intake location, plus how to run cdas_build when a derived .NET service has no published build. */
export type AdversaryLocation = IntakeLocation & {
  build?: ((root: string, deny?: string[]) => Promise<{ ok: boolean; text: string }>) | undefined;
  cacheRoot?: string | undefined;
  /** Stage 16a: the user's downloads setting (fetching the pinned OWASP companion images and nuclei-templates follows it). */
  downloads?: "registry_only" | "ask_each_time" | "never" | undefined;
};

/**
 * Stage 16a: make the pinned OWASP companions available before a run. Missing images or templates are fetched only when the user's
 * downloads setting allows it (never: not fetched; ask_each_time and registry_only: listed exactly, fetched with approve_download,
 * since GitHub is not a package registry). Returns the limitations to record; the run itself always goes ahead.
 */
export async function prepareOwasp(cacheRoot: string | undefined, downloads: AdversaryLocation["downloads"], approve: boolean,
  fetchBytes: (url: string) => Promise<Buffer> = async (u) => {
    const res = await fetchWithRetry("adversary.companion_download", u, {}, { timeoutMs: 600_000 });
    if (!res.ok) throw new Error(`downloading ${u} answered HTTP ${res.status}. Check the address and your internet connection, then run again with approve_download: true.`);
    return Buffer.from(await res.arrayBuffer());
  }): Promise<string[]> {
  const notes: string[] = [];
  const cli = discoverDocker();
  const missing: { what: string; get: () => Promise<string | null> }[] = [];
  for (const c of Object.values(COMPANION_IMAGES)) {
    if ((await dockerExec(cli, ["image", "inspect", "--format", "{{.Id}}", c.image], 20_000)).ok) continue;
    missing.push({ what: `${c.name} image ${c.image}`, get: async () => {
      const r = await dockerExec(cli, ["pull", c.image], 1_800_000);
      return r.ok ? null : `pulling ${c.image} failed: ${r.stderr.split(/\r?\n/)[0] ?? ""}`;
    } });
  }
  if (cacheRoot === undefined) notes.push("no CDAS cache root is set, so the pinned nuclei-templates cannot be stored; Nuclei does not run (set the cache root with cdas_get_status)");
  else
    missing.push({ what: `nuclei-templates ${NUCLEI_TEMPLATES.tag} (${NUCLEI_TEMPLATES.url}, MIT, verified by tree digest ${NUCLEI_TEMPLATES.tree_sha256})`, get: () => provisionNucleiTemplates(cacheRoot, fetchBytes, runLogLogger) });
  if (missing.length === 0) return notes;
  const list = missing.map((m) => m.what).join("; ");
  if (downloads === "never") return [...notes, `not fetched because your downloads setting is never: ${list}. The tools that need them do not run; the rest of the review does.`];
  if (!approve) return [...notes, `AWAITING_APPROVAL: CDAS needs to fetch ${list}. Run cdas_run_adversarial again with approve_download: true to fetch them; until then the tools that need them do not run (the rest of the review does).`];
  for (const m of missing) { const err = await m.get(); if (err !== null) notes.push(err); }
  return notes;
}

/**
 * Runs one adversary tool. With a `.cdas/adversary.json` it runs exactly as declared. Without one it never stops (user rule
 * 2026-10-31): CDAS derives a declaration per service from the code and runs the tool once per service; what could not be derived
 * or started is listed in `derived_from_code.not_tested`. One service: its result with that block; several: one result per service.
 */
async function declaredOrDerived(root: string, deny: string[] | undefined, loc: AdversaryLocation, run: () => Promise<unknown>, needRuntime = true): Promise<string> {
  if (existsSync(join(root, ".cdas", "adversary.json"))) return canonicalJson(await run());
  const d = await deriveDeclarations({ root, deny, cacheRoot: loc.cacheRoot ?? process.env.CDAS_CACHE_ROOT, build: loc.build, needRuntime });
  const summary = derivationSummary(d);
  if (d.services.length === 0) {
    // The low-level runner correctly fails closed without a declaration. At this wrapper layer, however, absence of
    // a repository file is expected: derivation found no supported runnable target. Preserve the result shape and
    // static/probe data, but label the declaration as not applicable instead of surfacing a misleading MISSING error.
    const result = await run();
    const reason = "NO_DERIVABLE_TARGETS: derivation found no runnable service for the current runtime adversary harness; see derived_from_code.notes and not_tested.";
    const normalize = (value: unknown): unknown => {
      if (Array.isArray(value)) return value.map(normalize);
      if (value === null || typeof value !== "object") return value;
      const source = value as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const [key, raw] of Object.entries(source)) {
        if (key === "config" && raw !== null && typeof raw === "object" && !Array.isArray(raw)) {
          const config = raw as Record<string, unknown>;
          out[key] = config.status === "MISSING"
            ? { ...config, status: "NOT_APPLICABLE", bound: true, problems: [], origin: "NO_DERIVABLE_TARGETS" }
            : normalize(raw);
        } else if (key === "reasons" && Array.isArray(raw)) {
          const kept = raw.filter((r) => typeof r !== "string" || !r.startsWith("ADVERSARY_CONFIG_MISSING:"));
          out[key] = [...kept, reason];
        } else if ((key === "note" || key === "reason") && typeof raw === "string" && raw.startsWith("no cases: .cdas/adversary.json is MISSING")) {
          out[key] = `Nothing to declare: ${reason}`;
        } else out[key] = normalize(raw);
      }
      return out;
    };
    return canonicalJson({ ...normalize(result) as object, interface_applicability: d.applicability, derived_from_code: summary });
  }
  const results: { service: string; result: unknown }[] = [];
  for (const s of d.services) results.push({ service: s.service, result: await withDerivedDeclaration(s.declaration, run) });
  if (results.length === 1) return canonicalJson({ ...(results[0]!.result as object), derived_from_code: summary });
  return canonicalJson({ schema: "cdas.adversary_derived_runs.v1", services: results, derived_from_code: summary });
}

type Reply = { ok: true; text: string } | { ok: false; text: string };

function precheck(args: AdversaryArgs): Reply | null {
  if (!isAbsolute(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root must be an absolute path, got '${args.root}'` };
  if (!existsSync(args.root)) return { ok: false, text: `INVALID_ARGUMENT: root '${args.root}' does not exist` };
  return null;
}

/** Every tool that executes repository code: argument checks, then intake admission (Stage 9d, D12/D13), before anything runs. */
function execPrecheck(args: { root: string; submission_id?: string | undefined }, loc: IntakeLocation): Reply | null {
  return precheck(args) ?? admitSubmission(args.root, args.submission_id, loc);
}

function guard(e: unknown): Reply {
  if (e instanceof GitSafetyError || e instanceof LimitExceededError) return { ok: false, text: e.message };
  throw e;
}

/** `cdas_mutate_request`: generate the deterministic cases; nothing is executed. */
export async function mutateTool(args: AdversaryArgs, loc: AdversaryLocation = {}): Promise<Reply> {
  const bad = precheck(args);
  if (bad) return bad;
  try {
    return { ok: true, text: await declaredOrDerived(args.root, args.deny, loc, async () => previewCases({ root: args.root, deny: args.deny, request_ids: args.request_ids, families: args.families }), false) };
  } catch (e) { logSwallowed("adversary.mutate_tool_failed", e);
    return guard(e);
  }
}

/** `cdas_test_contract` (all declared cases) and `cdas_replay_request` (only the named case ids plus their baselines). */
export async function testContractTool(args: AdversaryArgs, loc: AdversaryLocation = {}): Promise<Reply> {
  const bad = execPrecheck(args, loc);
  if (bad) return bad;
  try {
    return { ok: true, text: await declaredOrDerived(args.root, args.deny, loc, () => withDb(args.root, args.deny, (dbEnv, dbBeforeCreate) => runAdversary({
      root: args.root, scratchParent: scratchLocation(loc.scratchDir), deny: args.deny, request_ids: args.request_ids, case_ids: args.case_ids, logger: runLogLogger, dbEnv, dbBeforeCreate,
    }), (r) => r.reasons)) };
  } catch (e) { logSwallowed("adversary.test_contract_tool_failed", e);
    return guard(e);
  }
}

/**
 * `cdas_run_adversarial` (Stage 8c): every generated family (including MAGNITUDE) in the verified sandbox, plus the Stage 7
 * outcomes that declared requests link to, observed through the closed assertion vocabulary. Same inputs as the other
 * adversary tools (a root and ids of declared things); no request, URL, header, envelope value or sandbox setting.
 */
export async function runAdversarialTool(args: AdversaryArgs & { owasp?: boolean | undefined; approve_download?: boolean | undefined }, loc: AdversaryLocation = {}): Promise<Reply> {
  const bad = execPrecheck(args, loc);
  if (bad) return bad;
  try {
    // Stage 16a: OWASP ZAP + Nuclei run by default (user, 2026-11-01: "cast as wide a net as possible"); owasp: false turns them off.
    const scratch = scratchLocation(loc.scratchDir);
    let templatesRunDir: string | null = null;
    if (args.owasp !== false) {
      mkdirSync(scratch, { recursive: true });
      templatesRunDir = mkdtempSync(join(scratch, "owasp-templates-"));
    }
    try {
    const owasp = args.owasp === false ? undefined
      : { cacheRoot: templatesRunDir ?? join(scratch, "owasp-unavailable"), notes: await prepareOwasp(templatesRunDir ?? undefined, loc.downloads, args.approve_download === true) };
    // Stage 16b (D6: no declaration needed): the self-contained attack probes run on every call, with no opt-out.
    // Endpoints come from the inventory once (declared and derived runs both get the inventory-dependent rows too).
    let probeEndpoints: ReturnType<typeof deriveProbeEndpoints> | undefined;
    try { probeEndpoints = deriveProbeEndpoints(args.root, args.deny); } catch (e) { logSwallowed("adversary.run_adversarial_tool_failed", e); }
    return { ok: true, text: await declaredOrDerived(args.root, args.deny, loc, () => withDb(args.root, args.deny, (dbEnv, dbBeforeCreate) => runAdversary({
      root: args.root, scratchParent: scratch, deny: args.deny, request_ids: args.request_ids, families: args.families, observe: true, owasp,
      probes: probeEndpoints === undefined ? {} : { endpoints: probeEndpoints }, logger: runLogLogger, dbEnv, dbBeforeCreate,
    }), (r) => r.reasons)) };
    } finally {
      if (templatesRunDir !== null) rmSync(templatesRunDir, { recursive: true, force: true });
    }
  } catch (e) { logSwallowed("adversary.run_adversarial_tool_failed_2", e);
    return guard(e);
  }
}

export interface AuthorizationArgs {
  root: string;
  deny?: string[] | undefined;
  request_ids?: string[] | undefined;
  base_root?: string | undefined;
  base_rev?: string | undefined;
  submission_id?: string | undefined;
}

/**
 * `cdas_test_authorization` (Stage 9a): the authorization families (IDENTITY with escalation axes, AUTHORITY, TOKEN, APPROVAL) at the
 * head, plus the privilege-creep diff against a base directory or a git revision of `root`. Inputs are a root, ids of declared things and
 * the base; no request, header, token, key or sandbox setting can be supplied.
 */
export async function testAuthorizationTool(args: AuthorizationArgs, loc: AdversaryLocation = {}): Promise<Reply> {
  const bad = execPrecheck(args, loc);
  if (bad) return bad;
  if (args.base_root !== undefined && args.base_rev !== undefined) return { ok: false, text: "INVALID_ARGUMENT: give base_root or base_rev, not both" };
  if (args.base_root !== undefined && !isAbsolute(args.base_root)) return { ok: false, text: `INVALID_ARGUMENT: base_root must be an absolute path, got '${args.base_root}'` };
  try {
    // Stage 16c: synthesize identities from the repo's own code — self-registration (first_party) merges into the
    // same sandbox run; a shadow-identity seed (third_party_with_local_table) runs inside the DB companion's
    // beforeStart hook. Only one of the two ever applies per repo (classifyAuthArchitecture is mutually exclusive).
    const synth = identitySynthesisOrLog(args.root, args.deny);
    return { ok: true, text: await declaredOrDerived(args.root, args.deny, loc, () => withDb(args.root, args.deny, (dbEnv, dbBeforeCreate) => runAuthorization({
      root: args.root, scratchParent: scratchLocation(loc.scratchDir), deny: args.deny, request_ids: args.request_ids, base_root: args.base_root, base_rev: args.base_rev,
      logger: runLogLogger, dbEnv, dbBeforeCreate, identitySelfRegistration: synth.identitySelfRegistration,
      identityTokenMint: synth.identityTokenMint, identitySeedCredentials: synth.identitySeedCredentials,
    }), (r) => r.head.reasons, synth.seedShadow)) };
  } catch (e) { logSwallowed("adversary.test_authorization_tool_failed", e);
    return guard(e);
  }
}

export interface FamilyToolArgs { root: string; deny?: string[] | undefined; request_ids?: string[] | undefined; submission_id?: string | undefined }

async function runFamilies(args: FamilyToolArgs, families: readonly MutationFamily[], loc: AdversaryLocation): Promise<Reply> {
  const bad = execPrecheck(args, loc);
  if (bad) return bad;
  try {
    return { ok: true, text: await declaredOrDerived(args.root, args.deny, loc, () => withDb(args.root, args.deny, (dbEnv, dbBeforeCreate) => runAdversary({ root: args.root, scratchParent: scratchLocation(loc.scratchDir), deny: args.deny, request_ids: args.request_ids, families: [...families], logger: runLogLogger, dbEnv, dbBeforeCreate }), (r) => r.reasons)) };
  } catch (e) { logSwallowed("adversary.run_families_failed", e);
    return guard(e);
  }
}

/**
 * `cdas_test_workflow` (Stage 9b): SEQUENCE, WORKFLOW, COLLISION, REUSE and HIJACK (CSRF variants included) with their baselines. Works the
 * same on a plain directory and on a git checkout (the subject is bound from the files, never from git or a remote).
 */
export const testWorkflowTool = (args: FamilyToolArgs, loc: AdversaryLocation = {}): Promise<Reply> => runFamilies(args, WORKFLOW_FAMILIES, loc);

/** `cdas_test_concurrency` (Stage 9b): the RACE family (declared races, idempotency-key and unique-value races, a sequence's final step in parallel). */
export const testConcurrencyTool = (args: FamilyToolArgs, loc: AdversaryLocation = {}): Promise<Reply> => runFamilies(args, CONCURRENCY_FAMILIES, loc);

/** `cdas_test_webhooks` (Stage 9c): the WEBHOOK family (declared webhooks[]: signature, timestamp, replay, event type, order and schema cases). */
export const testWebhooksTool = (args: FamilyToolArgs, loc: AdversaryLocation = {}): Promise<Reply> => runFamilies(args, ["WEBHOOK"], loc);

async function boundaryFamily(args: FamilyToolArgs, family: "TRANSPORT" | "BUFFER", loc: AdversaryLocation): Promise<Reply> {
  const bad = execPrecheck(args, loc);
  if (bad) return bad;
  try {
    return { ok: true, text: await declaredOrDerived(args.root, args.deny, loc, () => withDb(args.root, args.deny, (dbEnv, dbBeforeCreate) => runBoundaryFamily({ root: args.root, scratchParent: scratchLocation(loc.scratchDir), deny: args.deny, request_ids: args.request_ids, logger: runLogLogger, dbEnv, dbBeforeCreate }, family), (r) => r.result.reasons)) };
  } catch (e) { logSwallowed("adversary.boundary_family_failed", e);
    return guard(e);
  }
}

/** `cdas_test_transport` (Stage 9c): the static transport rules (syntax only) plus the runtime TRANSPORT family over the same scope. */
export const testTransportTool = (args: FamilyToolArgs, loc: AdversaryLocation = {}): Promise<Reply> => boundaryFamily(args, "TRANSPORT", loc);

/** `cdas_test_buffer` (Stage 9c): the Stage 5B C++ analysis, the static buffer rules (Node, C#, C++) and the runtime BUFFER family. */
export const testBufferTool = (args: FamilyToolArgs, loc: AdversaryLocation = {}): Promise<Reply> => boundaryFamily(args, "BUFFER", loc);

/**
 * `cdas_endpoint_coverage` (Stage 9c): inventory, the static boundary report and every declared adversary family in one bound run,
 * joined per endpoint (endpoint and webhook gates; coverage and security outcome reported separately). A request_ids restriction is
 * accepted and blocks the gate (SELECTION_RESTRICTED).
 */
export async function endpointCoverageTool(args: FamilyToolArgs, loc: AdversaryLocation = {}): Promise<Reply> {
  const bad = execPrecheck(args, loc);
  if (bad) return bad;
  try {
    return { ok: true, text: await declaredOrDerived(args.root, args.deny, loc, () => withDb(args.root, args.deny, (dbEnv, dbBeforeCreate) => runEndpointCoverage({ root: args.root, scratchParent: scratchLocation(loc.scratchDir), deny: args.deny, request_ids: args.request_ids, logger: runLogLogger, dbEnv, dbBeforeCreate }), (r) => r.result.reasons)) };
  } catch (e) { logSwallowed("adversary.endpoint_coverage_tool_failed", e);
    return guard(e);
  }
}

/**
 * `cdas_test_crash` (Stage 9d Step 8): syntax and crash rules CRASH-001..011 (with dynamic crash observations/classifications)
 * and restart/recovery replay cases CRASH-012..018 inside the verified Docker sandbox. Corruption (D5 persisted state, uploads,
 * startup files; D6 dependency corruption), config-failsafe records (D7), and tamper adversary (D8/R3) are excluded.
 * Deferred high-load generators (ReDoS, connection exhaustion, huge arrays, event-loop starvation) are skipped explicitly.
 */
export async function testCrashTool(args: FamilyToolArgs, loc: AdversaryLocation = {}): Promise<Reply> {
  const bad = execPrecheck(args, loc);
  if (bad) return bad;
  try {
    const text = await declaredOrDerived(args.root, args.deny, loc, () => withDb(args.root, args.deny, (dbEnv, dbBeforeCreate) => runAdversary({
      root: args.root,
      scratchParent: scratchLocation(loc.scratchDir),
      deny: args.deny,
      request_ids: args.request_ids,
      families: ["CRASH"],
      corruption: false,
      configFailsafe: false,
      logger: runLogLogger,
      dbEnv,
      dbBeforeCreate,
    }), (r) => r.reasons));
    return { ok: true, text };
  } catch (e) { logSwallowed("adversary.test_crash_tool_failed", e);
    return guard(e);
  }
}

/**
 * `cdas_test_offline_license` (Stage 9e): verifies offline / air-gapped license tokens (Ed25519/EdDSA)
 * against declared trusted keys, checking signature validity, tampering, expiration, machine binding,
 * and rollback journal invariants. Zero network calls; operates completely offline.
 */
export async function testOfflineLicenseTool(
  args: {
    root: string;
    token?: string | undefined;
    license_path?: string | undefined;
    current_time?: number | undefined;
    state_path?: string | undefined;
    journal_hmac_secret?: string | undefined;
    machine_attributes?: { cpu_model: string; primary_mac: string; system_uuid: string } | undefined;
    deny?: string[] | undefined;
  }
): Promise<Reply> {
  const bad = precheck(args);
  if (bad) return bad;
  try {
    const { loadAdversaryConfig, verifyOfflineLicense } = await import("@cdas/adversary");
    const { randomUUID } = await import("node:crypto");
    const { closeSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, rmSync, unlinkSync, writeFileSync } = await import("node:fs");
    const { dirname, isAbsolute, join, relative, resolve, sep } = await import("node:path");

    const safeResolve = (relPath: string): { ok: true; absPath: string } | { ok: false; error: string } => {
      if (isAbsolute(relPath)) {
        return { ok: false, error: `PATH_TRAVERSAL_DISALLOWED: path '${relPath}' must be relative to root` };
      }
      const absPath = resolve(args.root, relPath);
      const relFromRoot = relative(args.root, absPath);
      if (relFromRoot.startsWith("..") || isAbsolute(relFromRoot) || relFromRoot.split(sep).includes("..")) {
        return { ok: false, error: `PATH_TRAVERSAL_DISALLOWED: path '${relPath}' escapes repository root` };
      }
      return { ok: true, absPath };
    };

    const loaded = loadAdversaryConfig(args.root);
    // No declaration, or one without an offline-license block: the project declares no offline-license scheme, so there is nothing to verify.
    if (loaded.status === "MISSING" || (loaded.config !== null && loaded.config.offline_licenses === undefined)) {
      return { ok: true, text: canonicalJson({ status: "NOT_APPLICABLE", reason_code: "NO_OFFLINE_LICENSE_SCHEME",
        details: loaded.status === "MISSING" ? "No .cdas/adversary.json: the project declares no offline-license scheme (trusted Ed25519 keys) to verify" : "The declaration has no offline_licenses block" }) };
    }
    if (loaded.status !== "CONFIGURED" || !loaded.config) {
      return { ok: false, text: `ADVERSARY_CONFIG_ERROR: status is ${loaded.status}: ${loaded.problems.join("; ")}` };
    }

    const offlineCfg = loaded.config.offline_licenses;
    if (!offlineCfg || offlineCfg.trusted_keys.length === 0) {
      return {
        ok: true,
        text: canonicalJson({
          status: "FAIL",
          reason_code: "NO_TRUSTED_KEYS_DECLARED",
          details: "No trusted Ed25519 keys declared in offline_licenses configuration",
        }),
      };
    }

    let token = args.token;
    if (!token && args.license_path) {
      const resolved = safeResolve(args.license_path);
      if (!resolved.ok) return { ok: false, text: resolved.error };
      let fd: number | null = null;
      try {
        const st = lstatSync(resolved.absPath);
        if (st.isSymbolicLink()) {
          return { ok: false, text: `PATH_TRAVERSAL_DISALLOWED: license_path '${args.license_path}' is a symlink (symlinks are never followed)` };
        }
        const real = realpathSync(resolved.absPath);
        const relReal = relative(args.root, real);
        if (relReal.startsWith("..") || isAbsolute(relReal) || relReal.split(sep).includes("..")) {
          return { ok: false, text: `PATH_TRAVERSAL_DISALLOWED: license_path '${args.license_path}' realpath escapes repository root` };
        }
        fd = openSync(resolved.absPath, "r");
        const fst = fstatSync(fd);
        if (!fst.isFile()) {
          return { ok: false, text: `PATH_TRAVERSAL_DISALLOWED: license_path '${args.license_path}' is not a regular file` };
        }
        if (fst.size > 65_536) {
          return { ok: false, text: `INVALID_ARGUMENT: license_path '${args.license_path}' is ${fst.size} bytes; a license token file is at most 65536 bytes. Check that it is the right file.` };
        }
        token = readFileSync(fd, "utf8").trim();
      } catch (e) { logSwallowed("adversary.safe_resolve_failed", e, {}, "INFO");
        return { ok: false, text: `INVALID_ARGUMENT: cannot read license_path: ${(e as Error).message}` };
      } finally {
        if (fd !== null) {
          try { closeSync(fd); } catch (e) { logSwallowed("adversary.safe_resolve_failed", e); /* ignore */ }
        }
      }
    }

    if (!token) {
      return { ok: false, text: "INVALID_ARGUMENT: must provide either token or license_path" };
    }

    if (args.current_time === undefined) {
      return { ok: false, text: "INVALID_ARGUMENT: current_time must be explicitly supplied (deterministic execution required)" };
    }

    // Rollback state resolution and concurrency locking
    const declaredStateRel = args.state_path ?? offlineCfg.journal_path;
    let journalState = null;
    let stateAbsPath: string | null = null;
    let lockPath: string | null = null;
    let lockAcquired = false;
    let acquiredLockToken: string | null = null;

    if (declaredStateRel) {
      const resolvedState = safeResolve(declaredStateRel);
      if (!resolvedState.ok) return { ok: false, text: resolvedState.error };
      stateAbsPath = resolvedState.absPath;

      const stateDir = dirname(stateAbsPath);
      try {
        mkdirSync(stateDir, { recursive: true });
        const realDir = realpathSync(stateDir);
        const relDir = relative(args.root, realDir);
        if (relDir.startsWith("..") || isAbsolute(relDir) || relDir.split(sep).includes("..")) {
          return { ok: false, text: `PATH_TRAVERSAL_DISALLOWED: state directory '${stateDir}' realpath escapes repository root` };
        }
      } catch (e) { logSwallowed("adversary.safe_resolve_failed_2", e);
        return { ok: false, text: `FAILED_TO_RESOLVE_STATE_DIR: ${(e as Error).message}` };
      }

      lockPath = `${stateAbsPath}.lock`;
      const maxAttempts = 40;
      let attempts = 0;
      while (attempts < maxAttempts) {
        attempts++;
        let lfd: number | null = null;
        try {
          lfd = openSync(lockPath, "wx");
          // Test hook: simulate failure during lock payload initialization
          if (existsSync(`${lockPath}.init_fail_trigger`)) {
            try { unlinkSync(`${lockPath}.init_fail_trigger`); } catch (e) { logSwallowed("adversary.safe_resolve_failed_2", e, {}, "INFO"); /* ignore */ }
            throw new Error("SIMULATED_LOCK_INIT_FAILURE");
          }
          const token = `${process.pid}.${systemClock.nowIso()}.${randomUUID()}`;
          writeFileSync(lfd, JSON.stringify({ pid: process.pid, acquired_at: systemClock.nowIso(), token }), "utf8");
          acquiredLockToken = token;
          lockAcquired = true;
          break;
        } catch (e: unknown) {
          if (lfd !== null) {
            // Failed after openSync succeeded (e.g. write error or trigger).
            // Clean up the incomplete/partial lock file immediately so we do not leave an untracked lock.
            try { closeSync(lfd); } catch (e) { logSwallowed("adversary.safe_resolve_failed_3", e); /* ignore */ }
            lfd = null;
            try { unlinkSync(lockPath); } catch (e) { logSwallowed("adversary.safe_resolve_failed_4", e); /* ignore */ }
            return { ok: false, text: `FAILED_TO_INITIALIZE_LOCK: ${(e as Error).message}` };
          }
          const err = e as { code?: string; message?: string };
          if (err?.code === "EEXIST") {
            // Lock exists and is held by another process or left behind after a crash.
            // Under our fail-closed cooperative model:
            // - We do NOT attempt automatic stale-lock reclamation (preventing race conditions and unsafe unlinks).
            // - We retry with bounded backoff.
            await new Promise((r) => setTimeout(r, 25));
            continue;
          }
          return { ok: false, text: `FAILED_TO_ACQUIRE_LOCK: ${(e as Error).message}` };
        } finally {
          if (lfd !== null) {
            try { closeSync(lfd); } catch (e) { logSwallowed("adversary.safe_resolve_failed_5", e); /* ignore */ }
          }
        }
      }

      if (!lockAcquired) {
        return { ok: false, text: `CONCURRENT_JOURNAL_UPDATE_IN_PROGRESS: timed out waiting for lock on state_path '${declaredStateRel}'` };
      }
    }

    try {
      if (stateAbsPath) {
        let fd: number | null = null;
        try {
          const st = lstatSync(stateAbsPath);
          if (st.isSymbolicLink()) {
            return { ok: false, text: `PATH_TRAVERSAL_DISALLOWED: state_path '${declaredStateRel}' is a symlink (symlinks are never followed)` };
          }
          const real = realpathSync(stateAbsPath);
          const relReal = relative(args.root, real);
          if (relReal.startsWith("..") || isAbsolute(relReal) || relReal.split(sep).includes("..")) {
            return { ok: false, text: `PATH_TRAVERSAL_DISALLOWED: state_path '${declaredStateRel}' realpath escapes repository root` };
          }
          fd = openSync(stateAbsPath, "r");
          const fst = fstatSync(fd);
          if (!fst.isFile()) {
            return { ok: false, text: `PATH_TRAVERSAL_DISALLOWED: state_path '${declaredStateRel}' is not a regular file` };
          }
          if (fst.size > 16 * 1024 * 1024) {
            return { ok: false, text: `INVALID_ARGUMENT: state_path '${declaredStateRel}' is ${fst.size} bytes; a state file is at most 16 MiB. Check that it is the right file.` };
          }
          const raw = readFileSync(fd, "utf8");
          journalState = JSON.parse(raw);
        } catch (e) { logSwallowed("adversary.safe_resolve_failed_3", e, {}, "INFO");
          // File not found is acceptable for initial run (missing state); parse errors are handled in verifyOfflineLicense
          if ((e as { code?: string }).code !== "ENOENT") {
            journalState = { schema: "cdas.rollback_journal.v1", corrupt: true };
          }
        } finally {
          if (fd !== null) {
            try { closeSync(fd); } catch (e) { logSwallowed("adversary.safe_resolve_failed_6", e, {}, "INFO"); /* ignore */ }
          }
        }
      }

      const result = verifyOfflineLicense({
        token,
        trusted_keys: offlineCfg.trusted_keys,
        revoked_license_ids: offlineCfg.revoked_license_ids,
        current_time: args.current_time,
        machine_attributes: args.machine_attributes ?? null,
        journal_state: journalState,
        hmac_secret: args.journal_hmac_secret,
      });

      // If state path was provided and verification succeeded with an updated journal, persist it atomically
      if (result.status === "PASS" && result.updated_journal && stateAbsPath) {
        // Monotonic watermark guard: lower watermark sequence must never overwrite higher watermark
        if (
          journalState &&
          typeof journalState.high_watermark_seq === "number" &&
          result.updated_journal.high_watermark_seq < journalState.high_watermark_seq
        ) {
          return {
            ok: false,
            text: `WATERMARK_REGRESSION_REJECTED: updated sequence ${result.updated_journal.high_watermark_seq} is lower than existing high watermark ${journalState.high_watermark_seq}`,
          };
        }

        const stateDir = dirname(stateAbsPath);
        const invocationId = ++tmpFileSeq;
        const tmpPath = join(stateDir, `.journal.${process.pid}.${invocationId}.${randomUUID()}.${result.updated_journal.high_watermark_seq}.tmp`);
        try {
          writeFileSync(tmpPath, canonicalJson(result.updated_journal), "utf8");
          // Test hook: simulate failure during journal write/rename if trigger exists
          if (existsSync(`${stateAbsPath}.persist_fail_trigger`)) {
            try { unlinkSync(`${stateAbsPath}.persist_fail_trigger`); } catch (e) { logSwallowed("adversary.persist_trigger_cleanup_failed", e, {}, "INFO"); /* ignore */ }
            throw new Error("SIMULATED_JOURNAL_PERSIST_FAILURE");
          }
          guardedRename("adversary.journal_publish", tmpPath, stateAbsPath);
        } catch (e) {
          try { rmSync(tmpPath, { force: true }); } catch (e) { logSwallowed("adversary.temp_state_cleanup_failed", e, {}, "INFO"); /* ignore cleanup error */ }
          return { ok: false, text: `FAILED_TO_PERSIST_JOURNAL: ${(e as Error).message}` };
        }
      }

      return { ok: true, text: canonicalJson(result) };
    } finally {
      if (lockAcquired && lockPath && acquiredLockToken) {
        try {
          // If a release trigger exists, simulate another process replacing the lock file during execution
          if (existsSync(`${lockPath}.release_replace_trigger`)) {
            writeFileSync(lockPath, JSON.stringify({ pid: process.pid, acquired_at: systemClock.nowIso(), owner: "trigger_release_replacement", token: "foreign_token_999" }), "utf8");
            try { unlinkSync(`${lockPath}.release_replace_trigger`); } catch (e) { logSwallowed("adversary.release_trigger_cleanup_failed", e, {}, "INFO"); /* ignore */ }
          }

          // Cooperative ownership verification before release:
          // Under the cooperative process model, only unlink the lock if it still belongs to this process.
          // Never rename aside! Never delete a lock owned by another process!
          // Note: Lock guarantees are strictly limited to cooperative processes adhering to the protocol.
          // Token verification prevents unlinking mismatched replacement locks under cooperative operation,
          // but userspace file locking cannot protect against uncooperative or hostile host processes operating
          // outside the protocol. Docker sandboxing isolates containerized execution, not host-side lock paths.
          let rfd: number | null = null;
          let isOwner = false;
          try {
            rfd = openSync(lockPath, "r");
            if (fstatSync(rfd).size > 65_536) throw new Error("lock file is larger than 65536 bytes; it is not a CDAS lock file");
            const rraw = readFileSync(rfd, "utf8");
            const rparsed = JSON.parse(rraw);
            if (rparsed?.token === acquiredLockToken) {
              isOwner = true;
            }
          } catch (e) { logSwallowed("adversary.safe_resolve_failed_4", e, {}, "INFO");
            isOwner = false;
          } finally {
            if (rfd !== null) {
              try { closeSync(rfd); } catch (e) { logSwallowed("adversary.lock_fd_close_failed", e); /* ignore */ }
            }
          }

          if (isOwner) {
            try { unlinkSync(lockPath); } catch (e) { logSwallowed("adversary.lock_file_remove_failed", e); /* ignore */ }
          }
        } catch (e) { logSwallowed("adversary.lock_cleanup_failed", e);
          /* ignore cleanup error */
        }
      }
    }
  } catch (e) { logSwallowed("adversary.offline_license_state_failed", e);
    return guard(e);
  }
}

