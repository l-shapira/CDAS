/** The common, bound host resolution for preview and execution. No acquisition or execution. */
import { digest, digestBytes, type Profile, type PlanningInputs } from "@cdas/dede";
import { posix } from "node:path";
import { type EnvResolution, type DedeNpmPackageEvidence } from "@cdas/runner";
import type { SourceReader } from "@cdas/repo-intel";
import { currentDedeReview, dedePolicyIdentity, /* unused: hostPlanningInputs, */ resolveDedeEnvironment, planDedeEnvironmentSubset, npmEvidenceFromDede } from "./dede.js";
import { logEvent } from "./run-log.js";
import { currentStage0, logStage0DedeConsumption, requireStage0Dede } from "./stage0.js";
import { cdasSelfTestSkip, planCommands, scopeStage15Command, type Stage15Command, type EnvironmentAction } from "./environment-execution.js";

const resolvedReviewEnvCache = new WeakMap<Profile, Map<string, ReturnType<typeof computeReviewEnvironment>>>();

export function resolveReviewEnvironment(reader: SourceReader, overlays: Readonly<Record<string, string>>, selections: Readonly<Record<string, string>> = {}, binding?: string): ReturnType<typeof computeReviewEnvironment> {
  const review = currentDedeReview();
  if (!review) throw new Error("Shared environment resolution requires the Stage 0 DEDE export");
  if (binding && (review.profile.inventory.binding !== binding || review.policyIdentity !== dedePolicyIdentity())) throw new Error("Shared environment resolution differs from current authorized review");
  const stage0 = requireStage0Dede(reader.root);
  const environmentExport = stage0.dede_environment_export;
  logStage0DedeConsumption(stage0, "environment-resolution", "validated environment discovery input");
  if (!environmentExport || environmentExport.source_digest !== review.profile.sourceDigest || environmentExport.binding !== review.profile.inventory.binding) throw new Error("DEDE environment discovery export is missing or no longer bound to this review");
  const logResolution = (result: ReturnType<typeof computeReviewEnvironment>) => {
    logEvent("dede.export.consumed", { consumer: "environment-resolution", review_id: stage0.review_id, artifact: stage0.dede_export?.path, digest: stage0.dede_export?.digest, role: "environment-discovery", environment_artifact: environmentExport.path, environment_digest: environmentExport.digest, validation: "VERIFIED" });
    logEvent("environment.resolution.finished", {
      discovered: result.discovery.units.length, selected: result.resolution.units.length, excluded: result.exclusions.length,
      unresolved: result.resolution.units.filter(unit => unit.status !== "RESOLVED").length,
      unit_ids: result.resolution.units.slice(0, 12).map(unit => unit.id),
      platform: "selected-by-resolved-units",
      primary_blocker: result.resolution.problems[0]?.message,
    }, result.resolution.units.some(unit => unit.status !== "RESOLVED") ? "WARN" : "INFO");
  };
  let byKey = resolvedReviewEnvCache.get(review.profile);
  if (!byKey) {
    byKey = new Map();
    resolvedReviewEnvCache.set(review.profile, byKey);
  }
  const cacheKey = digest({ binding: binding ?? "", overlays, selections, reviewId: review.reviewId });
  let result = byKey.get(cacheKey);
  if (!result) {
    result = computeReviewEnvironment(reader, overlays, selections);
    byKey.set(cacheKey, result);
  }
  logResolution(result);
  return result;
}

function computeReviewEnvironment(reader: SourceReader, overlays: Readonly<Record<string, string>>, selections: Readonly<Record<string, string>>) {
  const review = currentDedeReview();
  if (!review) throw new Error("Environment planning requires the Stage 0 DEDE export");
  const allPaths = [...new Set([...reader.files, ...Object.keys(overlays)])].sort();
  const read = (path: string): string | null => reader.has(path) ? reader.read(path) : overlays[path] ?? null;
  const dede = resolveDedeEnvironment(review.profile, reader, overlays, selections, review.profile.inventory.binding);
  const initial = dede.resolution;
  const skip = cdasSelfTestSkip(read);
  const excluded = initial.units.filter(u => skip?.(u.id.slice(u.id.indexOf(":") + 1))).map(u => u.id).sort();
  const resolution = { ...initial, units: initial.units.filter(u => !excluded.includes(u.id)) };
  return { discovery: dede.discovery, resolution, records: dede.records, exclusions: excluded, allPaths, read, npmEvidence: npmEvidenceFromDede(review.profile) };
}

/** All decision inputs are explicit and hashed; overlay bytes never replace source inventory. */
export function reviewPlanningInputs(base: PlanningInputs, profile: Profile, input: { overlays: Readonly<Record<string, string>>; selections: Readonly<Record<string, string>>; exclusions: readonly string[]; generated?: readonly string[] }): PlanningInputs {
  if (!base.context) throw new Error("CDAS planning context unavailable");
  const overlays = Object.entries(input.overlays).sort(([a], [b]) => a.localeCompare(b)).map(([path, value]) => ({ path, identity: digest({ path, value }), origin: input.generated?.includes(path) ? "generated" as const : "cached" as const, sourceDigest: profile.sourceDigest, digest: digestBytes(value), artifact: `overlays/${digestBytes(value).slice(7)}.json` }));
  const context = { ...base.context, overlays, exclusions: [...input.exclusions].sort(), managedToolchains: Object.entries(input.selections).sort(([a], [b]) => a.localeCompare(b)).map(([id, version]) => `${id}@${version}`) };
  return { ...base, context: { ...context, identity: digest(context) } };
}

export function bindHostCommands(profile: Profile, inputs: PlanningInputs, commands: readonly Stage15Command[], action: EnvironmentAction): PlanningInputs {
  if (!inputs.context || (!profile.projects.length && commands.length)) throw new Error("No bound DEDE project for command adaptation");
  const grouped = new Map(profile.projects.map(p => [p.id, [] as import("@cdas/dede").Command[]]));
  const previous = new Map<string, string>();
  for (const [index, command] of commands.entries()) {
    const scope = command.scope;
    if (!scope || !scope.units.length || scope.group !== "review-worker" || !scope.tools.includes(command.executable)) throw new Error("Command lacks explicit project/group/tool scope");
    if (scope.cwd !== "." && (!scope.cwd || scope.cwd.startsWith("/") || scope.cwd.includes("\\") || scope.cwd.split("/").some(p => !p || p === "." || p === "..") || /^[A-Za-z]:/.test(scope.cwd))) throw new Error("Command cwd is outside the bound workspace");
    const owners = scope.units.map(unit => {
      const manifest = unit.slice(unit.indexOf(":") + 1);
      const exact = profile.projects.filter(p => p.id === unit);
      const candidates = exact.length ? exact : profile.projects.filter(p => p.manifest.path === manifest);
      if (candidates.length !== 1 || !scope.manifests.includes(manifest)) throw new Error("Command project scope is missing or ambiguous");
      return candidates[0]!;
    });
    if (new Set(owners.map(p => p.id)).size !== owners.length) throw new Error("Duplicate command project scope");
    // Inferred units use (inferred) as their resolver manifest identity; their
    // profile manifest is a bound source indicator. Validate producer identities
    // here and retain the actual source references as command evidence below.
    if (digest([...scope.manifests].sort()) !== digest([...new Set(scope.units.map(unit => unit.slice(unit.indexOf(":") + 1)))].sort()) || !["prepare", "install", "build", "test"].includes(scope.purpose)) throw new Error("Command manifest or purpose scope differs from its owners");
    // A shared generated harness runs once. Its named owners all contribute
    // runtime prerequisites/evidence; the first explicit owner anchors the export.
    const project = owners[0]!, purpose = scope.purpose;
    const id = `cdas:${action}:${index}:${digest(command).slice(7, 19)}`;
    const declared = project.commands.find(c => c.purpose === purpose);
    const harness = purpose === "test" ? command.args.find(arg => /^\.cdas-test-harness(?:-[a-f0-9]{16})?\.(?:py|cjs)$/.test(arg)) : undefined;
    const parser = harness ? { status: "available" as const, value: { id: harness.endsWith(".py") ? "cdas-python-harness" : "cdas-node-harness", version: "1", format: "text" } } : command.executable === "ctest" && purpose === "test" ? { status: "available" as const, value: { id: "ctest-console", version: "1", format: "text" } } : command.executable === "dotnet" && purpose === "test"
      ? { status: "available" as const, value: { id: "vstest-console", version: "1", format: "text" } }
      : declared?.parser ?? { status: "unsupported" as const, reason: "CDAS retains application parsing for this adapted command" };
    const evidence = owners.map(p => p.manifest);
    if (command.presetSource) {
      const preset = profile.inventory.entries.find(entry => entry.path === command.presetSource && entry.status === "available");
      if (!preset?.digest || owners.length !== 1 || command.presetSource !== project.manifest.path.replace(/CMakeLists\.txt$/, "CMakePresets.json")) throw new Error("Command preset is missing from its bound project inventory");
      evidence.push({ path: preset.path, digest: preset.digest, key: "" });
    }
    grouped.get(project.id)!.push({ id, purpose, cwd: scope.cwd, kind: "exec", executable: command.executable, argv: [...command.args],
      prerequisites: [...new Set(owners.flatMap(p => [`${p.id}:runtime`, ...(previous.has(p.id) ? [previous.get(p.id)!] : [])]))], evidence, parser });
    for (const owner of owners) previous.set(owner.id, id);
  }
  for (const association of profile.discovery?.associations ?? []) {
    if (association.installProject.status !== "available" || association.installProject.value === association.project) continue;
    const consumers = grouped.get(association.project);
    if (!consumers?.length) continue;
    const installation = grouped.get(association.installProject.value)?.filter(c => c.purpose === "install").at(-1);
    if (!installation) {
      // Workspace containment names an installation owner even when there is
      // nothing to install. Only a wholly dependency-free, unlocked npm
      // workspace can omit setup; a member with dependencies still needs the
      // owner's install, including dependencies declared by another member.
      const owner = association.installProject.value;
      const members = profile.projects.filter(p => p.id === owner || profile.discovery?.associations.some(a => a.project === p.id && a.installProject.status === "available" && a.installProject.value === owner));
      if (members.length && members.every(p => p.details?.ecosystem === "npm" && p.dependencies.length === 0 && p.lock.status === "absent")) continue;
      throw new Error("Required workspace installation is absent from the export");
    }
    const firstAction = consumers.findIndex(command => command.purpose === "build" || command.purpose === "test");
    if (firstAction < 0) throw new Error("Workspace member has no action to bind to its shared installation");
    consumers[firstAction] = { ...consumers[firstAction]!, prerequisites: [...new Set([...consumers[firstAction]!.prerequisites, installation.id])] };
  }
  for (const edge of (profile.discovery?.relationships ?? []).filter(e => e.required && ["build", "artifact"].includes(e.kind))) {
    const consumers = grouped.get(edge.source);
    if (!consumers?.length) continue;
    if (edge.resolution.status !== "available") throw new Error(`Required command relationship ${edge.id} is ${edge.resolution.status}: ${edge.resolution.reason ?? "resolution unavailable"}`);
    if (edge.resolution.value === edge.source) continue; // Intra-project component graph is handled by its build system.
    const producers = grouped.get(edge.resolution.value)?.filter(c => c.purpose === "build");
    if (!producers?.length) throw new Error(`Required producer ${edge.resolution.value} has no build action in this worker for ${edge.source} (${edge.id}); the required artifact is unavailable`);
    const producer = producers.at(-1)!;
    const first = consumers.findIndex(c => c.purpose === "build" || c.purpose === "test");
    if (first >= 0) consumers[first] = { ...consumers[first]!, prerequisites: [...new Set([...consumers[first]!.prerequisites, producer.id])], evidence: [...consumers[first]!.evidence, ...edge.evidence] };
  }
  return { ...inputs, context: { ...inputs.context, hostCommands: { sourceDigest: profile.sourceDigest, provider: "CDAS.shared-resolution.v2", projects: [...grouped].map(([project, commands]) => ({ project, commands })) } } };
}

/** Stable ready-action order, preserving producer indexes used by exact dispatch. */
export function orderedHostCommandIndexes(commands: readonly import("@cdas/dede").Command[]): number[] {
  const known = new Map(commands.map(c => [c.id, c]));
  const done = new Set<string>(), visiting = new Set<string>(), result: number[] = [];
  const visit = (command: import("@cdas/dede").Command) => {
    if (done.has(command.id)) return;
    if (visiting.has(command.id)) throw new Error("Command prerequisite cycle");
    visiting.add(command.id);
    for (const id of command.prerequisites) if (known.has(id)) visit(known.get(id)!);
    visiting.delete(command.id); done.add(command.id);
    const index = /^cdas:(?:build|test):(\d+):/.exec(command.id)?.[1];
    if (index === undefined) throw new Error("Command lacks a producer index");
    result.push(Number(index));
  };
  for (const command of [...commands].sort((a, b) => Number(a.id.split(":")[2]) - Number(b.id.split(":")[2]))) visit(command);
  return result;
}

/** Offline npm setup is explicit in the production export. Tarballs were acquired
 * and checked by CDAS provisioning; lifecycle scripts remain disabled as in the
 * existing host extraction path. All cache writes stay in the disposable workspace. */
export function compileReviewCommands(resolution: EnvResolution, action: EnvironmentAction, allPaths: readonly string[], read: (path: string) => string | null, npmEvidence?: ReadonlyMap<string, DedeNpmPackageEvidence>, cmakePresetName?: string, generatedLockPaths?: ReadonlySet<string>) {
  const plannedCommands = planCommands(resolution, action, allPaths, read, npmEvidence, cmakePresetName);
  // Restore is part of the executable plan, so it receives the same source,
  // policy, prerequisite and observation checks as the build that consumes it.
  const commands = { ...plannedCommands, commands: plannedCommands.commands.flatMap(command => {
    if (command.executable !== "dotnet" || !["build", "test"].includes(command.args[0] ?? "")) return [command];
    const project = command.args[1] && !command.args[1].startsWith("-") ? [command.args[1]] : [];
    const lockPath = `${command.scope?.manifests[0]?.replace(/[^/]+$/, "") ?? ""}packages.lock.json`;
    const locked = allPaths.includes(lockPath);
    const committedLock = locked && !generatedLockPaths?.has(lockPath);
    const args = ["restore", ...project, ...(locked ? ["--source", "/work/.nuget/feed", "--packages", "/work/.nuget/packages", ...(committedLock ? ["--locked-mode"] : [])] : [])];
    return [{ ...command, args, text: `dotnet ${args.join(" ")}`, ...(command.scope ? { scope: { ...command.scope, purpose: "install" as const } } : {}) }, command];
  }) };
  // Run GNU Make's source-bound preflight once per Make unit before its first
  // target. The command remains in the Stage 15 plan and is review-ID scoped.
  const auditedMakeUnits = new Set<string>();
  commands.commands = commands.commands.flatMap(command => {
    const owner = command.scope?.units.length === 1 ? command.scope.units[0]! : null;
    if (command.executable !== "make" || owner === null || auditedMakeUnits.has(owner)) return [command];
    auditedMakeUnits.add(owner);
    const unit = resolution.units.find(value => value.id === owner)!;
    const unitPath = owner.slice(owner.indexOf(":") + 1);
    const unitDir = posix.dirname(unitPath) === "." ? "." : posix.dirname(unitPath);
    const args = [".cdas-tools/audit_cdas_cpp_makefile.mjs", unitDir, "--allow-make", "--full"];
    const audit: Stage15Command = { executable: "node", args, text: `node ${args.join(" ")}` };
    logEvent("environment.makefile.audit_planned", { review_id: currentStage0()?.review_id ?? null, unit: owner, directory: unitDir, checks: ["grammar", "object-collisions", "serial-build", "incremental", "cleanup", "parallel"] }, "DEBUG");
    return [scopeStage15Command(audit, [unit], "prepare", "."), command];
  });
  if (!commands.commands.length) return commands;
  const profile = currentDedeReview()?.profile;
  if (!profile) return commands;
  const provision = planDedeEnvironmentSubset(profile, resolution, read);
  if (!provision.recipe) return commands;
  const setup: Stage15Command[] = [];
  const cached = new Set<string>();
  for (const ecosystem of provision.recipe.ecosystems) {
    if (ecosystem.name === "python") {
      for (const lock of ecosystem.packageSets) {
        const dir = lock.projectIdentity.replace(/[^/]+$/, "");
        const owners = resolution.units.filter(u => u.ecosystem === "python" && u.id.slice(u.id.indexOf(":") + 1).replace(/[^/]+$/, "") === dir);
        if (owners.length !== 1 || lock.packages.some(p => !("sha256" in p))) throw new Error("Python lock requires an exact project owner and SHA-256 wheel identities");
        const owner = owners[0]!, venv = `/work/.cdas-python/${digest(owner.id).slice(7, 23)}`;
        const create = ["-I", "-m", "venv", "--copies", venv];
        setup.push(scopeStage15Command({ executable: "python3", args: create, text: `python3 ${create.join(" ")}` }, owners, "prepare"));
        const installScript = "import hashlib,pathlib,subprocess,sys\nv=sys.argv[1]\nw=[]\nfor item in sys.argv[2:]:\n p,h=item.rsplit(':',1)\n assert hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()==h,'artifact digest mismatch'\n w.append(p)\ncmd=[v+'/bin/python','-I','-m','pip','install','--no-index','--no-deps','--no-cache-dir','--disable-pip-version-check']\nif all(p.endswith('.whl') for p in w): cmd.append('--only-binary=:all:')\nsubprocess.run([*cmd,*w],check=True)\nsubprocess.run([v+'/bin/python','-I','-m','pip','check'],check=True)";
        const wheels = lock.packages.map(pkg => { if (!("sha256" in pkg)) throw new Error("Python wheel hash unavailable"); return `/opt/cdas/packages/python/${pkg.sha256}/${pkg.filename}:${pkg.sha256}`; });
        const args = ["-I", "-c", installScript, venv, ...wheels];
        setup.push(scopeStage15Command({ executable: "python3", args, text: `python3 offline locked wheel install ${lock.projectIdentity}` }, owners, "install"));
        for (const command of commands.commands.filter(c => c.scope?.units.includes(owner.id))) {
          if (command.scope!.units.length !== 1) throw new Error("Shared Python harness needs explicit per-project isolated dependency dispatch");
          const original = command.executable === "pytest" ? ["-m", "pytest", ...command.args] : command.executable === "python3" ? command.args : null;
          if (!original) throw new Error("Python action cannot use its isolated interpreter");
          command.executable = "python3";
          command.args = ["-c", "import os,sys; os.execv(sys.argv[1],sys.argv[1:])", `${venv}/bin/python`, "-I", ...original];
          command.scope!.tools = ["python3"];
          command.text = `${venv}/bin/python -I ${original.join(" ")}`;
        }
      }
      const lockedPythonDirs = new Set(ecosystem.packageSets.map(lock => lock.projectIdentity.replace(/[^/]+$/, "")));
      for (const owner of resolution.units.filter(u => u.ecosystem === "python")) {
        const manifest = owner.id.slice(owner.id.indexOf(":") + 1);
        const dir = manifest.includes("/") ? manifest.slice(0, manifest.lastIndexOf("/") + 1) : "";
        if (lockedPythonDirs.has(dir)) continue;
        const hasAction = commands.commands.some(c => c.scope?.units.includes(owner.id));
        const project = profile.projects.find(p => p.id === owner.id);
        const depResolved = profile.requirements.some(r => r.id === `cdas:${owner.id}:dependencies` && r.disposition === "resolved");
        if (!hasAction || !project || project.dependencies.length > 0 || !depResolved) continue;
        setup.push(scopeStage15Command({
          executable: "python3",
          args: ["-I", "-c", "import sys; print('python-zero-dep-ready', sys.version.split()[0])"],
          text: `python3 zero-dependency environment check ${owner.id}`,
        }, [owner], "install"));
        const pyFiles = allPaths.filter(p => (dir === "" || p.startsWith(dir)) && p.endsWith(".py") && !p.split("/").pop()!.startsWith(".cdas-"));
        if (pyFiles.length > 0 && !commands.commands.some(c => c.scope?.units.includes(owner.id) && c.scope.purpose === "build")) {
          setup.push(scopeStage15Command({
            executable: "python3",
            args: ["-I", "-m", "py_compile", ...pyFiles],
            text: `python3 -I -m py_compile ${pyFiles.join(" ")}`,
          }, [owner], "build"));
        }
      }
      continue;
    }
    if (ecosystem.name !== "node") continue;
    for (const lock of ecosystem.packageSets) {
      if (lock.registryPolicyId !== "cdas.registry.npm.v1") continue;
      // DEDE-resolved package sets are already expanded to verified package
      // paths and staged from their SHA-512 tarballs. Running npm ci here would
      // reintroduce a repository-lockfile requirement and delete that staging.
      const projectDir = lock.projectIdentity.replace(/[^/]+$/, "");
      const hasRepositoryNpmLock = allPaths.some(path => path.startsWith(projectDir) && /(?:^|\/)(?:package-lock|npm-shrinkwrap)\.json$/.test(path));
      if (!hasRepositoryNpmLock) continue;
      const owners = resolution.units.filter(u => u.id.slice(u.id.indexOf(":") + 1).replace(/[^/]+$/, "") === lock.projectIdentity.replace(/[^/]+$/, "") && u.ecosystem === "node");
      if (owners.length !== 1) throw new Error("npm lock command ownership is missing or ambiguous");
      for (const pkg of lock.packages) {
        if (typeof pkg.sha512 !== "string") throw new Error("npm package requires SHA-512 integrity");
        if (cached.has(pkg.sha512)) {
          const existing = setup.find(c => c.args[2] === `/opt/cdas/packages/npm/${pkg.sha512}.tgz`);
          if (existing?.scope) { existing.scope.units = [...new Set([...existing.scope.units, ...owners.map(u => u.id)])].sort(); existing.scope.manifests = [...new Set([...existing.scope.manifests, ...owners.map(u => u.id.slice(u.id.indexOf(":") + 1))])].sort(); }
          continue;
        }
        cached.add(pkg.sha512);
        if (!/^[a-f0-9]{128}$/.test(pkg.sha512)) throw new Error("Unverified npm tarball identity");
        const args = ["cache", "add", `/opt/cdas/packages/npm/${pkg.sha512}.tgz`, "--cache", "/work/.cdas-npm-cache", "--offline", "--ignore-scripts"];
        setup.push(scopeStage15Command({ executable: "npm", args, text: `npm ${args.join(" ")}` }, owners, args.includes("ci") ? "install" : "prepare"));
      }
      const slash = lock.projectIdentity.lastIndexOf("/");
      const prefix = slash < 0 ? [] : ["--prefix", lock.projectIdentity.slice(0, slash)];
      const args = [...prefix, "ci", "--offline", "--ignore-scripts", "--cache", "/work/.cdas-npm-cache", "--no-audit", "--no-fund"];
      setup.push(scopeStage15Command({ executable: "npm", args, text: `npm ${args.join(" ")}` }, owners, args.includes("ci") ? "install" : "prepare"));
    }
    for (const owner of resolution.units.filter(u => u.ecosystem === "node")) {
      const manifest = owner.id.slice(owner.id.indexOf(":") + 1);
      if (manifest === "(inferred)") continue;
      const project = profile.projects.find(p => p.id === owner.id || p.manifest.path === manifest);
      const isWorkspaceMember = Boolean(
        project &&
        profile.discovery?.associations.some(
          a => a.project === project.id && a.installProject.status === "available" && a.installProject.value !== project.id,
        ),
      );
      if (isWorkspaceMember) continue;
      const dir = manifest.includes("/") ? manifest.slice(0, manifest.lastIndexOf("/") + 1) : "";
      const hasLock = allPaths.some(p => p.startsWith(dir) && !p.slice(dir.length).includes("/") && /^(?:package-lock|npm-shrinkwrap)\.json$/.test(p.slice(dir.length)));
      if (hasLock) continue;
      const hasAction = commands.commands.some(c => c.scope?.units.includes(owner.id));
      const hasBuild = commands.commands.some(c => c.scope?.units.includes(owner.id) && c.scope.purpose === "build");
      if (!hasAction || hasBuild || !project || project.dependencies.length > 0) continue;
      setup.push(scopeStage15Command({
        executable: "node",
        args: ["-e", "console.log('node-zero-dep-ready', process.version)"],
        text: `node zero-dependency environment check ${owner.id}`,
      }, [owner], "install"));
      const jsFiles = allPaths.filter(p => (dir === "" || p.startsWith(dir)) && /\.(?:js|cjs|mjs)$/.test(p) && !p.includes("node_modules/") && !p.split("/").pop()!.startsWith(".cdas-"));
      if (jsFiles.length > 0) {
        setup.push(scopeStage15Command({
          executable: "node",
          args: ["-e", "const fs=require('node:fs'),vm=require('node:vm');for(const f of process.argv.slice(1))new vm.Script(fs.readFileSync(f,'utf8'),{filename:f});console.log('syntax-ok',process.argv.length-1)", ...jsFiles],
          text: `node syntax check ${jsFiles.join(" ")}`,
        }, [owner], "build"));
      }
    }
  }
  return { ...commands, commands: [...setup, ...commands.commands] };
}


export interface EnvironmentFallbackGroup { id: string; ecosystem: string; units: string[] }

/** Same-ecosystem units with a shared lock, solution, or required producer
 * stay together when the combined worker cannot be used. */
export function environmentFallbackGroups(profile: Profile, units: readonly EnvResolution["units"][number][]): EnvironmentFallbackGroup[] {
  const byProject = new Map<string, string>();
  const neighbors = new Map(units.map(unit => [unit.id, new Set<string>()]));
  const byUnit = new Map(units.map(unit => [unit.id, unit]));
  const byManifest = new Map(units.map(unit => [unit.id.slice(unit.id.indexOf(":") + 1), unit]));
  for (const project of profile.projects) {
    const unit = byUnit.get(project.id) ?? byManifest.get(project.manifest.path);
    if (unit) byProject.set(project.id, unit.id);
  }
  const connect = (left: string, right: string) => {
    const a = byProject.get(left), b = byProject.get(right);
    if (!a || !b || byUnit.get(a)!.ecosystem !== byUnit.get(b)!.ecosystem) return;
    neighbors.get(a)!.add(b);
    neighbors.get(b)!.add(a);
  };
  for (const association of profile.discovery?.associations ?? []) {
    if (association.installProject.status === "available") connect(association.project, association.installProject.value);
  }
  for (const edge of profile.discovery?.relationships ?? []) {
    if (edge.required && edge.resolution.status === "available") connect(edge.source, edge.resolution.value);
  }
  for (const container of profile.discovery?.containers ?? []) {
    const members = container.members.flatMap(member => member.resolution.status === "available" ? [member.resolution.value] : []);
    const first = members[0];
    if (first) for (const member of members.slice(1)) connect(first, member);
  }
  const seen = new Set<string>();
  const groups: EnvironmentFallbackGroup[] = [];
  for (const unit of units) {
    if (seen.has(unit.id)) continue;
    const members = [unit.id];
    seen.add(unit.id);
    for (const id of members) for (const neighbor of neighbors.get(id)!) {
      if (seen.has(neighbor)) continue;
      seen.add(neighbor);
      members.push(neighbor);
    }
    groups.push({ id: unit.ecosystem, ecosystem: unit.ecosystem, units: members.sort() });
  }
  for (const group of groups) {
    if (groups.some(other => other !== group && other.ecosystem === group.ecosystem)) group.id = group.units[0]!;
  }
  const depth = (group: EnvironmentFallbackGroup) => Math.min(...group.units.map(id => id.split("/").length));
  return groups.sort((a, b) => depth(a) - depth(b) || b.units.length - a.units.length || a.id.localeCompare(b.id));
}
