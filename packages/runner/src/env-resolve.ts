import { logSwallowed, npmWorkspaceMatch } from "@cdas/core";
import { ENV_DEFAULTS } from "./env-defaults.js";
import { NODE_IMAGES } from "./node-images.js";
import type { EnvDeclaration, EnvDiscovery, EnvEcosystem, EnvUnit } from "./env-discover.js";
import { resolvePythonRuntime } from "./python-runtime.js";
import { pythonImageFor } from "./python-images.js";

/** Stage 15a deterministic, data-only environment resolution. */
export const ENV_RESOLUTION_SCHEMA = "cdas.env_resolution.v2";
export type ResolutionStatus = "RESOLVED" | "NEEDS_SPECIFICATION" | "UNSUPPORTED" | "UNSUPPORTED_PLATFORM";
export interface ResolvedComponent {
  name: string;
  status: ResolutionStatus;
  version: string | null;
  decided_by: "pin" | "constraint" | "default" | null;
  declarations: EnvDeclaration[];
  reasons: string[];
  /** Python only: the repository request and planned selection stay distinct when CDAS cannot supply the exact version. */
  requested_version?: string | null;
  selected_version?: string | null;
  execution_relationship?: "EXACT" | "SAME_LINE_PATCH_SELECTION" | "SUBSTITUTED" | "DEFAULT" | "UNRESOLVED";
  verification_completeness?: "COMPLETE" | "LIMITED" | "NOT_PERFORMED";
}
export interface ResolvedUnit {
  id: string;
  ecosystem: EnvEcosystem;
  status: ResolutionStatus;
  components: ResolvedComponent[];
  dependencies: { status: "EVIDENCE_AVAILABLE" | "DEDE_INTEGRITY_REQUIRED"; lockfiles: string[] };
  commands: { build: string[]; test: string[] };
  limitations: string[];
}
export interface EnvResolution {
  schema: typeof ENV_RESOLUTION_SCHEMA;
  discovery_schema: EnvDiscovery["schema"];
  policy: { schema: string; version: number };
  units: ResolvedUnit[];
  problems: EnvDiscovery["problems"];
}

const compatible = (v: string, spec: string): boolean => {
  if (/^net\d+\.\d+$/.test(spec)) return v.startsWith(spec.slice(3) + ".");
  const parse = (s: string): number[] | null => /^\d+(?:\.\d+){0,2}$/.test(s) ? s.split(".").map(Number) : null;
  const cmp = (a: number[], b: number[]): number => { for (let i = 0; i < Math.max(a.length, b.length); i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0); return 0; };
  const version = parse(v);
  if (!version) return false;
  const parts = spec.trim().split(/\s+/).filter(Boolean);
  return parts.length > 0 && parts.every((part) => {
    const m = /^(\^|~|>=|<=|>|<|=)?(\d+(?:\.\d+){0,2})(?:\.\*)?$/.exec(part);
    if (!m) return false;
    const target = parse(m[2]!);
    if (!target) return false;
    const order = cmp(version, target);
    switch (m[1] ?? "=") {
      case ">=": return order >= 0;
      case ">": return order > 0;
      case "<=": return order <= 0;
      case "<": return order < 0;
      case "^": return order >= 0 && version[0] === target[0];
      case "~": return order >= 0 && version[0] === target[0] && version[1] === target[1];
      default: return order === 0;
    }
  });
};
/** Microsoft documents .NET 8 SDK feature bands through TFM 8, and .NET 10.0.100 through net10.0 down to netcoreapp1.0.
 * SDK/TFM compatibility here is limited to this documented range and does not prove package, workload, IDE, or targeting-pack availability. */
export const DOTNET_SDK_TFM_COMPATIBILITY_EVIDENCE = "https://learn.microsoft.com/en-us/dotnet/core/porting/versioning-sdk-msbuild-vs (Targeting and support rules; Down-level targeting support, fetched 2026-10-23)";
export function dotnetSdkSupportsTarget(sdk: string, framework: string): boolean {
  const s = /^(\d+)\.(\d+)\.\d+$/.exec(sdk);
  const f = /^net(\d+)\.(\d+)(?:-windows(?:\d+(?:\.\d+)*)?)?$/i.exec(framework);
  if (!s || !f) return false;
  const sdkMajor = Number(s[1]), targetMajor = Number(f[1]), targetMinor = Number(f[2]);
  if (sdkMajor === 8) return targetMajor >= 5 && targetMajor < 8 || targetMajor === 8 && targetMinor === 0;
  if (sdkMajor === 10) return targetMajor >= 5 && targetMajor < 10 || targetMajor === 10 && targetMinor === 0;
  return false;
}
const sdkTuple = (value: string): number[] | null => /^\d+\.\d+\.\d+$/.test(value) ? value.split(".").map(Number) : null;
const compareTuple = (a: number[], b: number[]): number => { for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0); return 0; };
function parseSemver(v: string): [number, number, number] | null {
  const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(v.trim());
  if (!m) return null;
  return [Number(m[1] ?? 0), Number(m[2] ?? 0), Number(m[3] ?? 0)];
}
function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a) ?? [0, 0, 0];
  const pb = parseSemver(b) ?? [0, 0, 0];
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}
export function sdkCandidateForGlobalJson(value: string, approvedSdks: readonly { sdk: string }[] = ENV_DEFAULTS.dotnet_sdk): { version: string | null; reason: string } {
  const [requested = "", ...settings] = value.split(";");
  const requestedTuple = sdkTuple(requested);
  if (!requestedTuple) return { version: null, reason: `global.json SDK '${requested}' is not an exact stable SDK version` };
  const setting = Object.fromEntries(settings.map((s) => { const i = s.indexOf("="); return [s.slice(0, i), s.slice(i + 1)]; }));
  if (setting.allowPrerelease !== undefined && setting.allowPrerelease !== "false" && setting.allowPrerelease !== "true") return { version: null, reason: `global.json allowPrerelease '${setting.allowPrerelease}' is invalid` };
  // The approved candidate set contains stable releases only. allowPrerelease=true permits a prerelease candidate but does not
  // require one; the highest stable artifact satisfying the version/roll-forward constraint remains a valid selection.
  const roll = setting.rollForward ?? "patch";
  const valid = ["disable", "patch", "latestPatch", "feature", "latestFeature", "minor", "latestMinor", "major", "latestMajor"];
  if (!valid.includes(roll)) return { version: null, reason: `global.json rollForward '${roll}' is unsupported` };
  const requestedFeature = Math.floor((requestedTuple[2] ?? 0) / 100);
  if (roll === "disable") {
    const exact = approvedSdks.find((x) => x.sdk === requested);
    return exact ? { version: exact.sdk, reason: `selected exact global.json SDK ${requested} with rollForward=disable` }
      : { version: null, reason: `global.json requires exact SDK ${requested} with rollForward=disable, but CDAS has no approved artifact for it` };
  }
  const candidates = approvedSdks.map((x) => ({ version: x.sdk, tuple: sdkTuple(x.sdk)! })).filter((c) => {
    const [major, minor, patch] = c.tuple;
    const [rMajor, rMinor] = requestedTuple;
    const feature = Math.floor(patch! / 100);
    if (compareTuple(c.tuple, requestedTuple) < 0) return false;
    switch (roll) {
      case "patch": case "latestPatch": return major === rMajor && minor === rMinor && feature === requestedFeature;
      case "feature": case "latestFeature": return major === rMajor && minor === rMinor;
      case "minor": case "latestMinor": return major === rMajor;
      case "major": case "latestMajor": return true;
    }
  }).sort((a, b) => compareTuple(a.tuple, b.tuple));
  if (!candidates.length) return { version: null, reason: `no approved SDK artifact satisfies global.json ${roll} roll-forward from ${requested}` };
  const band = (candidate: typeof candidates[number]) => Math.floor((candidate.tuple[2] ?? 0) / 100);
  const groupKey = (candidate: typeof candidates[number]): string => {
    if (roll === "feature" || roll === "latestFeature") return `${candidate.tuple[2] === undefined ? 0 : band(candidate)}`;
    if (roll === "minor" || roll === "latestMinor") return `${candidate.tuple[1]}.${band(candidate)}`;
    return `${candidate.tuple[0]}.${candidate.tuple[1]}.${band(candidate)}`;
  };
  let selected: typeof candidates[number];
  if (roll === "patch" || roll === "latestPatch" || roll === "latestMajor") selected = candidates.at(-1)!;
  else {
    const groups = new Map<string, typeof candidates>();
    for (const candidate of candidates) {
      const key = groupKey(candidate);
      groups.set(key, [...(groups.get(key) ?? []), candidate]);
    }
    const numericKey = (key: string): number[] => key.split(".").map(Number);
    const keys = [...groups.keys()].sort((a, b) => compareTuple(numericKey(a), numericKey(b)));
    const key = roll === "latestFeature" || roll === "latestMinor" ? keys.at(-1)! : keys[0]!;
    selected = groups.get(key)!.at(-1)!; // select the latest patch in the selected feature band
  }
  return { version: selected.version, reason: `selected by global.json rollForward=${roll} from ${requested} using Microsoft's feature-band matching rules` };
}
function choose(name: string, declarations: EnvDeclaration[], pin: (d: EnvDeclaration) => string | null,
  constraint: (d: EnvDeclaration) => boolean, fallback: string | null): ResolvedComponent {
  const active = declarations.filter((d) => !d.conditional);
  const undecidable = active.filter((d) => d.unresolved !== null);
  const pins = active.map((d) => ({ d, value: pin(d) })).filter((x): x is { d: EnvDeclaration; value: string } => x.value !== null);
  const reasons: string[] = [];
  if (undecidable.length) reasons.push(...undecidable.map((d) => `${d.path}:${d.line ?? "?"} ${d.unresolved}`));
  const distinct = [...new Set(pins.map((p) => p.value))];
  if (distinct.length > 1) reasons.push(`conflicting explicit pins: ${distinct.join(", ")}`);
  if (reasons.length) return { name, status: "NEEDS_SPECIFICATION", version: null, decided_by: null, declarations, reasons };
  if (distinct.length === 1) {
    const v = distinct[0]!;
    if (active.some((d) => constraint(d) && !compatible(v, d.value))) return { name, status: "NEEDS_SPECIFICATION", version: null, decided_by: null, declarations, reasons: [`explicit pin ${v} conflicts with a project constraint`] };
    return { name, status: "RESOLVED", version: v, decided_by: "pin", declarations, reasons: [] };
  }
  const constraints = active.filter(constraint);
  if (fallback && constraints.every((d) => compatible(fallback, d.value))) return { name, status: "RESOLVED", version: fallback, decided_by: constraints.length ? "constraint" : "default", declarations, reasons: [] };
  return { name, status: "NEEDS_SPECIFICATION", version: null, decided_by: null, declarations,
    reasons: constraints.length ? [`documented default ${fallback ?? "(none)"} does not satisfy all project constraints`] : ["no exact pin or documented default"] };
}
const of = (u: EnvUnit, ...kinds: string[]) => u.declarations.filter((d) => kinds.includes(d.kind));

export type EnvironmentBoundReader = (path: string) => string | null;

/** Detects npm init / vacuous placeholder test scripts that must never be treated as a real test suite or test pass. */
export function isPlaceholderTestScript(scriptBody: string): boolean {
  const s = scriptBody.trim();
  if (!s) return true;
  if (/no test specified/i.test(s)) return true;
  if (/^(?:true|:|exit\s+0|echo\b[^;&|]*(?:&&\s*exit\s+[01])?)$/i.test(s)) return true;
  return false;
}

const NPM_DEPENDENCY_FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;
const isPlainObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function parseJsonObject(text: string | null, what: string): Record<string, unknown> | null {
  if (text === null) return null;
  try {
    const v: unknown = JSON.parse(text);
    return isPlainObject(v) ? v : null;
  } catch (e) { logSwallowed("env_resolve.workspace_json_unreadable", e, { what }, "INFO"); return null; }
}

/**
 * A node project in a folder below an npm workspace root is covered by the root's package-lock.json when (1) the root's `workspaces`
 * include the folder, (2) the lock has a `packages["<folder>"]` entry, and (3) that entry lists exactly the dependencies the project's
 * package.json declares. All three are read from the bound files; if any is missing or differs, the project is not treated as covered.
 * This is a discovery helper only: Stage 15 does not generate a replacement dependency lock. Returns the existing lock path, or null.
 */
export function workspaceRootLock(unit: EnvUnit, units: readonly EnvUnit[], read?: EnvironmentBoundReader): string | null {
  if (unit.ecosystem !== "node" || unit.dir === "" || typeof read !== "function") return null;
  const roots = units
    .filter((r) => r.ecosystem === "node" && r.dir !== unit.dir && (r.dir === "" || unit.dir.startsWith(`${r.dir}/`)))
    .sort((a, b) => b.dir.length - a.dir.length || (a.dir < b.dir ? -1 : 1));
  for (const root of roots) {
    const lockDecl = root.declarations.find((x) => x.kind === "node.lockfile" && /(^|\/)(package-lock|npm-shrinkwrap)\.json$/.test(x.path));
    const wsDecl = root.declarations.find((x) => x.kind === "node.workspaces");
    if (!lockDecl || !wsDecl) continue;
    let workspaces: unknown;
    try { workspaces = JSON.parse(wsDecl.value); } catch (e) { logSwallowed("env_resolve.workspaces_unreadable", e, { root: root.manifest }, "INFO"); continue; }
    const rel = root.dir === "" ? unit.dir : unit.dir.slice(root.dir.length + 1);
    const match = npmWorkspaceMatch(workspaces, rel);
    if (!match.ok || !match.member) continue;
    const lock = parseJsonObject(read(lockDecl.path), lockDecl.path);
    const packages = lock !== null && typeof lock["lockfileVersion"] === "number" && lock["lockfileVersion"] >= 2 ? lock["packages"] : undefined;
    const entry = isPlainObject(packages) ? packages[rel] : undefined;
    const manifest = parseJsonObject(read(unit.manifest), unit.manifest);
    if (!isPlainObject(entry) || manifest === null) continue;
    const same = NPM_DEPENDENCY_FIELDS.every((field) => {
      const declared = isPlainObject(manifest[field]) ? manifest[field] : {};
      const locked = isPlainObject(entry[field]) ? entry[field] : {};
      const names = new Set([...Object.keys(declared), ...Object.keys(locked)]);
      for (const n of names) if (declared[n] !== locked[n]) return false;
      return true;
    });
    if (same) return lockDecl.path;
  }
  return null;
}

export function resolveEnvironment(discovery: EnvDiscovery, readBoundFile?: EnvironmentBoundReader): EnvResolution {
  const units = discovery.units.map((u): ResolvedUnit => {
    const components: ResolvedComponent[] = [];
    const limitations: string[] = [];
    const d = u.declarations;
    if (u.ecosystem === "node") {
      const nodeDecl = of(u, "node.version_file", "node.volta", "node.engines");
      const active = nodeDecl.filter((d) => !d.conditional);
      const undecidable = active.filter((d) => d.unresolved !== null);
      const pins = active
        .map((d) => ({ d, value: d.kind === "node.version_file" || d.kind === "node.volta" ? d.value.replace(/^v/, "") : null }))
        .filter((x): x is { d: EnvDeclaration; value: string } => x.value !== null);
      const distinct = [...new Set(pins.map((p) => p.value))];
      const activeConstraints = active.filter((d) => d.kind === "node.engines");

      let chosenNode: ResolvedComponent;
      if (undecidable.length) {
        chosenNode = {
          name: "node",
          status: "NEEDS_SPECIFICATION",
          version: null,
          decided_by: null,
          declarations: nodeDecl,
          reasons: undecidable.map((d) => `${d.path}:${d.line ?? "?"} ${d.unresolved}`),
        };
      } else if (distinct.length > 1) {
        chosenNode = {
          name: "node",
          status: "NEEDS_SPECIFICATION",
          version: null,
          decided_by: null,
          declarations: nodeDecl,
          reasons: [`conflicting explicit pins: ${distinct.join(", ")}`],
        };
      } else if (distinct.length === 1) {
        const named = distinct[0]!;
        const newestApproved = NODE_IMAGES[0]!.version;
        if (compareSemver(named, newestApproved) > 0) {
          chosenNode = {
            name: "node",
            status: "NEEDS_SPECIFICATION",
            version: null,
            decided_by: null,
            declarations: nodeDecl,
            reasons: [`Node.js ${named} is newer than the newest approved image (${newestApproved}); an approved image for it has not been added yet`],
          };
        } else {
          const exactApproved = NODE_IMAGES.find((cand) => cand.version === named);
          if (exactApproved) {
            if (activeConstraints.some((d) => !compatible(named, d.value))) {
              chosenNode = {
                name: "node",
                status: "NEEDS_SPECIFICATION",
                version: null,
                decided_by: null,
                declarations: nodeDecl,
                reasons: [`explicit pin ${named} conflicts with a project constraint`],
              };
            } else {
              chosenNode = {
                name: "node",
                status: "RESOLVED",
                version: named,
                decided_by: "pin",
                declarations: nodeDecl,
                reasons: [],
              };
            }
          } else {
            const approvedAscending = [...NODE_IMAGES].sort((a, b) => compareSemver(a.version, b.version));
            const nearest = approvedAscending.find((cand) => compareSemver(cand.version, named) >= 0) ?? NODE_IMAGES[0]!;
            const approved = nearest.version;
            const sameMajor = named.split(".")[0] === approved.split(".")[0];
            const notice = sameMajor
              ? `Node.js ${named} was requested; CDAS used the newer approved patch release ${approved} of the same line.`
              : `Node.js ${named} was requested, but it is no longer supported or is nearing end of support; CDAS used the newer approved Node.js ${approved} instead.`;
            const reasons = [notice];
            for (const ec of activeConstraints) {
              if (!compatible(approved, ec.value)) {
                reasons.push(
                  `The project declares engines "${ec.value}", which the approved version ${approved} does not satisfy; results may differ from the intended runtime.`,
                );
              }
            }
            chosenNode = {
              name: "node",
              status: "RESOLVED",
              version: approved,
              decided_by: "pin",
              declarations: nodeDecl,
              reasons,
            };
          }
        }
      } else {
        if (activeConstraints.length > 0) {
          const satisfying = NODE_IMAGES.find((cand) => activeConstraints.every((ec) => compatible(cand.version, ec.value)));
          if (satisfying) {
            chosenNode = {
              name: "node",
              status: "RESOLVED",
              version: satisfying.version,
              decided_by: "constraint",
              declarations: nodeDecl,
              reasons: [],
            };
          } else {
            const version = ENV_DEFAULTS.node.version;
            const reasons: string[] = [];
            for (const ec of activeConstraints) {
              if (!compatible(version, ec.value)) {
                reasons.push(
                  `The project declares engines "${ec.value}", which the approved version ${version} does not satisfy; results may differ from the intended runtime.`,
                );
              }
            }
            chosenNode = {
              name: "node",
              status: "RESOLVED",
              version,
              decided_by: "constraint",
              declarations: nodeDecl,
              reasons,
            };
          }
        } else {
          chosenNode = {
            name: "node",
            status: "RESOLVED",
            version: ENV_DEFAULTS.node.version,
            decided_by: "default",
            declarations: nodeDecl,
            reasons: [],
          };
        }
      }
      components.push(chosenNode);
      const selectedNodeImage = NODE_IMAGES.find((n) => n.version === chosenNode.version) ?? NODE_IMAGES[0]!;
      const expectedNpm = selectedNodeImage.package_manager;
      const packageManager = of(u, "node.package_manager");
      const managerDeclarations = packageManager.map((x) => /^(npm|pnpm|yarn)@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(x.value)
        ? x : { ...x, unresolved: x.unresolved ?? "packageManager must pin a package manager to an exact version" });
      const selected = choose("package-manager", managerDeclarations,
        (x) => /^(npm|pnpm|yarn)@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(x.value) ? x.value : null,
        () => false, expectedNpm);
      if (selected.version === expectedNpm) {
        components.push(selected);
      } else if (selected.decided_by === "pin" && selected.version !== null && selected.version.startsWith("npm@")) {
        const namedNpm = selected.version.slice(4);
        const approvedNpm = expectedNpm.slice(4);
        const cmp = compareSemver(namedNpm, approvedNpm);
        if (cmp < 0) {
          components.push({
            ...selected,
            status: "RESOLVED",
            version: expectedNpm,
            decided_by: "pin",
            reasons: [
              ...selected.reasons,
              `npm ${namedNpm} was requested, but it is no longer supported or is nearing end of support; CDAS used the newer approved npm ${approvedNpm} instead.`,
            ],
          });
        } else {
          components.push({
            ...selected,
            status: "NEEDS_SPECIFICATION",
            version: null,
            decided_by: null,
            reasons: [
              ...selected.reasons,
              `the pinned ${selected.version} is not provisioned by the approved Node image; only ${expectedNpm} has an approved tool identity`,
            ],
          });
        }
      } else {
        components.push({
          ...selected,
          status: "NEEDS_SPECIFICATION",
          version: null,
          decided_by: null,
          reasons: [
            ...selected.reasons,
            `the pinned ${selected.version ?? "package manager"} is not provisioned by the approved Node image; only ${expectedNpm} has an approved tool identity`,
          ],
        });
      }
    } else if (u.ecosystem === "dotnet") {
      const tf = of(u, "dotnet.target_framework");
      const sdk = of(u, "dotnet.global_json_sdk", "dotnet.target_framework");
      const explicitSdk = sdk.find((x) => x.kind === "dotnet.global_json_sdk");
      if (explicitSdk) {
        const selected = sdkCandidateForGlobalJson(explicitSdk.value);
        const targetsSupported = tf.length > 0 && tf.every((t) => dotnetSdkSupportsTarget(selected.version ?? "", t.value));
        components.push(explicitSdk.unresolved
          ? { name: "dotnet-sdk", status: "NEEDS_SPECIFICATION", version: null, decided_by: null, declarations: [...sdk], reasons: [explicitSdk.unresolved] }
          : selected.version && targetsSupported
            ? { name: "dotnet-sdk", status: "RESOLVED", version: selected.version, decided_by: "pin", declarations: [...sdk], reasons: [selected.reason, DOTNET_SDK_TFM_COMPATIBILITY_EVIDENCE] }
            : { name: "dotnet-sdk", status: "NEEDS_SPECIFICATION", version: null, decided_by: null, declarations: [...sdk], reasons: [selected.version ? `selected SDK ${selected.version} compatibility with every declared target framework is not established (${DOTNET_SDK_TFM_COMPATIBILITY_EVIDENCE})` : selected.reason] });
      }
      else {
        const fallback = tf.length && tf.every((t) => dotnetSdkSupportsTarget(ENV_DEFAULTS.dotnet_sdk[0]!.sdk, t.value))
          ? ENV_DEFAULTS.dotnet_sdk[0]!.sdk : null;
        const compatibleTargets = tf.filter((t) => /^net\d+\.\d+(?:-windows(?:\d+(?:\.\d+)*)?)?$/i.test(t.value));
        components.push(fallback && compatibleTargets.length === tf.length
          ? { name: "dotnet-sdk", status: "RESOLVED", version: fallback, decided_by: "default", declarations: sdk, reasons: [DOTNET_SDK_TFM_COMPATIBILITY_EVIDENCE] }
          : { name: "dotnet-sdk", status: "NEEDS_SPECIFICATION", version: null, decided_by: null, declarations: sdk,
            reasons: [`no exact global.json SDK pin and compatibility of the supported default with every declared target framework is not established (${DOTNET_SDK_TFM_COMPATIBILITY_EVIDENCE})`] });
      }
      // The project file outranks source signals: a project that declares itself a web project (Sdk.Web) is cross-platform, so a Windows API call in one file does not make it Windows.
      const isWebProject = of(u, "dotnet.project_sdk").some((x) => /\.Web$/i.test(x.value));
      const winSource = isWebProject ? undefined : of(u, "dotnet.windows_source")[0];
      if (of(u, "dotnet.windows_ui").length || tf.some((x) => /-windows\b/i.test(x.value)) || winSource) limitations.push("Windows-targeted .NET requires the Stage 15e Windows environment family");
      if (winSource) limitations.push(`Windows is used because ${winSource.path}:${winSource.line ?? 1} uses ${winSource.value}`);
      limitations.push("SDK selection was matched to declared target frameworks, but repository-wide SDK constraints, workloads, targeting-pack availability, and build configuration are not fully established");
    } else if (u.ecosystem === "cmake") {
      const standards = of(u, "cmake.cxx_standard", "cmake.cxx_standard_min");
      if (of(u, "cmake.language").some((x) => x.value === "CXX") || standards.length) components.push(choose("cxx-standard", standards,
        (x) => x.kind === "cmake.cxx_standard" && /^\d+$/.test(x.value) ? x.value : null,
        (x) => x.kind === "cmake.cxx_standard_min", ENV_DEFAULTS.cxx_standard));
      // A source file including windows.h proves that a platform API is used somewhere; it does not
      // prove that the whole CMake target is Windows-only (the include may be guarded or isolated).
      // Only explicit CMake target declarations force the Windows runner. Otherwise keep C++ portable
      // at resolution time and preserve the include as dependency evidence for later review.
      const windows = of(u, "cmake.system_name", "cmake.win32_executable").some((x) => /windows|WIN32/i.test(x.value));
      if (windows) limitations.push("Windows-targeted CMake requires the Stage 15e Windows environment family");
      // vcpkg/conan packages are fetched by a separate isolated step (native-fetch.ts); that step writes its own plain note.
    } else if (u.ecosystem === "make") {
      const standards = of(u, "make.cxx_standard");
      components.push(choose("cxx-standard", standards,
        (x) => /^\d+$/.test(x.value) ? x.value : null,
        () => false, ENV_DEFAULTS.cxx_standard));
      if (of(u, "make.target_os").some((x) => !x.conditional && !x.unresolved && x.value.toLowerCase() === "windows")) {
        limitations.push("Windows-targeted GNU Make requires a Windows Make execution recipe; Stage 15e does not currently provision one");
      }
    } else {
      const runtime = resolvePythonRuntime((p) => {
        if (!readBoundFile) return null;
        const path = u.dir ? `${u.dir}/${p}` : p;
        const text = readBoundFile(path);
        return text === null ? null : Buffer.from(text, "utf8");
      });
      const runtimeDecls: EnvDeclaration[] = runtime.declarations.map((x) => ({
        kind: x.kind === "requires-python" || x.kind === "poetry-python" ? "python.runtime_constraint" : "python.runtime_pin",
        path: u.dir && !x.path.startsWith(`${u.dir}/`) ? `${u.dir}/${x.path}` : x.path,
        line: null, value: x.value, conditional: false, unresolved: null, sha256: x.sha256,
      }));
      const requestedVersion = runtimeDecls.find((d) => d.kind === "python.runtime_pin")?.value ?? null;
      const requestedParts = requestedVersion?.match(/^\d+\.\d+(?:\.\d+)?$/);
      const selectedParts = runtime.python?.match(/^\d+\.\d+(?:\.\d+)?$/);
      const relationship: NonNullable<ResolvedComponent["execution_relationship"]> = runtime.python === null ? "UNRESOLVED"
        : requestedVersion === null ? "DEFAULT"
          : requestedVersion === runtime.python ? "EXACT"
            : requestedParts && selectedParts && requestedParts[0]!.split(".").slice(0, 2).join(".") === selectedParts[0]!.split(".").slice(0, 2).join(".") ? "SAME_LINE_PATCH_SELECTION" : "SUBSTITUTED";
      const verificationCompleteness: NonNullable<ResolvedComponent["verification_completeness"]> = runtime.python === null || relationship === "EXACT" || relationship === "DEFAULT" ? "NOT_PERFORMED" : "LIMITED";
      const relationshipReason = requestedVersion === null
        ? `No exact Python pin was supplied; CDAS selected ${runtime.python ?? "no runtime"}. Runtime execution verification has not yet occurred.`
        : `Python requested ${requestedVersion}; CDAS selected ${runtime.python ?? "no runtime"} (${relationship}). ${verificationCompleteness === "LIMITED" ? "Build/test results do not establish compatibility with the exact requested version." : "Runtime execution verification has not yet occurred."}`;
      const decidedBy = runtime.decided_by === "approval" ? "pin" : runtime.decided_by;
      const python: ResolvedComponent = { name: "python", status: runtime.status === "RESOLVED" ? "RESOLVED" : runtime.status, version: runtime.python,
        decided_by: decidedBy, declarations: runtimeDecls, reasons: [...runtime.reasons, relationshipReason], requested_version: requestedVersion, selected_version: runtime.python,
        execution_relationship: relationship, verification_completeness: verificationCompleteness };
      if (verificationCompleteness === "LIMITED") limitations.push(relationshipReason);
      components.push(python);
      const image = runtime.image ? pythonImageFor(runtime.image) : undefined;
      components.push(image
        ? { name: "python-implementation", status: "RESOLVED", version: "CPython", decided_by: decidedBy, declarations: runtimeDecls, reasons: [`approved runtime image ${image.image} provides CPython ${image.python}`] }
        : { name: "python-implementation", status: "NEEDS_SPECIFICATION", version: null, decided_by: null, declarations: runtimeDecls, reasons: ["approved Python runtime image identity is unavailable"] });
      const abi = image ? `cp${image.python.split(".").slice(0, 2).map((x, i) => i === 0 ? x : x.padStart(2, "0")).join("")}` : null;
      components.push(abi
        ? { name: "python-abi", status: "RESOLVED", version: abi, decided_by: decidedBy, declarations: runtimeDecls, reasons: [`CPython ABI ${abi} is derived from approved image ${image?.image ?? runtime.image}; Stage 15b must verify SOABI in-image`] }
        : { name: "python-abi", status: "NEEDS_SPECIFICATION", version: null, decided_by: null, declarations: runtimeDecls,
          reasons: ["the selected interpreter ABI must be measured from an approved image and bound to platform-specific package metadata"] });
    }
    const lockfiles = d
      .filter((x) => x.kind.endsWith("lockfile") && (u.ecosystem !== "node" || /(^|\/)(package-lock|npm-shrinkwrap)\.json$/.test(x.path)))
      .map((x) => x.path)
      .sort();
    const dependencyKinds = u.ecosystem === "node" ? ["node.dependencies"] : u.ecosystem === "dotnet" ? ["dotnet.package_reference"] : u.ecosystem === "make" ? ["make.pkg_config"] : ["python.dependencies", "cmake.find_package", "cmake.fetch_content", "cmake.package_manager"];
    const hasDeps = d.some((x) => dependencyKinds.includes(x.kind));
    // A workspace member has no lock of its own: the workspace root's lock already records it. Nothing is fetched or generated for it.
    // Native declarations establish requirements. Evidence of availability comes from provisioning or a verified worker.
    const workspaceLock = lockfiles.length === 0 && hasDeps ? workspaceRootLock(u, discovery.units, readBoundFile) : null;
    const dependencies = { status: (lockfiles.length || !hasDeps || workspaceLock !== null ? "EVIDENCE_AVAILABLE" : "DEDE_INTEGRITY_REQUIRED") as "EVIDENCE_AVAILABLE" | "DEDE_INTEGRITY_REQUIRED", lockfiles };
    if (u.ecosystem === "cmake") {
      components.push(
        { name: "cmake", status: "RESOLVED", version: ENV_DEFAULTS.cmake.version, decided_by: "default", declarations: of(u, "cmake.minimum_required"), reasons: [] },
        { name: "gcc", status: "RESOLVED", version: ENV_DEFAULTS.gcc.version, decided_by: "default", declarations: of(u, "cmake.cxx_compiler"), reasons: [] },
        { name: "clang", status: "RESOLVED", version: ENV_DEFAULTS.clang.version, decided_by: "default", declarations: [], reasons: [] },
      );
    } else if (u.ecosystem === "make") {
      components.push(
        { name: "cmake", status: "RESOLVED", version: ENV_DEFAULTS.cmake.version, decided_by: "default", declarations: [], reasons: [] },
        { name: "make", status: "RESOLVED", version: ENV_DEFAULTS.make.version, decided_by: "default", declarations: [], reasons: [] },
        { name: "gcc", status: "RESOLVED", version: ENV_DEFAULTS.gcc.version, decided_by: "default", declarations: of(u, "make.cxx_compiler"), reasons: [] },
        { name: "clang", status: "RESOLVED", version: ENV_DEFAULTS.clang.version, decided_by: "default", declarations: [], reasons: [] },
      );
    }
    const status: ResolutionStatus = limitations.some((x) => x.includes("Windows")) ? "UNSUPPORTED_PLATFORM" : components.some((x) => x.status !== "RESOLVED") ? "NEEDS_SPECIFICATION" : "RESOLVED";
    const rootNode = u.ecosystem === "node" && u.dir !== "" ? discovery.units.find((r) => r.ecosystem === "node" && r.dir === "") : undefined;
    const uPkgSha = d.find((x) => x.path === u.manifest)?.sha256;
    const rootPkgSha = rootNode?.declarations.find((x) => x.path === rootNode.manifest)?.sha256;
    const uLockSha = d.find((x) => x.kind === "node.lockfile")?.sha256;
    const rootLockSha = rootNode?.declarations.find((x) => x.kind === "node.lockfile")?.sha256;
    // A staged copy of the root, or a workspace member the root installs and runs: this unit has no build or test of its own.
    // A DEDE-associated workspace member shares the root install, but remains
    // its own project and may still declare build/test scripts. Only an exact
    // staged copy of the root manifest and lock omits project actions.
    const isStagedRootCopy = Boolean(rootNode && uPkgSha && uPkgSha === rootPkgSha && uLockSha && uLockSha === rootLockSha);
    const nodeTestDecl = u.ecosystem === "node" ? d.find((x) => x.kind === "node.script" && x.value.startsWith("test=")) : undefined;
    const nodeTestRaw = nodeTestDecl ? nodeTestDecl.value.slice(5) : undefined;
    const nodeTestIsPlaceholder = nodeTestRaw !== undefined && isPlaceholderTestScript(nodeTestRaw);
    if (!isStagedRootCopy && nodeTestIsPlaceholder) {
      limitations.push(`placeholder scripts.test in ${u.manifest} (${JSON.stringify(nodeTestRaw)}): do not treat as a test pass; inspect the project, identify existing test frameworks and testable behavior, and create or run an appropriate test harness`);
    }
    const makeTestTarget = u.ecosystem === "make" ? (d.find((x) => x.kind === "make.test" && x.value === "test")?.value ?? d.find((x) => x.kind === "make.test" && x.value === "check")?.value) : undefined;
    const build = isStagedRootCopy ? [] : u.ecosystem === "cmake" ? ["cmake -S . -B build", "cmake --build build"] : u.ecosystem === "make" ? ["make"] : u.ecosystem === "dotnet" ? ["dotnet build --no-restore"] : u.ecosystem === "node" ? (d.find((x) => x.kind === "node.script" && x.value.startsWith("build=")) ? ["npm run build"] : []) : [];
    const test = isStagedRootCopy ? [] : u.ecosystem === "cmake" && d.some((x) => x.kind === "cmake.test") ? ["ctest --test-dir build --output-on-failure"] : u.ecosystem === "make" && makeTestTarget ? [`make ${makeTestTarget}`] : u.ecosystem === "dotnet" && d.some((x) => x.kind === "dotnet.test_project") ? ["dotnet test --no-build --no-restore"] : u.ecosystem === "node" && nodeTestDecl && !nodeTestIsPlaceholder ? ["npm test"] : [];
    return { id: u.id, ecosystem: u.ecosystem, status, components, dependencies, commands: { build, test }, limitations };
  });
  // A Windows-targeted project is a Windows project. Loose helper scripts beside it (for example a model export script) are tooling, not a
  // second project, so the script unit CDAS invented for them is dropped: it must not add a Linux part or a "switch to Linux" question.
  // The scripts stay bound and are still reviewed as source. (Windows-targeted means the same as windowsUnits() in the MCP package.)
  const windowsTargeted = units.some((u) => u.status === "UNSUPPORTED_PLATFORM" && u.limitations.some((l) => l.includes("Windows")));
  const kept = windowsTargeted ? units.filter((u) => !u.id.endsWith(":(inferred)")) : units;
  return { schema: ENV_RESOLUTION_SCHEMA, discovery_schema: discovery.schema, policy: { schema: ENV_DEFAULTS.schema, version: ENV_DEFAULTS.policy_version }, units: kept, problems: discovery.problems };
}
