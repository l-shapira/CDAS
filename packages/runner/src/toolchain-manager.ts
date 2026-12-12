import { COMPANION_IMAGES } from "./companion.js";
import { CPP_IMAGES } from "./cpp-images.js";
import { DOTNET_SDK_IMAGES, DOTNET_WINDOWS_2019_SDK_IMAGES, DOTNET_WINDOWS_SDK_IMAGES } from "./dotnet-images.js";
import { ENV_DEFAULTS } from "./env-defaults.js";
import { NODE_IMAGES } from "./node-images.js";
import { CDAS_UNIFIED_SCANNER_IMAGE, OFFICIAL_SCANNER_MANIFESTS } from "./scanner-provisioning.js";
import { PYTHON_IMAGES } from "./python-images.js";
import { existsSync, lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { randomUUID } from "node:crypto";
import { defaultLogger, guardedRename, noopLogger, type Logger, logSwallowed, systemClockNowMs } from "@cdas/core";

export type ToolchainKind = "language-runtime" | "compiler" | "scanner" | "companion";
export type ToolchainPlatform = "linux/amd64" | "windows/amd64" | "linux/x64" | "platform-independent";

/** A read-only view of a version already pinned by a CDAS source catalog. */
export interface ToolchainBaseline {
  id: string;
  name: string;
  kind: ToolchainKind;
  version: string;
  platform: ToolchainPlatform;
  sourceCatalog: string;
  image: string | null;
  artifactSha256?: string;
  approval: "APPROVED" | "BLOCKED_CATALOG_UNVERIFIED" | "NOT_APPLICABLE";
}

export interface ToolchainVersion {
  id: string;
  version: string;
  source: string;
  platform: string;
  identity: string;
  installedAt?: string;
}

export interface ToolchainVerification {
  identityVerified: boolean;
  functional: "PASS" | "FAIL" | "NOT_CHECKED";
  checkedAt: string;
  details?: string;
}

export interface ToolchainUpdateCheck {
  status: "CURRENT" | "UPDATE_AVAILABLE" | "UNKNOWN";
  available: ToolchainVersion[];
  checkedAt: string;
  reason?: string;
}

export interface ToolchainAdapter {
  readonly id: string;
  discoverInstalled(): Promise<ToolchainVersion[]>;
  discoverAvailable(): Promise<ToolchainVersion[]>;
  /** Install alongside existing versions; never remove or replace another installed version. */
  install(version: string): Promise<ToolchainVersion>;
  verify(tool: ToolchainVersion): Promise<ToolchainVerification>;
  checkUpdates(tool: ToolchainVersion): Promise<ToolchainUpdateCheck>;
  checkVulnerabilities?(tool: ToolchainVersion): Promise<{ status: "FINDINGS" | "NO_KNOWN_FINDINGS" | "INCOMPLETE"; checkedAt: string; findings: unknown[]; reason?: string }>;
}

export interface ToolchainState {
  schema: "cdas.toolchain_state.v1";
  selected: Record<string, { version: string; previousWorkingVersion?: string }>;
}

export interface ToolchainManagerOptions {
  statePath: string;
  adapters: readonly ToolchainAdapter[];
  logger?: Logger;
}

export interface ToolchainInventoryRecord {
  component_id: string;
  baseline: string | null;
  installed: ToolchainVersion[];
  selected: ToolchainVersion | null;
  available: ToolchainVersion[];
  verification: ToolchainVerification | null;
  vulnerability: { status: "FINDINGS" | "NO_KNOWN_FINDINGS" | "INCOMPLETE"; checkedAt: string; findings: unknown[]; reason?: string } | null;
  update: ToolchainUpdateCheck | null;
  error: string | null;
}

export interface ToolchainResolution {
  component_id: string;
  requested_version: string | null;
  version: ToolchainVersion;
  relationship: "EXACT_REQUEST" | "USER_SELECTED" | "BASELINE";
  verification: ToolchainVerification;
}

export type ToolchainManagerResult<T> =
  | { ok: true; value: T; error: null }
  | { ok: false; value: null; error: { code: string; message: string } };

const STATE_SCHEMA = "cdas.toolchain_state.v1" as const;
const validVersion = (value: unknown): value is ToolchainVersion => !!value && typeof value === "object" &&
  typeof (value as ToolchainVersion).id === "string" && typeof (value as ToolchainVersion).version === "string" &&
  typeof (value as ToolchainVersion).source === "string" && typeof (value as ToolchainVersion).platform === "string" &&
  typeof (value as ToolchainVersion).identity === "string";
const validVerification = (value: unknown): value is ToolchainVerification => !!value && typeof value === "object" &&
  typeof (value as ToolchainVerification).identityVerified === "boolean" && ["PASS", "FAIL", "NOT_CHECKED"].includes((value as ToolchainVerification).functional) &&
  typeof (value as ToolchainVerification).checkedAt === "string";
const validUpdate = (value: unknown, componentId: string): value is ToolchainUpdateCheck => !!value && typeof value === "object" &&
  ["CURRENT", "UPDATE_AVAILABLE", "UNKNOWN"].includes((value as ToolchainUpdateCheck).status) &&
  Array.isArray((value as ToolchainUpdateCheck).available) && (value as ToolchainUpdateCheck).available.every((tool) => validVersion(tool) && tool.id === componentId) &&
  typeof (value as ToolchainUpdateCheck).checkedAt === "string";

function readState(path: string): ToolchainState {
  if (!existsSync(path)) return { schema: STATE_SCHEMA, selected: {} };
  const st = lstatSync(path);
  if (!st.isFile() || st.isSymbolicLink() || st.size > 1024 * 1024) throw new Error("toolchain state file is not a bounded regular file");
  const value: unknown = JSON.parse(readFileSync(path, "utf8"));
  if (!value || typeof value !== "object" || (value as ToolchainState).schema !== STATE_SCHEMA || !(value as ToolchainState).selected || typeof (value as ToolchainState).selected !== "object" || Array.isArray((value as ToolchainState).selected)) throw new Error("toolchain state schema is invalid");
  for (const [id, selection] of Object.entries((value as ToolchainState).selected)) {
    if (!id || !selection || typeof selection.version !== "string" || (selection.previousWorkingVersion !== undefined && typeof selection.previousWorkingVersion !== "string")) throw new Error("toolchain state selection is invalid");
  }
  return value as ToolchainState;
}

function writeState(path: string, state: ToolchainState): void {
  const parent = dirname(path);
  mkdirSync(parent, { recursive: true });
  const parentStat = lstatSync(parent);
  if (!parentStat.isDirectory() || parentStat.isSymbolicLink()) throw new Error("toolchain state parent must be a real directory");
  const temp = join(parent, `.toolchain-state-${randomUUID()}.tmp`);
  try {
    writeFileSync(temp, `${JSON.stringify(state, null, 2)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    guardedRename("toolchain_manager.state_publish", temp, path);
  } catch (error) {
    try { rmSync(temp, { force: true }); } catch (cleanupError) { logSwallowed("toolchain_manager.state_temp_cleanup_failed", cleanupError, { path: temp }, "ERROR"); }
    throw error;
  }
}

/** Adapter-based service for inventory, version selection, installation, update checks, verification, and revert. */
export class ToolchainManager {
  private readonly adapters: Map<string, ToolchainAdapter>;
  private readonly logger: Logger;

  constructor(private readonly options: ToolchainManagerOptions) {
    if (!isAbsolute(options.statePath) || options.statePath.includes("\0")) throw new TypeError("toolchain statePath must be absolute");
    if (!Array.isArray(options.adapters) || options.adapters.some((adapter) => !adapter || typeof adapter.id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(adapter.id))) throw new TypeError("toolchain adapters must have valid stable IDs");
    this.adapters = new Map(options.adapters.map((adapter) => [adapter.id, adapter]));
    if (this.adapters.size !== options.adapters.length) throw new TypeError("toolchain adapter IDs must be unique");
    this.logger = options.logger ?? defaultLogger ?? noopLogger;
  }

  private event(name: string, fields: Record<string, unknown>, level: "DEBUG" | "INFO" | "WARN" | "ERROR" = "DEBUG"): void {
    try { this.logger.event(name, fields, level); } catch { /* Diagnostics must not change toolchain operation results. */ }
  }
  private adapter(id: string): ToolchainAdapter {
    const adapter = this.adapters.get(id);
    if (!adapter) throw Object.assign(new Error(`no toolchain adapter is registered for '${id}'`), { code: "TOOLCHAIN_ADAPTER_UNAVAILABLE" });
    return adapter;
  }
  private async call<T>(operation: string, componentId: string, action: () => Promise<T>): Promise<T> {
    const started = systemClockNowMs();
    this.event("toolchain.adapter.call.started", { operation, component_id: componentId });
    try {
      const result = await action();
      this.event("toolchain.adapter.call.completed", { operation, component_id: componentId, elapsed_ms: systemClockNowMs() - started });
      return result;
    } catch (error) {
      this.event("toolchain.adapter.call.failed", { operation, component_id: componentId, elapsed_ms: systemClockNowMs() - started, error_name: error instanceof Error ? error.name : "AdapterError" }, "ERROR");
      throw error;
    }
  }
  private state(): ToolchainState { return readState(this.options.statePath); }
  /** Snapshot once per review, before asynchronous discovery or installation. */
  selections(): Readonly<Record<string, string>> {
    return Object.fromEntries(Object.entries(this.state().selected).map(([id, s]) => [id, s.version]));
  }

  async ensure(componentId: string, version: string, allowInstall: boolean): Promise<ToolchainManagerResult<ToolchainResolution>> {
    const resolved = await this.resolve(componentId, version);
    if (resolved.ok || resolved.error.code !== "TOOLCHAIN_VERSION_NOT_INSTALLED" || !allowInstall) return resolved;
    const installed = await this.install(componentId, version);
    if (!installed.ok) return installed;
    return this.resolve(componentId, version);
  }

  async update(componentId: string, automatic: boolean): Promise<ToolchainManagerResult<ToolchainUpdateCheck[]>> {
    const checked = await this.checkUpdates(componentId);
    if (!checked.ok || !automatic) return checked;
    const candidate = checked.value[0]?.available[0];
    if (!candidate) return checked;
    const installed = await this.install(componentId, candidate.version);
    if (!installed.ok) return installed;
    const selected = await this.select(componentId, candidate.version);
    if (!selected.ok) return selected;
    return checked;
  }
  private error<T>(code: string, error: unknown, operation: string, componentId: string): ToolchainManagerResult<T> {
    const message = error instanceof Error ? error.message : String(error);
    this.event("toolchain.operation.failed", { operation, component_id: componentId, code, error_name: error instanceof Error ? error.name : "OperationError" }, "ERROR");
    return { ok: false, value: null, error: { code, message } };
  }

  async inventory(options: { checkUpdates?: boolean; checkVulnerabilities?: boolean } = {}): Promise<ToolchainManagerResult<ToolchainInventoryRecord[]>> {
    const started = systemClockNowMs();
    this.event("toolchain.inventory.started", { adapter_count: this.adapters.size, check_updates: options.checkUpdates === true, check_vulnerabilities: options.checkVulnerabilities === true });
    try {
      const state = this.state();
      const records: ToolchainInventoryRecord[] = [];
      for (const [componentId, adapter] of this.adapters) {
        const stepStarted = systemClockNowMs();
        this.event("toolchain.inventory.component.started", { component_id: componentId });
        try {
          const [installed, available] = await Promise.all([
            this.call("discover_installed", componentId, () => adapter.discoverInstalled()),
            this.call("discover_available", componentId, () => adapter.discoverAvailable()),
          ]);
          if (installed.some((tool) => !validVersion(tool) || tool.id !== componentId) || available.some((tool) => !validVersion(tool) || tool.id !== componentId)) throw new Error("adapter returned malformed or foreign toolchain version data");
          const baselineVersion = baseline.find((item) => item.id === componentId)?.version ?? null;
          const selectedVersion = state.selected[componentId]?.version ?? baselineVersion;
          const selected = selectedVersion ? installed.find((tool) => tool.version === selectedVersion) ?? null : null;
          let verification: ToolchainVerification | null = null;
          let vulnerability: ToolchainInventoryRecord["vulnerability"] = null;
          let update: ToolchainUpdateCheck | null = null;
          if (selected && options.checkVulnerabilities && adapter.checkVulnerabilities) {
            const result = await this.call("check_vulnerabilities", componentId, () => adapter.checkVulnerabilities!(selected));
            if (!result || !["FINDINGS", "NO_KNOWN_FINDINGS", "INCOMPLETE"].includes(result.status) || !Array.isArray(result.findings) || typeof result.checkedAt !== "string") throw new Error("adapter returned malformed vulnerability status");
            vulnerability = result;
          }
          if (selected && options.checkUpdates) {
            const result = await this.call("check_updates", componentId, () => adapter.checkUpdates(selected));
            if (!validUpdate(result, componentId)) throw new Error("adapter returned malformed update status");
            update = result;
          }
          verification = selected ? await this.call("verify", componentId, () => adapter.verify(selected)) : null;
          if (verification && !validVerification(verification)) throw new Error("adapter returned malformed verification status");
          records.push({ component_id: componentId, baseline: baselineVersion, installed, selected, available, verification, vulnerability, update, error: selected ? null : "selected version is not installed" });
          this.event("toolchain.inventory.component.completed", { component_id: componentId, installed_count: installed.length, available_count: available.length, selected_version: selected?.version ?? null, verification: verification?.functional ?? "NOT_CHECKED", vulnerability_status: vulnerability?.status ?? "NOT_CHECKED", update_status: update?.status ?? "NOT_CHECKED", elapsed_ms: systemClockNowMs() - stepStarted });
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          records.push({ component_id: componentId, baseline: baseline.find((item) => item.id === componentId)?.version ?? null, installed: [], selected: null, available: [], verification: null, vulnerability: null, update: null, error: message });
          this.event("toolchain.inventory.component.failed", { component_id: componentId, elapsed_ms: systemClockNowMs() - stepStarted, error_name: error instanceof Error ? error.name : "AdapterError" }, "ERROR");
        }
      }
      this.event("toolchain.inventory.completed", { record_count: records.length, elapsed_ms: systemClockNowMs() - started });
      return { ok: true, value: records, error: null };
    } catch (error) { return this.error("TOOLCHAIN_INVENTORY_FAILED", error, "inventory", "*"); }
  }

  async checkUpdates(componentId: string): Promise<ToolchainManagerResult<ToolchainUpdateCheck[]>> {
    const started = systemClockNowMs();
    this.event("toolchain.update_check.started", { component_id: componentId });
    try {
      const adapter = this.adapter(componentId);
      const installed = await this.call("discover_installed", componentId, () => adapter.discoverInstalled());
      const state = this.state();
      const selectedVersion = state.selected[componentId]?.version ?? baseline.find((item) => item.id === componentId)?.version;
      const selected = installed.find((tool) => tool.version === selectedVersion);
      if (!selected) return this.error("TOOLCHAIN_SELECTED_NOT_INSTALLED", new Error("selected version is not installed"), "check_updates", componentId);
      const update = await this.call("check_updates", componentId, () => adapter.checkUpdates(selected));
      if (!validUpdate(update, componentId)) throw Object.assign(new Error("adapter returned malformed update status"), { code: "TOOLCHAIN_UPDATE_RESULT_INVALID" });
      this.event("toolchain.update_check.completed", { component_id: componentId, selected_version: selected.version, status: update.status, available_count: update.available.length, elapsed_ms: systemClockNowMs() - started });
      return { ok: true, value: [update], error: null };
    } catch (error) { return this.error((error as { code?: string })?.code ?? "TOOLCHAIN_UPDATE_CHECK_FAILED", error, "check_updates", componentId); }
  }

  /** Resolve and verify one immutable tool identity for an operation; callers retain this value for the operation's lifetime. */
  async resolve(componentId: string, requestedVersion?: string): Promise<ToolchainManagerResult<ToolchainResolution>> {
    const started = systemClockNowMs();
    this.event("toolchain.resolve.started", { component_id: componentId, requested_version: requestedVersion ?? null });
    try {
      const adapter = this.adapter(componentId);
      const [installed, state] = await Promise.all([this.call("discover_installed", componentId, () => adapter.discoverInstalled()), Promise.resolve(this.state())]);
      const selectedVersion = requestedVersion ?? state.selected[componentId]?.version ?? baseline.find((item) => item.id === componentId)?.version;
      if (!selectedVersion) throw Object.assign(new Error("no version was requested, selected, or defined as an installed baseline"), { code: "TOOLCHAIN_VERSION_UNRESOLVED" });
      const version = installed.find((tool) => tool.version === selectedVersion);
      if (!version) throw Object.assign(new Error(`selected version '${selectedVersion}' is not installed`), { code: "TOOLCHAIN_VERSION_NOT_INSTALLED" });
      const verification = await this.call("verify", componentId, () => adapter.verify(version));
      if (!validVerification(verification)) throw Object.assign(new Error("adapter returned malformed verification status"), { code: "TOOLCHAIN_VERIFICATION_RESULT_INVALID" });
      if (!verification.identityVerified || verification.functional !== "PASS") throw Object.assign(new Error(`selected version '${selectedVersion}' failed verification`), { code: "TOOLCHAIN_RESOLUTION_VERIFICATION_FAILED" });
      const relationship = requestedVersion ? "EXACT_REQUEST" : state.selected[componentId] ? "USER_SELECTED" : "BASELINE";
      const result: ToolchainResolution = { component_id: componentId, requested_version: requestedVersion ?? null, version, relationship, verification };
      this.event("toolchain.resolve.completed", { component_id: componentId, requested_version: requestedVersion ?? null, selected_version: version.version, identity_present: version.identity.length > 0, relationship, elapsed_ms: systemClockNowMs() - started });
      return { ok: true, value: result, error: null };
    } catch (error) { return this.error((error as { code?: string })?.code ?? "TOOLCHAIN_RESOLUTION_FAILED", error, "resolve", componentId); }
  }

  async install(componentId: string, version: string): Promise<ToolchainManagerResult<{ installed: ToolchainVersion; verification: ToolchainVerification }>> {
    const started = systemClockNowMs();
    this.event("toolchain.install.started", { component_id: componentId, requested_version: version });
    try {
      if (!version.trim()) throw Object.assign(new Error("version must be nonempty"), { code: "TOOLCHAIN_VERSION_INVALID" });
      const adapter = this.adapter(componentId);
      const installed = await this.call("install", componentId, () => adapter.install(version));
      if (!validVersion(installed) || installed.id !== componentId || installed.version !== version) throw Object.assign(new Error("adapter did not install the exact requested version"), { code: "TOOLCHAIN_INSTALL_IDENTITY_MISMATCH" });
      const verification = await this.call("verify", componentId, () => adapter.verify(installed));
      if (!validVerification(verification)) throw Object.assign(new Error("adapter returned malformed verification status"), { code: "TOOLCHAIN_VERIFICATION_RESULT_INVALID" });
      if (!verification.identityVerified || verification.functional !== "PASS") throw Object.assign(new Error(`installed version failed verification (${verification.functional}; identity=${verification.identityVerified})`), { code: "TOOLCHAIN_INSTALL_VERIFICATION_FAILED" });
      // Installation is separate from selection. Existing selected/working versions are left untouched.
      this.event("toolchain.install.completed", { component_id: componentId, installed_version: installed.version, identity_verified: verification.identityVerified, functional: verification.functional, elapsed_ms: systemClockNowMs() - started });
      return { ok: true, value: { installed, verification }, error: null };
    } catch (error) { return this.error((error as { code?: string })?.code ?? "TOOLCHAIN_INSTALL_FAILED", error, "install", componentId); }
  }

  async select(componentId: string, version: string): Promise<ToolchainManagerResult<{ selected: ToolchainVersion; previous_version: string | null; verification: ToolchainVerification }>> {
    const started = systemClockNowMs();
    this.event("toolchain.version_select.started", { component_id: componentId, requested_version: version });
    try {
      const adapter = this.adapter(componentId);
      const [installed, state] = await Promise.all([this.call("discover_installed", componentId, () => adapter.discoverInstalled()), Promise.resolve(this.state())]);
      const selected = installed.find((tool) => tool.version === version);
      if (!selected) throw Object.assign(new Error(`version '${version}' is not installed; install it explicitly first`), { code: "TOOLCHAIN_VERSION_NOT_INSTALLED" });
      const verification = await this.call("verify", componentId, () => adapter.verify(selected));
      if (!validVerification(verification)) throw Object.assign(new Error("adapter returned malformed verification status"), { code: "TOOLCHAIN_VERIFICATION_RESULT_INVALID" });
      if (!verification.identityVerified || verification.functional !== "PASS") throw Object.assign(new Error(`version '${version}' failed verification`), { code: "TOOLCHAIN_SELECTION_VERIFICATION_FAILED" });
      const currentVersion = state.selected[componentId]?.version ?? baseline.find((item) => item.id === componentId)?.version ?? null;
      state.selected[componentId] = { version, ...(currentVersion && currentVersion !== version ? { previousWorkingVersion: currentVersion } : state.selected[componentId]?.previousWorkingVersion ? { previousWorkingVersion: state.selected[componentId]!.previousWorkingVersion } : {}) };
      writeState(this.options.statePath, state);
      this.event("toolchain.version_select.completed", { component_id: componentId, selected_version: version, previous_version: currentVersion, identity_verified: verification.identityVerified, functional: verification.functional, elapsed_ms: systemClockNowMs() - started });
      return { ok: true, value: { selected, previous_version: currentVersion, verification }, error: null };
    } catch (error) { return this.error((error as { code?: string })?.code ?? "TOOLCHAIN_SELECT_FAILED", error, "select", componentId); }
  }

  async revert(componentId: string): Promise<ToolchainManagerResult<{ selected: ToolchainVersion; reverted_from: string; verification: ToolchainVerification }>> {
    const started = systemClockNowMs();
    this.event("toolchain.revert.started", { component_id: componentId });
    try {
      const adapter = this.adapter(componentId);
      const state = this.state();
      const selectedState = state.selected[componentId];
      if (!selectedState?.previousWorkingVersion) throw Object.assign(new Error("no previous working version is recorded"), { code: "TOOLCHAIN_REVERT_UNAVAILABLE" });
      const installed = await this.call("discover_installed", componentId, () => adapter.discoverInstalled());
      const selected = installed.find((tool) => tool.version === selectedState.previousWorkingVersion);
      if (!selected) throw Object.assign(new Error("previous working version is no longer installed"), { code: "TOOLCHAIN_REVERT_VERSION_MISSING" });
      const verification = await this.call("verify", componentId, () => adapter.verify(selected));
      if (!validVerification(verification)) throw Object.assign(new Error("adapter returned malformed verification status"), { code: "TOOLCHAIN_VERIFICATION_RESULT_INVALID" });
      if (!verification.identityVerified || verification.functional !== "PASS") throw Object.assign(new Error("previous working version failed verification"), { code: "TOOLCHAIN_REVERT_VERIFICATION_FAILED" });
      const revertedFrom = selectedState.version;
      state.selected[componentId] = { version: selected.version, previousWorkingVersion: revertedFrom };
      writeState(this.options.statePath, state);
      this.event("toolchain.revert.completed", { component_id: componentId, selected_version: selected.version, reverted_from: revertedFrom, elapsed_ms: systemClockNowMs() - started });
      return { ok: true, value: { selected, reverted_from: revertedFrom, verification }, error: null };
    } catch (error) { return this.error((error as { code?: string })?.code ?? "TOOLCHAIN_REVERT_FAILED", error, "revert", componentId); }
  }
}

const baseline: ToolchainBaseline[] = [
  ...PYTHON_IMAGES.flatMap((p) => [
    { id: `python-${p.minor}-runtime`, name: "Python", kind: "language-runtime" as const, version: p.python, platform: "linux/amd64" as const, sourceCatalog: "python-images.ts", image: p.image, approval: "APPROVED" as const },
    { id: `python-${p.minor}-builder`, name: "Python build toolchain", kind: "compiler" as const, version: p.python, platform: "linux/amd64" as const, sourceCatalog: "python-images.ts", image: p.builder, approval: "APPROVED" as const },
  ]),
  ...NODE_IMAGES.map((n) => ({ id: `node-${n.version}`, name: "Node.js", kind: "language-runtime" as const, version: n.version, platform: "linux/amd64" as const, sourceCatalog: "node-images.ts", image: n.image, artifactSha256: n.artifact.digest, approval: "APPROVED" as const })),
  ...CPP_IMAGES.map((c) => ({ id: `gcc-${c.gcc}`, name: "GCC", kind: "compiler" as const, version: c.gcc, platform: "linux/amd64" as const, sourceCatalog: "cpp-images.ts", image: c.image, approval: "APPROVED" as const })),
  { id: ENV_DEFAULTS.clang.id, name: "Clang/LLVM", kind: "compiler" as const, version: ENV_DEFAULTS.clang.version, platform: "linux/x64" as const, sourceCatalog: "env-defaults.ts", image: null, artifactSha256: ENV_DEFAULTS.clang.digest, approval: "APPROVED" as const },
  ...Object.entries(DOTNET_SDK_IMAGES).map(([version, d]) => ({ id: `dotnet-sdk-${version}-linux`, name: ".NET SDK", kind: "language-runtime" as const, version: d.sdk, platform: "linux/amd64" as const, sourceCatalog: "dotnet-images.ts", image: d.reference, approval: "APPROVED" as const })),
  ...Object.entries(DOTNET_WINDOWS_2019_SDK_IMAGES).map(([version, d]) => ({ id: `dotnet-sdk-${version}-windows-ltsc2019`, name: ".NET SDK", kind: "language-runtime" as const, version: d.sdk, platform: "windows/amd64" as const, sourceCatalog: "dotnet-images.ts", image: d.reference, approval: "APPROVED" as const })),
  ...Object.entries(DOTNET_WINDOWS_SDK_IMAGES).map(([version, d]) => ({ id: `dotnet-sdk-${version}-windows-ltsc2022`, name: ".NET SDK", kind: "language-runtime" as const, version: d.sdk, platform: "windows/amd64" as const, sourceCatalog: "dotnet-images.ts", image: d.reference, approval: "APPROVED" as const })),
  ...Object.values(OFFICIAL_SCANNER_MANIFESTS).map((s) => ({ id: s.toolId, name: s.name, kind: "scanner" as const, version: s.pinnedVersion, platform: "linux/amd64" as const, sourceCatalog: "scanner-provisioning.ts", image: s.imageDigest ?? CDAS_UNIFIED_SCANNER_IMAGE, artifactSha256: s.binary.sha256, approval: s.imageDigestStatus === "VERIFIED" ? "APPROVED" as const : "BLOCKED_CATALOG_UNVERIFIED" as const })),
  ...Object.entries(COMPANION_IMAGES).map(([id, c]) => ({ id: `companion-${id}`, name: c.name, kind: "companion" as const, version: c.version, platform: "linux/amd64" as const, sourceCatalog: "companion.ts", image: c.image, approval: "APPROVED" as const })),
];

/**
 * Returns the baseline pins directly from their owning catalogs. This is intentionally read-only: local installation,
 * project selection, upstream availability, vulnerability status, and update/rollback actions are not inferred here.
 */
export function baselineToolchainInventory(): readonly ToolchainBaseline[] {
  return baseline.map((item) => ({ ...item }));
}
