import { systemClock } from "@cdas/core";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { dockerCheckedRunAsync } from "./docker-run.js";
import { ToolchainManager, baselineToolchainInventory, type ToolchainAdapter, type ToolchainVersion } from "./toolchain-manager.js";
import { compareToolVersions } from "./scanner-upgrade-engine.js";
import { verifyAdvisoriesAndToolchain, type AdvisoryVerifierOptions } from "./advisory-verifier.js";
import { OFFICIAL_SCANNER_MANIFESTS } from "./scanner-provisioning.js";

type Command = (args: readonly string[]) => Promise<{ stdout: string; stderr: string }>;
const digest = /^sha256:[a-f0-9]{64}$/;

/** Existing catalog images, discovered from their actual upstream registries, installed side by side. */
export function dockerToolchainAdapters(cacheRoot: string, command: Command = dockerCheckedRunAsync, advisoryOptions: Partial<AdvisoryVerifierOptions> = {}): ToolchainAdapter[] {
  const now = () => (advisoryOptions.clock ?? systemClock).nowIso();
  const baselines = baselineToolchainInventory().filter((b) => b.image && b.approval === "APPROVED");
  return baselines.map((baseline): ToolchainAdapter => {
    // Preserve OS release suffixes (ltsc2019 and ltsc2022 cannot share image candidates).
    const family = (id: string) => id.replace(/\d+(?:\.\d+)+/, "#");
    const candidates = baselines.filter((b) => family(b.id) === family(baseline.id) && b.platform === baseline.platform);
    const tools: ToolchainVersion[] = [...new Map(candidates.map((b) => [b.version, { id: baseline.id, version: b.version, source: b.image!, platform: b.platform, identity: b.image!.split("@")[1] ?? "" }])).values()];
    const inspect = async (tool: ToolchainVersion) => {
      const { stdout } = await command(["image", "inspect", tool.source, "--format", "{{json .}}"]);
      const image = JSON.parse(stdout);
      if (!digest.test(image.Id) || `${image.Os}/${image.Architecture}` !== tool.platform.replace("/x64", "/amd64")) throw new Error("toolchain image identity/platform mismatch");
      if (!Array.isArray(image.RepoDigests) || !image.RepoDigests.some((r: string) => r.endsWith(`@${tool.identity}`))) throw new Error("toolchain image does not have the requested registry digest");
      return image.Id as string;
    };
    const available = async () => {
      const result: ToolchainVersion[] = [];
      // A failed registry request is an error, never an empty successful update check.
      for (const tool of tools) {
        const { stdout } = await command(["manifest", "inspect", tool.source]);
        const manifest = JSON.parse(stdout);
        if (!manifest.schemaVersion) throw new Error("upstream returned an invalid image manifest");
        result.push({ ...tool });
      }
      return result;
    };
    const adapter: ToolchainAdapter = {
      id: baseline.id,
      discoverInstalled: async () => {
        const result: ToolchainVersion[] = [];
        // Distinguish an unavailable daemon from an image absent locally.
        await command(["info", "--format", "{{.OSType}}"]);
        for (const tool of tools) {
          try { await inspect(tool); result.push({ ...tool }); } catch { /* Missing or mismatched images are not installed verified versions. */ }
        }
        return result;
      },
      discoverAvailable: available,
      install: async (version) => {
        const tool = tools.find((t) => t.version === version);
        if (!tool) throw Object.assign(new Error(`exact version '${version}' is unavailable from supported CDAS image profiles`), { code: "TOOLCHAIN_VERSION_UNAVAILABLE" });
        await command(["pull", "--platform", tool.platform, tool.source]);
        await inspect(tool);
        return { ...tool, installedAt: now() };
      },
      verify: async (tool) => {
        const id = await inspect(tool);
        const scanner = Object.values(OFFICIAL_SCANNER_MANIFESTS).find((s) => s.toolId === baseline.id);
        const executable = baseline.name === "Node.js" ? "node" : baseline.name.startsWith("Python") ? "python3" : baseline.name === "GCC" ? "gcc" : baseline.name === ".NET SDK" ? "dotnet" : scanner?.binary.versionArgv[0] ?? (baseline.id === "companion-nuclei" ? "nuclei" : baseline.id === "companion-zap" ? "/zap/zap.sh" : null);
        if (!executable) return { identityVerified: true, functional: "NOT_CHECKED", checkedAt: now(), details: "Image identity verified; this profile has no runtime probe" };
        const name = `cdas-toolchain-${process.pid}-${randomUUID()}`;
        try {
          const versionArgs = scanner?.binary.versionArgv.slice(1) ?? (baseline.kind === "companion" ? ["-version"] : ["--version"]);
          const { stdout, stderr } = await command(["run", "--rm", "--name", name, "--label", "cdas.run=toolchain-verification", "--label", `cdas.owner_pid=${process.pid}`, "--network", "none", "--memory", "512m", "--cpus", "1", ...(tool.platform.startsWith("windows") ? ["--isolation", "hyperv", "--user", "ContainerUser"] : ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m"]), "--entrypoint", executable, id, ...versionArgs]);
          const versions: string[] = `${stdout}\n${stderr}`.match(/\d+\.\d+\.\d+/g) ?? [];
          return { identityVerified: true, functional: versions.includes(tool.version.replace(/^v/, "")) ? "PASS" : "FAIL", checkedAt: now(), details: `Runtime probe for ${executable}; image ${id}` };
        } finally {
          await command(["rm", "-f", name]).catch(() => undefined);
          const remaining = await command(["ps", "-aq", "--filter", `name=^/${name}$`]);
          if (remaining.stdout.trim()) throw new Error("CLEANUP_UNVERIFIED: toolchain verification container remains");
        }
      },
      checkUpdates: async (tool) => {
        const newer = (await available()).filter((t) => compareToolVersions(t.version, tool.version) > 0).sort((a, b) => compareToolVersions(b.version, a.version));
        return { status: newer.length ? "UPDATE_AVAILABLE" : "CURRENT", available: newer, checkedAt: now() };
      },
      checkVulnerabilities: async (tool) => {
        const scanner = Object.values(OFFICIAL_SCANNER_MANIFESTS).find((s) => s.toolId === baseline.id);
        const cpe: Record<string, string> = { "Node.js": "cpe:2.3:a:nodejs:node.js", Python: "cpe:2.3:a:python:python", GCC: "cpe:2.3:a:gnu:gcc" };
        const report = await verifyAdvisoriesAndToolchain([{ id: baseline.id, version: tool.version.replace(/^v/, ""), ...(scanner ? scanner.advisoryIdentity : cpe[baseline.name] ? { nvd: { cpe: cpe[baseline.name]! } } : {}) }], { cacheRoot: join(cacheRoot, "toolchains"), ...advisoryOptions });
        return { status: report.findings.length ? "FINDINGS" : report.summary === "VERIFIED" ? "NO_KNOWN_FINDINGS" : "INCOMPLETE", checkedAt: report.checkedAt, findings: report.findings, reason: report.reasons.join("; ") || "Product coverage is reported by the existing OSV/NVD verifier" };
      },
    };
    return adapter;
  });
}

export function createToolchainManager(cacheRoot: string): ToolchainManager {
  return new ToolchainManager({ statePath: join(cacheRoot, "toolchains", "state.json"), adapters: dockerToolchainAdapters(cacheRoot) });
}
