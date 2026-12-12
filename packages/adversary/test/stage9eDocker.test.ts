import { testTempPath } from "../../store/test/helpers.js";
import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createWorkspace, DEFAULT_SANDBOX, probeSandbox, runInSandbox, type SandboxConfig } from "@cdas/runner";
import { sha256Hex } from "@cdas/core";
import { deriveMachineId, signOfflineLicense, type OfflineLicenseHeader, type OfflineLicensePayload } from "../src/offlineLicense.js";
import { TOKEN_FOREIGN_ED25519_JWK } from "../src/vocab.js";

/** Stage 9e (Docker): Air-gapped / offline verification container execution using the actual verifyOfflineLicense engine. */
const IMAGE = "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a";
const CONFIG: SandboxConfig = { ...DEFAULT_SANDBOX, image: IMAGE };
const SCRATCH = testTempPath(import.meta.url, "adversary-tests");
const EVIDENCE = testTempPath(import.meta.url, "stage9e");
mkdirSync(SCRATCH, { recursive: true });
mkdirSync(EVIDENCE, { recursive: true });
const probe = await probeSandbox(CONFIG);
const dockerIt = it.skipIf(!probe.available);
if (!probe.available) console.warn(`DOCKER STAGE 9E AIRGAP TESTS SKIPPED: ${probe.reasons.join("; ")}`);
const LONG = 900_000;

describe("Stage 9e Offline / Air-Gapped Verification (Docker)", () => {
  const trustedPair = generateKeyPairSync("ed25519");
  const trustedPubJwk = trustedPair.publicKey.export({ format: "jwk" });
  const trustedPrivJwk = trustedPair.privateKey.export({ format: "jwk" });

  const sampleAttrs = {
    cpu_model: "Intel(R) Xeon(R) Container CPU",
    primary_mac: "02:42:ac:11:00:02",
    system_uuid: "container-uuid-0001",
  };
  const machineId = deriveMachineId(sampleAttrs);

  const header: OfflineLicenseHeader = {
    alg: "EdDSA",
    crv: "Ed25519",
    typ: "CDAS-OFFLINE-LICENSE",
    kid: "ed25519_prod_node",
    v: 1,
  };

  const payload: OfflineLicensePayload = {
    license_id: "lic_airgap_docker_001",
    schema_version: 1,
    subject: "docker-airgap-node",
    issued_at: 1776250000,
    not_before: 1776250000,
    expires_at: 1807790000,
    machine_id: machineId,
    features: ["offline_scan", "tamper_proof"],
    watermark_seq: 1,
  };

  const validToken = signOfflineLicense(header, payload, trustedPrivJwk);
  const foreignToken = signOfflineLicense(header, payload, TOKEN_FOREIGN_ED25519_JWK.priv);

  dockerIt("executes the actual verifyOfflineLicense engine inside an air-gapped sandbox with verified network and filesystem isolation", async () => {
    const fixtureDir = join(SCRATCH, `offline-docker-${Date.now()}`);
    mkdirSync(join(fixtureDir, "core"), { recursive: true });

    // Copy production @cdas/core and @cdas/adversary compiled modules into the fixture
    const canBytes = readFileSync(join(import.meta.dirname, "../../core/dist/canonical.js"));
    const hashBytes = readFileSync(join(import.meta.dirname, "../../core/dist/hash.js"));
    const licBytes = readFileSync(join(import.meta.dirname, "../dist/offlineLicense.js"));

    writeFileSync(join(fixtureDir, "core", "canonical.js"), canBytes);
    writeFileSync(join(fixtureDir, "core", "hash.js"), hashBytes);
    writeFileSync(join(fixtureDir, "core", "cdas-core.js"), 'export { canonicalJson } from "./canonical.js"; export { sha256Hex, hashJson } from "./hash.js"; export function logSwallowed() {}\n', "utf8");
    writeFileSync(join(fixtureDir, "offlineLicense.js"), licBytes);

    // Node ESM loader hook to resolve @cdas/core to ./core/cdas-core.js without node_modules
    writeFileSync(
      join(fixtureDir, "loader.mjs"),
      'export function resolve(s, c, n) { if (s === "@cdas/core") return { url: new URL("./core/cdas-core.js", c.parentURL).href, shortCircuit: true }; return n(s, c); }\n',
      "utf8"
    );
    writeFileSync(
      join(fixtureDir, "register.mjs"),
      'import { register } from "node:module"; import { pathToFileURL } from "node:url"; register("./loader.mjs", pathToFileURL("./"));\n',
      "utf8"
    );

    // Target harness script that imports and exercises the actual production verifyOfflineLicense implementation
    const targetScript = `
import { deriveMachineId, verifyOfflineLicense } from "./offlineLicense.js";
import { writeFileSync } from "node:fs";
import net from "node:net";

const mode = process.argv[2];

if (mode === "isolation_probe") {
  let workWritable = false;
  let rootWritable = false;
  try {
    writeFileSync("/work/probe_mutation.tmp", "fail");
    workWritable = true;
  } catch {
    workWritable = false;
  }
  try {
    writeFileSync("/probe_root.tmp", "fail");
    rootWritable = true;
  } catch {
    rootWritable = false;
  }

  const s = net.connect({ host: "1.1.1.1", port: 53, timeout: 1500 });
  const finish = (netResult) => {
    console.log(JSON.stringify({
      work_writable: workWritable,
      root_writable: rootWritable,
      network_connect: netResult,
    }));
    process.exit(0);
  };
  s.on("connect", () => finish("CONNECTED"));
  s.on("error", (e) => finish("FAILED:" + e.code));
  s.on("timeout", () => finish("FAILED:TIMEOUT"));
} else if (mode === "verify") {
  const token = process.argv[3];
  const trustedKeys = JSON.parse(process.argv[4]);
  const machineAttrs = JSON.parse(process.argv[5]);
  const currentTime = parseInt(process.argv[6], 10);

  const res = verifyOfflineLicense({
    token,
    trusted_keys: trustedKeys,
    current_time: currentTime,
    machine_attributes: machineAttrs,
  });

  console.log(JSON.stringify(res));
  process.exit(res.status === "PASS" ? 0 : 1);
}
`;
    writeFileSync(join(fixtureDir, "verify-target.mjs"), targetScript, "utf8");

    const rels = ["core/canonical.js", "core/hash.js", "core/cdas-core.js", "offlineLicense.js", "loader.mjs", "register.mjs", "verify-target.mjs"];
    const files = rels.map((r) => ({
      path: r,
      sha256: sha256Hex(readFileSync(join(fixtureDir, ...r.split("/")))),
    }));

    const ws = createWorkspace({
      root: fixtureDir,
      files,
      parent: SCRATCH,
      name: `ws-airgap-${Date.now()}`,
    });

    const trustedKeys = [{ kid: "ed25519_prod_node", crv: "Ed25519", public_jwk: trustedPubJwk, status: "ACTIVE" }];

    try {
      // Run 1: Actual verifyOfflineLicense with valid license in air-gapped sandbox
      const run1 = await runInSandbox({
        config: CONFIG,
        workspaceDir: ws.dir,
        workspaceManifestSha256: ws.manifest_sha256,
        argv: ["node", "--import", "./register.mjs", "verify-target.mjs", "verify", validToken, JSON.stringify(trustedKeys), JSON.stringify(sampleAttrs), "1776260000"],
        env: { NODE_ENV: "test" },
        timeoutMs: 30_000,
        maxOutputBytes: 64 * 1024,
      });
      expect(run1.exit_code).toBe(0);
      const parsed1 = JSON.parse(run1.stdout.trim());
      expect(parsed1.status).toBe("PASS");
      expect(parsed1.reason_code).toBe("LICENSE_VERIFIED");
      expect(parsed1.partial_rollback_protection).toBe(true);

      // Run 2: Actual verifyOfflineLicense with forged signature in air-gapped sandbox
      const run2 = await runInSandbox({
        config: CONFIG,
        workspaceDir: ws.dir,
        workspaceManifestSha256: ws.manifest_sha256,
        argv: ["node", "--import", "./register.mjs", "verify-target.mjs", "verify", foreignToken, JSON.stringify(trustedKeys), JSON.stringify(sampleAttrs), "1776260000"],
        env: { NODE_ENV: "test" },
        timeoutMs: 30_000,
        maxOutputBytes: 64 * 1024,
      });
      expect(run2.exit_code).toBe(1);
      const parsed2 = JSON.parse(run2.stdout.trim());
      expect(parsed2.status).toBe("FAIL");
      expect(parsed2.reason_code).toBe("INVALID_SIGNATURE");

      // Run 2b: Actual verifyOfflineLicense with untrusted key ID
      const untrustedKeyToken = signOfflineLicense({ ...header, kid: "unknown_key_999" }, payload, TOKEN_FOREIGN_ED25519_JWK.priv);
      const run2b = await runInSandbox({
        config: CONFIG,
        workspaceDir: ws.dir,
        workspaceManifestSha256: ws.manifest_sha256,
        argv: ["node", "--import", "./register.mjs", "verify-target.mjs", "verify", untrustedKeyToken, JSON.stringify(trustedKeys), JSON.stringify(sampleAttrs), "1776260000"],
        env: { NODE_ENV: "test" },
        timeoutMs: 30_000,
        maxOutputBytes: 64 * 1024,
      });
      expect(run2b.exit_code).toBe(1);
      const parsed2b = JSON.parse(run2b.stdout.trim());
      expect(parsed2b.status).toBe("FAIL");
      expect(parsed2b.reason_code).toBe("UNTRUSTED_KEY");

      // Run 3: Actual verifyOfflineLicense with expired evaluation time
      const run3 = await runInSandbox({
        config: CONFIG,
        workspaceDir: ws.dir,
        workspaceManifestSha256: ws.manifest_sha256,
        argv: ["node", "--import", "./register.mjs", "verify-target.mjs", "verify", validToken, JSON.stringify(trustedKeys), JSON.stringify(sampleAttrs), "1900000000"],
        env: { NODE_ENV: "test" },
        timeoutMs: 30_000,
        maxOutputBytes: 64 * 1024,
      });
      expect(run3.exit_code).toBe(1);
      const parsed3 = JSON.parse(run3.stdout.trim());
      expect(parsed3.status).toBe("FAIL");
      expect(parsed3.reason_code).toBe("LICENSE_EXPIRED");

      // Run 4: Actual verifyOfflineLicense with mismatched machine attributes
      const mismatchAttrs = { ...sampleAttrs, system_uuid: "container-uuid-foreign-999" };
      const run4 = await runInSandbox({
        config: CONFIG,
        workspaceDir: ws.dir,
        workspaceManifestSha256: ws.manifest_sha256,
        argv: ["node", "--import", "./register.mjs", "verify-target.mjs", "verify", validToken, JSON.stringify(trustedKeys), JSON.stringify(mismatchAttrs), "1776260000"],
        env: { NODE_ENV: "test" },
        timeoutMs: 30_000,
        maxOutputBytes: 64 * 1024,
      });
      expect(run4.exit_code).toBe(1);
      const parsed4 = JSON.parse(run4.stdout.trim());
      expect(parsed4.status).toBe("FAIL");
      expect(parsed4.reason_code).toBe("MACHINE_BINDING_MISMATCH");

      // Run 5: Sandbox Isolation & Filesystem Boundary Verification
      // Proves that the container cannot mutate the workspace, root filesystem, or connect to the network
      const run5 = await runInSandbox({
        config: CONFIG,
        workspaceDir: ws.dir,
        workspaceManifestSha256: ws.manifest_sha256,
        argv: ["node", "--import", "./register.mjs", "verify-target.mjs", "isolation_probe"],
        env: { NODE_ENV: "test" },
        timeoutMs: 30_000,
        maxOutputBytes: 64 * 1024,
      });
      expect(run5.exit_code).toBe(0);
      const parsed5 = JSON.parse(run5.stdout.trim());
      expect(parsed5.work_writable).toBe(false);
      expect(parsed5.root_writable).toBe(false);
      expect(parsed5.network_connect).toMatch(/^FAILED:/);

      // Verify sandbox security settings established by @cdas/runner
      expect(run1.evidence.network).toBe("none");
      expect(run1.evidence.user).toBe("1000:1000");
      expect(probe.checks.find((c) => c.name === "root-read-only")?.ok).toBe(true);
      expect(probe.checks.find((c) => c.name === "non-root")?.ok).toBe(true);
      expect(probe.checks.find((c) => c.name === "capabilities-dropped")?.ok).toBe(true);
      expect(probe.checks.find((c) => c.name === "no-new-privileges")?.ok).toBe(true);
      expect(probe.checks.find((c) => c.name === "network-isolated")?.ok).toBe(true);

      writeFileSync(
        join(EVIDENCE, "docker-stage9e-airgap.json"),
        JSON.stringify(
          {
            engine: "actual_verifyOfflineLicense",
            valid_run: parsed1,
            foreign_run: parsed2,
            expired_run: parsed3,
            mismatch_run: parsed4,
            isolation_probe: parsed5,
            sandbox_evidence: run1.evidence,
          },
          null,
          2
        )
      );
    } finally {
      ws.destroy();
    }
  }, LONG);
});
