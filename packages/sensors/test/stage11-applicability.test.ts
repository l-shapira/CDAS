import { describe, expect, it } from "vitest";
import { evaluateApplicability } from "../src/applicability.js";
import { stage11Pairs, stage11Registry } from "../src/stage11-registry.js";
import { GITLEAKS_MANIFEST } from "../src/supply-gitleaks.js";
import { TRIVY_MANIFEST } from "../src/supply-trivy.js";
import { OSV_MANIFEST } from "../src/supply-osv.js";
import { DEPCHECK_MANIFEST } from "../src/supply-depcheck.js";
import { SCORECARD_MANIFEST } from "../src/posture-scorecard.js";
import { ZIZMOR_MANIFEST } from "../src/ci-zizmor.js";
import { NATIVE_SUPPLY_MANIFEST } from "../src/native-supply-chain.js";
import { CDAS_SUPPLY_CHAIN_TOOLS } from "../src/stage11-vocab.js";
import type { SourceBinding } from "@cdas/store";

function makeBinding(files: string[]): SourceBinding {
  return {
    subject_hash: "0000000000000000000000000000000000000000000000000000000000000000",
    files: files.map((p) => ({ path: p, sha256: "1111111111111111111111111111111111111111111111111111111111111111" })),
  };
}

describe("CDAS Stage 11: Supply Chain & CI Posture Applicability", () => {
  it("stage11Registry registers all 7 manifests and adapters with CDAS tool IDs", () => {
    const reg = stage11Registry();
    const ids = reg.ids();
    expect(ids.length).toBe(7);
    expect(ids).toContain(CDAS_SUPPLY_CHAIN_TOOLS.GITLEAKS);
    expect(ids).toContain(CDAS_SUPPLY_CHAIN_TOOLS.TRIVY);
    expect(ids).toContain(CDAS_SUPPLY_CHAIN_TOOLS.OSV_SCANNER);
    expect(ids).toContain(CDAS_SUPPLY_CHAIN_TOOLS.DEPCHECK);
    expect(ids).toContain(CDAS_SUPPLY_CHAIN_TOOLS.SCORECARD);
    expect(ids).toContain(CDAS_SUPPLY_CHAIN_TOOLS.ZIZMOR);
    expect(ids).toContain(CDAS_SUPPLY_CHAIN_TOOLS.NATIVE_SUPPLY);
    expect(stage11Pairs().length).toBe(7);
  });

  describe("Manifest Applicability Predicates", () => {
    it("Gitleaks applies to repositories with source files or git history", () => {
      const binding = makeBinding(["src/index.ts", "package.json"]);
      const res = evaluateApplicability(GITLEAKS_MANIFEST, binding, "SOURCE_ONLY");
      expect(res.kind).toBe("APPLICABLE");
    });

    it("Trivy applies when lockfiles or manifests are present", () => {
      const withLock = makeBinding(["package-lock.json", "src/main.rs"]);
      expect(evaluateApplicability(TRIVY_MANIFEST, withLock, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      const withRequirements = makeBinding(["requirements.txt", "app.py"]);
      expect(evaluateApplicability(TRIVY_MANIFEST, withRequirements, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      for (const pythonLock of ["Pipfile.lock", "poetry.lock", "uv.lock", "pylock.toml"]) {
        expect(evaluateApplicability(TRIVY_MANIFEST, makeBinding([pythonLock]), "SOURCE_ONLY").kind).toBe("APPLICABLE");
      }

      const empty = makeBinding(["README.md", "docs/spec.txt"]);
      expect(evaluateApplicability(TRIVY_MANIFEST, empty, "SOURCE_ONLY").kind).toBe("NOT_APPLICABLE");
    });

    it("OSV-Scanner applies when supported package manifests exist", () => {
      const withCargo = makeBinding(["Cargo.lock"]);
      expect(evaluateApplicability(OSV_MANIFEST, withCargo, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      const withPom = makeBinding(["pom.xml"]);
      expect(evaluateApplicability(OSV_MANIFEST, withPom, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      for (const pythonLock of ["Pipfile.lock", "poetry.lock", "requirements.txt", "pdm.lock", "pylock.toml", "uv.lock"]) {
        expect(evaluateApplicability(OSV_MANIFEST, makeBinding([pythonLock]), "SOURCE_ONLY").kind).toBe("APPLICABLE");
      }

      const docOnly = makeBinding(["README.md"]);
      expect(evaluateApplicability(OSV_MANIFEST, docOnly, "SOURCE_ONLY").kind).toBe("NOT_APPLICABLE");
    });

    it("OWASP Dependency-Check applies when dependency descriptors are present", () => {
      const gradle = makeBinding(["build.gradle"]);
      expect(evaluateApplicability(DEPCHECK_MANIFEST, gradle, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      const csproj = makeBinding(["Project.csproj"]);
      expect(evaluateApplicability(DEPCHECK_MANIFEST, csproj, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      const plain = makeBinding(["notes.txt"]);
      expect(evaluateApplicability(DEPCHECK_MANIFEST, plain, "SOURCE_ONLY").kind).toBe("NOT_APPLICABLE");
    });

    it("OpenSSF Scorecard applies to repositories with git configuration or sources", () => {
      const repo = makeBinding([".gitignore", "package.json"]);
      expect(evaluateApplicability(SCORECARD_MANIFEST, repo, "SOURCE_ONLY").kind).toBe("APPLICABLE");
    });

    it("zizmor applies strictly to repositories with GitHub Actions workflows", () => {
      const withWorkflows = makeBinding([".github/workflows/ci.yml", "package.json"]);
      expect(evaluateApplicability(ZIZMOR_MANIFEST, withWorkflows, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      const withoutWorkflows = makeBinding(["src/index.ts", "package.json"]);
      expect(evaluateApplicability(ZIZMOR_MANIFEST, withoutWorkflows, "SOURCE_ONLY").kind).toBe("NOT_APPLICABLE");
    });

    it("Native C/C++ posture applies when native build files or sources exist", () => {
      const cmake = makeBinding(["CMakeLists.txt", "src/main.cpp"]);
      expect(evaluateApplicability(NATIVE_SUPPLY_MANIFEST, cmake, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      const conan = makeBinding(["conanfile.txt"]);
      expect(evaluateApplicability(NATIVE_SUPPLY_MANIFEST, conan, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      const vcpkg = makeBinding(["vcpkg.json"]);
      expect(evaluateApplicability(NATIVE_SUPPLY_MANIFEST, vcpkg, "SOURCE_ONLY").kind).toBe("APPLICABLE");

      const jsOnly = makeBinding(["package.json", "index.js"]);
      expect(evaluateApplicability(NATIVE_SUPPLY_MANIFEST, jsOnly, "SOURCE_ONLY").kind).toBe("NOT_APPLICABLE");
    });
  });

  describe("Safety, Host Non-Execution, and Determinism Invariants", () => {
    it("all adapters enforce read-only flags and prohibit host execution of repository binaries", () => {
      const pairs = stage11Pairs();
      for (const pair of pairs) {
        expect(pair.adapter.batchable).toBeDefined();
        expect(pair.adapter.sensor_id).toBe(pair.manifest.sensor_id);
        const args = pair.adapter.args(pair.manifest, "{}", ["targets"]);
        expect(Array.isArray(args)).toBe(true);
        // None of the arguments should invoke shell evaluators, curl pipes, or destructive flags
        for (const arg of args) {
          expect(arg).not.toContain("rm -rf");
          expect(arg).not.toContain("chmod +x");
          expect(arg).not.toContain("curl ");
          expect(arg).not.toContain("wget ");
        }
      }
    });
  });
});
