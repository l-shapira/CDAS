import { describe, expect, it } from "vitest";
import { evaluateApplicability } from "../src/applicability.js";
import { RESTLER_MANIFEST } from "../src/dynamic-restler.js";
import { ZAP_MANIFEST } from "../src/dynamic-zap.js";
import { NUCLEI_MANIFEST } from "../src/dynamic-nuclei.js";
import { FSCHECK_MANIFEST, FAST_CHECK_MANIFEST } from "../src/property-checks.js";
import { SHARPFUZZ_MANIFEST } from "../src/fuzz-sharpfuzz.js";
import { PLAYWRIGHT_MANIFEST } from "../src/browser-playwright.js";
import { COVERLET_MANIFEST } from "../src/coverage-coverlet.js";
import {
  LIBFUZZER_MANIFEST, AFLPP_MANIFEST,
  ASAN_MANIFEST, UBSAN_MANIFEST, TSAN_MANIFEST,
} from "../src/native-fuzz-sanitizers.js";
import { isAuthorizedLocalTarget } from "../src/stage10-vocab.js";
import { stage10Pairs, stage10Registry } from "../src/stage10-registry.js";
import type { SourceBinding } from "@cdas/store";

function makeBinding(files: string[]): SourceBinding {
  return {
    subject_hash: "0000000000000000000000000000000000000000000000000000000000000000",
    files: files.map((p) => ({ path: p, sha256: "1111111111111111111111111111111111111111111111111111111111111111" })),
  };
}

describe("Stage 10 Applicability and Target Boundary Engine", () => {
  it("stage10Registry registers all 13 manifests and adapters", () => {
    const reg = stage10Registry();
    const ids = reg.ids();
    expect(ids.length).toBe(13);
    expect(ids).toContain("cdas.dynamic.restler");
    expect(ids).toContain("cdas.dynamic.zap");
    expect(ids).toContain("cdas.dynamic.nuclei");
    expect(ids).toContain("cdas.property.fscheck");
    expect(ids).toContain("cdas.property.fast-check");
    expect(ids).toContain("cdas.fuzz.sharpfuzz");
    expect(ids).toContain("cdas.browser.playwright");
    expect(ids).toContain("cdas.coverage.coverlet");
    expect(ids).toContain("cdas.native.libfuzzer");
    expect(ids).toContain("cdas.native.aflpp");
    expect(ids).toContain("cdas.native.asan");
    expect(ids).toContain("cdas.native.ubsan");
    expect(ids).toContain("cdas.native.tsan");
    expect(stage10Pairs().length).toBe(13);
  });

  describe("Target boundary validation", () => {
    it("authorizes local loopback fixtures", () => {
      expect(isAuthorizedLocalTarget("http://localhost:3000/api").authorized).toBe(true);
      expect(isAuthorizedLocalTarget("http://127.0.0.1:8080/api").authorized).toBe(true);
      expect(isAuthorizedLocalTarget("http://[::1]:8080/").authorized).toBe(true);
    });

    it("rejects non-local, external, and malformed targets", () => {
      expect(isAuthorizedLocalTarget("http://example.com/api").authorized).toBe(false);
      expect(isAuthorizedLocalTarget("https://api.production.internal:443").authorized).toBe(false);
      expect(isAuthorizedLocalTarget("ftp://localhost:21").authorized).toBe(false);
      expect(isAuthorizedLocalTarget("not-a-valid-url").authorized).toBe(false);
    });
  });

  describe("RESTler applicability", () => {
    it("returns NOT_APPLICABLE when no json/yaml files match", () => {
      const b = makeBinding(["src/main.cs"]);
      const res = evaluateApplicability(RESTLER_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION");
      expect(res.kind).toBe("NOT_APPLICABLE");
    });

    it("returns NOT_PERFORMED when spec files exist but no candidate config matches", () => {
      const b = makeBinding(["data.json"]);
      const res = evaluateApplicability(RESTLER_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION");
      expect(res.kind).toBe("NOT_PERFORMED");
      expect(res.reasons[0]).toContain("missing configuration");
    });

    it("returns APPLICABLE when openapi.json is in bound subject", () => {
      const b = makeBinding(["openapi.json", "src/server.ts"]);
      const res = evaluateApplicability(RESTLER_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION");
      expect(res.kind).toBe("APPLICABLE");
      if (res.kind === "APPLICABLE") {
        expect(res.config).toBe("openapi.json");
      }
    });
  });

  describe("ZAP applicability", () => {
    it("returns NOT_APPLICABLE when no matching source files exist", () => {
      const b = makeBinding(["src/index.ts"]);
      const res = evaluateApplicability(ZAP_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION");
      expect(res.kind).toBe("NOT_APPLICABLE");
    });

    it("returns APPLICABLE when zap.yaml is bound", () => {
      const b = makeBinding(["zap.yaml", "src/index.ts"]);
      const res = evaluateApplicability(ZAP_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION");
      expect(res.kind).toBe("APPLICABLE");
      if (res.kind === "APPLICABLE") {
        expect(res.config).toBe("zap.yaml");
      }
    });
  });

  describe("Nuclei applicability", () => {
    it("returns NOT_APPLICABLE when no matching yaml files exist", () => {
      const b = makeBinding(["src/index.ts"]);
      const res = evaluateApplicability(NUCLEI_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION");
      expect(res.kind).toBe("NOT_APPLICABLE");
    });

    it("returns APPLICABLE when .nuclei/config.yaml is present", () => {
      const b = makeBinding([".nuclei/config.yaml", "src/index.ts"]);
      const res = evaluateApplicability(NUCLEI_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION");
      expect(res.kind).toBe("APPLICABLE");
      if (res.kind === "APPLICABLE") {
        expect(res.config).toBe(".nuclei/config.yaml");
      }
    });
  });

  describe("FsCheck, fast-check and SharpFuzz applicability", () => {
    it("returns NOT_APPLICABLE when no .NET project exists", () => {
      const b = makeBinding(["package.json", "src/index.ts"]);
      expect(evaluateApplicability(FSCHECK_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
      expect(evaluateApplicability(SHARPFUZZ_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
      expect(evaluateApplicability(COVERLET_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
    });

    it("evaluates fast-check applicability on JS/TS projects", () => {
      const b1 = makeBinding(["package.json", "src/index.ts"]);
      expect(evaluateApplicability(FAST_CHECK_MANIFEST, b1, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("APPLICABLE");
      const b2 = makeBinding(["src/main.cs"]);
      expect(evaluateApplicability(FAST_CHECK_MANIFEST, b2, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
    });

    it("returns APPLICABLE when .csproj and nuget.config exist", () => {
      const b = makeBinding(["tests/App.Tests.csproj", "nuget.config"]);
      expect(evaluateApplicability(FSCHECK_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("APPLICABLE");
      expect(evaluateApplicability(SHARPFUZZ_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("APPLICABLE");
    });
  });

  describe("Playwright applicability", () => {
    it("returns NOT_APPLICABLE when no playwright tests or config exist", () => {
      const b = makeBinding(["src/server.ts"]);
      expect(evaluateApplicability(PLAYWRIGHT_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
    });

    it("returns APPLICABLE when playwright.config.ts and spec exist", () => {
      const b = makeBinding(["playwright.config.ts", "e2e/home.spec.ts"]);
      expect(evaluateApplicability(PLAYWRIGHT_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("APPLICABLE");
    });
  });

  describe("Native C++ Fuzzers and Sanitizers applicability", () => {
    it("returns NOT_APPLICABLE for pure JS/TS repos", () => {
      const b = makeBinding(["package.json", "src/index.ts"]);
      expect(evaluateApplicability(LIBFUZZER_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
      expect(evaluateApplicability(AFLPP_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
      expect(evaluateApplicability(ASAN_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
      expect(evaluateApplicability(UBSAN_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
      expect(evaluateApplicability(TSAN_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("NOT_APPLICABLE");
    });

    it("returns APPLICABLE when CMakeLists.txt and C++ sources are present", () => {
      const b = makeBinding(["CMakeLists.txt", "src/service.cpp", "include/service.h"]);
      expect(evaluateApplicability(LIBFUZZER_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("APPLICABLE");
      expect(evaluateApplicability(AFLPP_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("APPLICABLE");
      expect(evaluateApplicability(ASAN_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("APPLICABLE");
      expect(evaluateApplicability(UBSAN_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("APPLICABLE");
      expect(evaluateApplicability(TSAN_MANIFEST, b, "SOURCE_PLUS_LOCAL_EXECUTION").kind).toBe("APPLICABLE");
    });
  });
});
