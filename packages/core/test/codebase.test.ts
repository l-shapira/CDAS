import { describe, expect, it } from "vitest";
import { DEFAULT_LIMITS, enforceCodebaseFileLimit, isCodebaseFile, LimitExceededError } from "../src/index.js";

/** The per-file size limit protects CDAS from oversized SOURCE CODE. It never applies to libraries, models, add-ons or data. */
describe("the per-file size limit applies only to the codebase's source code", () => {
  const big = DEFAULT_LIMITS.maxFileBytes + 1;
  const hit = (path: string) => { try { enforceCodebaseFileLimit(DEFAULT_LIMITS, path, big, path); return false; } catch (e) { return e instanceof LimitExceededError; } };

  it("an oversized source file is refused", () => {
    for (const p of ["src/App.cs", "web/main.ts", "tools/run.py", "native/core.cpp", "LitEx.csproj", "Dockerfile", "scripts/build.ps1"]) expect(hit(p), p).toBe(true);
  });

  it("an oversized model, library, add-on or data file is never refused, wherever it sits", () => {
    for (const p of ["blip/blip_model_files/old/text_decoder.onnx.data", "Resources/tessdata/eng.traineddata", "lib/native.dll", "node_modules/x/big.js.map", "packages/a.nupkg", "wheels/torch.whl", "data/huge.db", "models/weights.safetensors", "docs/manual.pdf"]) expect(hit(p), p).toBe(false);
  });

  it("applies the codebase allowlist by extension even when a config file is under a data-named directory", () => {
    expect(hit("data/huge.json")).toBe(true);
  });

  it("a source file at or under the limit passes", () => {
    expect(() => enforceCodebaseFileLimit(DEFAULT_LIMITS, "src/App.cs", DEFAULT_LIMITS.maxFileBytes, "x")).not.toThrow();
  });

  it("classifies by extension or well-known name, case-insensitively", () => {
    expect(isCodebaseFile("A/B/Program.CS")).toBe(true);
    expect(isCodebaseFile("a\\b\\main.ts")).toBe(true);
    expect(isCodebaseFile("CMakeLists.txt")).toBe(true);
    expect(isCodebaseFile("notes.txt")).toBe(false);
    expect(isCodebaseFile(".cs")).toBe(false);
  });
});
