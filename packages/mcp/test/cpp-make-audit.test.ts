import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { CPP_MAKE_AUDIT_SCRIPT } from "../src/cpp-make-audit.js";

const source = readFileSync(new URL("../../../tools/audit_cdas_cpp_makefile.mjs", import.meta.url), "utf8");

it("stages the exact Make auditor source with runtime settings initialized before its report", () => {
  expect(CPP_MAKE_AUDIT_SCRIPT).toBe(source);
  expect(source.indexOf("const timeout =")).toBeLessThan(source.indexOf("const report ="));
  expect(source.indexOf("const maxBuffer =")).toBeLessThan(source.indexOf("const report ="));
  expect(source.indexOf("const makeExe =")).toBeLessThan(source.indexOf("const report ="));
});
