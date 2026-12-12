import { DEFAULT_LIMITS, type Limits } from "@cdas/core";
import { ESLINT_MANIFEST, eslintAdapter } from "./eslint.js";
import { PYTHON_SYNTAX_MANIFEST, pythonSyntaxAnalyzer } from "./python-syntax.js";
import { SensorRegistry } from "./registry.js";
import { stage10Pairs, stage10Registry } from "./stage10-registry.js";
import { TSC_MANIFEST, tscAdapter } from "./tsc.js";

/** The built-in sensors: Stage 3 Node/TS (process, sandboxed) and the Stage 5 Python syntax sensor (in-process, required). */
export function builtinRegistry(limits: Limits = DEFAULT_LIMITS): SensorRegistry {
  return new SensorRegistry([
    { manifest: ESLINT_MANIFEST, adapter: eslintAdapter },
    { manifest: TSC_MANIFEST, adapter: tscAdapter },
    { manifest: PYTHON_SYNTAX_MANIFEST, analyzer: pythonSyntaxAnalyzer() },
  ], limits);
}

import { stage11Pairs, stage11Registry } from "./stage11-registry.js";

export { stage10Registry, stage10Pairs, stage11Registry, stage11Pairs };

