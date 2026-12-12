import { DEFAULT_LIMITS, type Limits } from "@cdas/core";
import { COVERLET_MANIFEST, coverletAdapter } from "./coverage-coverlet.js";
import { NUCLEI_MANIFEST, nucleiAdapter } from "./dynamic-nuclei.js";
import { RESTLER_MANIFEST, restlerAdapter } from "./dynamic-restler.js";
import { ZAP_MANIFEST, zapAdapter } from "./dynamic-zap.js";
import { PLAYWRIGHT_MANIFEST, playwrightAdapter } from "./browser-playwright.js";
import { SHARPFUZZ_MANIFEST, sharpFuzzAdapter } from "./fuzz-sharpfuzz.js";
import {
  AFLPP_MANIFEST, aflppAdapter,
  ASAN_MANIFEST, asanAdapter,
  LIBFUZZER_MANIFEST, libFuzzerAdapter,
  TSAN_MANIFEST, tsanAdapter,
  UBSAN_MANIFEST, ubsanAdapter,
} from "./native-fuzz-sanitizers.js";
import {
  FAST_CHECK_MANIFEST, fastCheckAdapter,
  FSCHECK_MANIFEST, fsCheckAdapter,
} from "./property-checks.js";
import { SensorRegistry, type SensorAdapter } from "./registry.js";
import type { SensorManifest } from "./schemas.js";

export interface SensorPair {
  manifest: SensorManifest;
  adapter: SensorAdapter;
}

export function stage10Pairs(): SensorPair[] {
  return [
    { manifest: RESTLER_MANIFEST, adapter: restlerAdapter },
    { manifest: ZAP_MANIFEST, adapter: zapAdapter },
    { manifest: NUCLEI_MANIFEST, adapter: nucleiAdapter },
    { manifest: FSCHECK_MANIFEST, adapter: fsCheckAdapter },
    { manifest: FAST_CHECK_MANIFEST, adapter: fastCheckAdapter },
    { manifest: SHARPFUZZ_MANIFEST, adapter: sharpFuzzAdapter },
    { manifest: PLAYWRIGHT_MANIFEST, adapter: playwrightAdapter },
    { manifest: COVERLET_MANIFEST, adapter: coverletAdapter },
    { manifest: LIBFUZZER_MANIFEST, adapter: libFuzzerAdapter },
    { manifest: AFLPP_MANIFEST, adapter: aflppAdapter },
    { manifest: ASAN_MANIFEST, adapter: asanAdapter },
    { manifest: UBSAN_MANIFEST, adapter: ubsanAdapter },
    { manifest: TSAN_MANIFEST, adapter: tsanAdapter },
  ];
}

/** Registry containing all Stage 10 dynamic, fuzz, property, browser, coverage, and sanitizer manifests */
export function stage10Registry(limits: Limits = DEFAULT_LIMITS): SensorRegistry {
  return new SensorRegistry(stage10Pairs(), limits);
}
