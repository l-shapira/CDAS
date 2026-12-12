import { DEFAULT_LIMITS, type Limits } from "@cdas/core";
import { SensorRegistry, type SensorAdapter } from "./registry.js";
import type { SensorManifest } from "./schemas.js";
import { GITLEAKS_ADAPTER, GITLEAKS_MANIFEST } from "./supply-gitleaks.js";
import { TRIVY_ADAPTER, TRIVY_MANIFEST } from "./supply-trivy.js";
import { OSV_ADAPTER, OSV_MANIFEST } from "./supply-osv.js";
import { DEPCHECK_ADAPTER, DEPCHECK_MANIFEST } from "./supply-depcheck.js";
import { SCORECARD_ADAPTER, SCORECARD_MANIFEST } from "./posture-scorecard.js";
import { ZIZMOR_ADAPTER, ZIZMOR_MANIFEST } from "./ci-zizmor.js";
import { NATIVE_SUPPLY_ADAPTER, NATIVE_SUPPLY_MANIFEST } from "./native-supply-chain.js";

export interface Stage11SensorPair {
  manifest: SensorManifest;
  adapter: SensorAdapter;
}

export function stage11Pairs(): Stage11SensorPair[] {
  return [
    { manifest: GITLEAKS_MANIFEST, adapter: GITLEAKS_ADAPTER },
    { manifest: TRIVY_MANIFEST, adapter: TRIVY_ADAPTER },
    { manifest: OSV_MANIFEST, adapter: OSV_ADAPTER },
    { manifest: DEPCHECK_MANIFEST, adapter: DEPCHECK_ADAPTER },
    { manifest: SCORECARD_MANIFEST, adapter: SCORECARD_ADAPTER },
    { manifest: ZIZMOR_MANIFEST, adapter: ZIZMOR_ADAPTER },
    { manifest: NATIVE_SUPPLY_MANIFEST, adapter: NATIVE_SUPPLY_ADAPTER },
  ];
}

/** Registry containing all Stage 11 supply chain and CI posture manifests and adapters */
export function stage11Registry(limits: Limits = DEFAULT_LIMITS): SensorRegistry {
  return new SensorRegistry(stage11Pairs(), limits);
}
