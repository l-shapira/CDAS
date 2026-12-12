import { matchesGlob, type ReviewMode, type SourceBinding } from "@cdas/store";
import type { SensorManifest } from "./schemas.js";

/**
 * Applicability engine (comparison row 5). Decided only from the bound subject and the review mode,
 * so the same subject always yields the same answer and the same reason text.
 */

export type Applicability =
  | { kind: "NOT_APPLICABLE"; reasons: string[] }
  | { kind: "NOT_PERFORMED"; reasons: string[] }
  | { kind: "APPLICABLE"; targets: string[]; config: string };

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function evaluateApplicability(m: SensorManifest, binding: SourceBinding, mode: ReviewMode): Applicability {
  const { include, exclude } = m.applies_to;
  const targets = binding.files.map((f) => f.path)
    .filter((p) => include.some((g) => matchesGlob(p, g)) && !exclude.some((g) => matchesGlob(p, g)))
    .sort(byCodeUnit);
  if (targets.length === 0)
    return {
      kind: "NOT_APPLICABLE",
      reasons: [`no bound file matches include [${include.join(", ")}] minus exclude [${exclude.join(", ")}]; ${binding.files.length} bound file(s) examined`],
    };
  if (!m.allowed_modes.includes(mode))
    return {
      kind: "NOT_PERFORMED",
      reasons: [`review mode ${mode} does not permit executing ${m.tool.package} from the reviewed repo; allowed: ${m.allowed_modes.join(", ")}`],
    };
  const bound = new Set(binding.files.map((f) => f.path));
  const config = m.config.any_of.find((c) => bound.has(c));
  if (config === undefined)
    return {
      kind: "NOT_PERFORMED",
      reasons: [`missing configuration: none of [${m.config.any_of.join(", ")}] is in the bound subject; ${targets.length} applicable file(s) unchecked`],
    };
  return { kind: "APPLICABLE", targets, config };
}
