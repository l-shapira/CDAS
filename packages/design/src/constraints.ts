import type { Location } from "@cdas/findings";
import type { ArchitectureConstraint, HardGateResult } from "./schemas.js";

/** Matches a path against a glob-like pattern (supporting '*', '**', and exact segments). */
export function matchPattern(pattern: string, path: string): boolean {
  const normPath = path.replace(/\\/g, "/");
  const normPat = pattern.replace(/\\/g, "/");

  if (normPat === "*" || normPat === "**") return true;

  // Escape regex special chars except *
  const regexStr = normPat
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, ".*")
    .replace(/(?<!\.)\*/g, "[^/]*");

  const re = new RegExp(`^${regexStr}$`);
  return re.test(normPath) || normPath.startsWith(normPat.replace(/\/\*\*?$/, "") + "/");
}

export interface ConstraintViolation {
  rule_id: string;
  from_path: string;
  to_path: string;
  location: Location;
  message: string;
  severity: "BLOCKING" | "ADVISORY";
}

/** The part of a module graph the constraint checker needs; the Node/TS `ModuleGraph` and the Python import graph both satisfy it. */
export interface ArchitectureGraph<M extends { path: string; imports: ReadonlyMap<string, { module: string }> }> {
  readonly modules: readonly M[];
  resolve(from: M, spec: string): { path: string } | null | undefined;
}

export function evaluateArchitectureConstraints<M extends { path: string; imports: ReadonlyMap<string, { module: string }> }>(
  graph: ArchitectureGraph<M>,
  constraints: ArchitectureConstraint[],
  gateId: string = "GATE_ARCH_CONSTRAINTS",
): { violations: ConstraintViolation[]; gateResult: HardGateResult } {
  const violations: ConstraintViolation[] = [];

  const forbiddenConstraints = constraints.filter((c) => c.relationship === "FORBIDDEN");
  const allowedConstraints = constraints.filter((c) => c.relationship === "ALLOWED");

  // 1. Evaluate FORBIDDEN constraints
  for (const constraint of forbiddenConstraints) {
    for (const mod of graph.modules) {
      if (!matchPattern(constraint.from_pattern, mod.path)) continue;

      for (const [localName, imp] of mod.imports.entries()) {
        const resolved = graph.resolve(mod, imp.module);
        const targetPath = resolved ? resolved.path : imp.module;

        const targetMatches = matchPattern(constraint.to_pattern, targetPath);

        if (targetMatches) {
          violations.push({
            rule_id: constraint.rule_id,
            from_path: mod.path,
            to_path: targetPath,
            location: { path: mod.path, line: 1, column: 1, symbol: localName },
            message: `Forbidden dependency: '${mod.path}' imports '${targetPath}' matching forbidden rule '${constraint.rule_id}' (${constraint.description})`,
            severity: constraint.severity,
          });
        }
      }
    }
  }

  // 2. Evaluate ALLOWED constraints
  // If a module matches any ALLOWED constraint's from_pattern,
  // then every import from that module must match at least one allowed to_pattern.
  for (const mod of graph.modules) {
    const applicableAllowed = allowedConstraints.filter((c) => matchPattern(c.from_pattern, mod.path));
    if (applicableAllowed.length === 0) continue;

    for (const [localName, imp] of mod.imports.entries()) {
      const resolved = graph.resolve(mod, imp.module);
      const isUnresolvedRelative = resolved === undefined;
      const isExternal = resolved === null;
      const targetPath = resolved ? resolved.path : imp.module;

      if (isUnresolvedRelative) {
        // Unresolved relative import fails boundary checks
        const firstRule = applicableAllowed[0]!;
        violations.push({
          rule_id: firstRule.rule_id,
          from_path: mod.path,
          to_path: imp.module,
          location: { path: mod.path, line: 1, column: 1, symbol: localName },
          message: `Unresolved module import '${imp.module}' in '${mod.path}' violates architecture boundary constraint '${firstRule.rule_id}'`,
          severity: firstRule.severity,
        });
        continue;
      }

      // Check if targetPath matches any of the applicable allowed to_patterns
      // Also allow external dependencies if the pattern explicitly matches them or if wildcard allows them
      const isAllowed = applicableAllowed.some((c) => {
        if (isExternal) {
          return matchPattern(c.to_pattern, targetPath) ||
                 matchPattern(c.to_pattern, `external:${targetPath}`) ||
                 c.to_pattern === "*" || c.to_pattern === "**";
        }
        return matchPattern(c.to_pattern, targetPath);
      });

      if (!isAllowed) {
        const severity = applicableAllowed.some((c) => c.severity === "BLOCKING") ? "BLOCKING" : "ADVISORY";
        const allowedPatterns = applicableAllowed.map((c) => `'${c.to_pattern}'`).join(", ");
        violations.push({
          rule_id: applicableAllowed[0]!.rule_id,
          from_path: mod.path,
          to_path: targetPath,
          location: { path: mod.path, line: 1, column: 1, symbol: localName },
          message: `Unapproved dependency: '${mod.path}' imports '${targetPath}' which is not in the allowed target set [${allowedPatterns}] (${isExternal ? "external" : "internal"})`,
          severity,
        });
      }
    }
  }

  const blockingViolations = violations.filter((v) => v.severity === "BLOCKING");
  const hasFailures = blockingViolations.length > 0;

  const gateResult: HardGateResult = {
    gate_id: gateId,
    status: hasFailures ? "FAIL" : "PASS",
    reason: hasFailures
      ? `${blockingViolations.length} blocking architecture constraint violation(s) detected`
      : "All architecture constraints satisfied",
    findings: violations.map((v) => ({
      location: v.location,
      message: v.message,
      severity: v.severity,
    })),
  };

  return { violations, gateResult };
}
