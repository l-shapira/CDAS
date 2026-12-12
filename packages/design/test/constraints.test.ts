import { describe, expect, it } from "vitest";
import { ModuleGraph, parseModule } from "@cdas/repo-intel";
import { evaluateArchitectureConstraints, matchPattern } from "../src/constraints.js";
import type { ArchitectureConstraint } from "../src/schemas.js";

describe("Stage 13 Architecture Constraints", () => {
  it("matchPattern accurately matches globs and prefixes", () => {
    expect(matchPattern("*", "any/path.ts")).toBe(true);
    expect(matchPattern("**", "any/deep/path.ts")).toBe(true);
    expect(matchPattern("domain/**", "domain/model.ts")).toBe(true);
    expect(matchPattern("domain/**", "src/domain/model.ts")).toBe(false);
    expect(matchPattern("ui/**", "ui/views/button.ts")).toBe(true);
    expect(matchPattern("ui/**", "domain/user.ts")).toBe(false);
  });

  it("detects forbidden dependencies between layers", () => {
    const modDomain = parseModule("domain/user.ts", `import { renderButton } from "../ui/button.js";`, "production");
    const modUi = parseModule("ui/button.ts", `export function renderButton() {}`, "production");
    const graph = new ModuleGraph([modDomain, modUi]);

    const constraints: ArchitectureConstraint[] = [
      {
        rule_id: "ARCH-001",
        description: "Domain must not import UI",
        from_pattern: "domain/**",
        to_pattern: "ui/**",
        relationship: "FORBIDDEN",
        severity: "BLOCKING",
      },
    ];

    const { violations, gateResult } = evaluateArchitectureConstraints(graph, constraints);
    expect(violations.length).toBe(1);
    expect(violations[0]!.rule_id).toBe("ARCH-001");
    expect(violations[0]!.severity).toBe("BLOCKING");
    expect(gateResult.status).toBe("FAIL");
    expect(gateResult.findings.length).toBe(1);
  });

  it("enforces ALLOWED rules by flagging unapproved internal imports", () => {
    const modCore = parseModule("packages/core/engine.ts", `import { render } from "../ui/render.js";`, "production");
    const modUi = parseModule("packages/ui/render.ts", `export function render() {}`, "production");
    const modShared = parseModule("packages/shared/types.ts", `export interface Config {}`, "production");
    const graph = new ModuleGraph([modCore, modUi, modShared]);

    const constraints: ArchitectureConstraint[] = [
      {
        rule_id: "ARCH-ALLOWED-01",
        description: "Core is only allowed to import shared",
        from_pattern: "packages/core/**",
        to_pattern: "packages/shared/**",
        relationship: "ALLOWED",
        severity: "BLOCKING",
      },
    ];

    const { violations, gateResult } = evaluateArchitectureConstraints(graph, constraints);
    expect(violations.length).toBe(1);
    expect(violations[0]!.rule_id).toBe("ARCH-ALLOWED-01");
    expect(violations[0]!.message).toContain("Unapproved dependency");
    expect(gateResult.status).toBe("FAIL");
  });

  it("enforces ALLOWED rules by flagging unapproved external dependencies", () => {
    const modDomain = parseModule("domain/model.ts", `import axios from "axios"; export const m = 1;`, "production");
    const graph = new ModuleGraph([modDomain]);

    const constraints: ArchitectureConstraint[] = [
      {
        rule_id: "ARCH-ALLOWED-NO-EXT",
        description: "Domain must only import domain internal modules",
        from_pattern: "domain/**",
        to_pattern: "domain/**",
        relationship: "ALLOWED",
        severity: "BLOCKING",
      },
    ];

    const { violations, gateResult } = evaluateArchitectureConstraints(graph, constraints);
    expect(violations.length).toBe(1);
    expect(violations[0]!.message).toContain("Unapproved dependency: 'domain/model.ts' imports 'axios'");
    expect(gateResult.status).toBe("FAIL");
  });

  it("enforces ALLOWED rules by flagging unresolved module imports", () => {
    const modService = parseModule("services/order.ts", `import { missing } from "./nonexistent.js";`, "production");
    const graph = new ModuleGraph([modService]);

    const constraints: ArchitectureConstraint[] = [
      {
        rule_id: "ARCH-ALLOWED-02",
        description: "Service imports must be allowed",
        from_pattern: "services/**",
        to_pattern: "services/**",
        relationship: "ALLOWED",
        severity: "BLOCKING",
      },
    ];

    const { violations, gateResult } = evaluateArchitectureConstraints(graph, constraints);
    expect(violations.length).toBe(1);
    expect(violations[0]!.message).toContain("Unresolved module import");
    expect(gateResult.status).toBe("FAIL");
  });

  it("allows compliant dependencies", () => {
    const modService = parseModule("services/order.ts", `import { UserRepository } from "../repositories/user.js";`, "production");
    const modRepo = parseModule("repositories/user.ts", `export class UserRepository {}`, "production");
    const graph = new ModuleGraph([modService, modRepo]);

    const constraints: ArchitectureConstraint[] = [
      {
        rule_id: "ARCH-002",
        description: "Domain must not import UI",
        from_pattern: "domain/**",
        to_pattern: "ui/**",
        relationship: "FORBIDDEN",
        severity: "BLOCKING",
      },
    ];

    const { violations, gateResult } = evaluateArchitectureConstraints(graph, constraints);
    expect(violations.length).toBe(0);
    expect(gateResult.status).toBe("PASS");
  });
});
