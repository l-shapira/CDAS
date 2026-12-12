import { describe, expect, it } from "vitest";
import { runInventory, type Inventory } from "../src/index.js";
import { fixtureRepo } from "./fixtures.js";

/**
 * Stage 4a correction 5: no approved YAML parser exists, so every YAML file is NOT_PERFORMED under the analysis
 * matching what it can affect, and its presence blocks any completeness claim it could affect.
 */

const inv = (files: Record<string, string>): Inventory => runInventory(fixtureRepo(files)).inventory;
const analysis = (i: Inventory, id: string) => i.analyses.find((a) => a.analysis_id === id);
const YAML_IDS = ["contracts.openapi-yaml", "config.ci-yaml", "config.yaml", "deps.yaml-lockfiles"];

describe("YAML stays NOT_PERFORMED until an approved parser exists", () => {
  const i = inv({
    "api/openapi.yaml": "# API\nopenapi: 3.1.0\npaths:\n  /orders:\n    get: {}\n",
    "api/quoted.yml": "\"openapi\": \"3.0.3\"\npaths: {}\n",
    ".github/workflows/ci.yml": "on: push\njobs: {}\n",
    ".gitlab-ci.yml": "stages: [build]\n",
    "docker-compose.yml": "services:\n  web:\n    ports: ['8080:80']\n",
    "k8s/ingress.yaml": "kind: Ingress\nspec:\n  rules: []\n",
    "serverless.yml": "functions:\n  pay:\n    events:\n      - http: POST /pay\n",
    "config/settings.yaml": "feature: true\n",
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
    "src/app.ts": "export const x = 1;\n",
  });

  it("each YAML file is in exactly one NOT_PERFORMED analysis, by what it can affect", () => {
    expect(analysis(i, "contracts.openapi-yaml")).toMatchObject({ status: "NOT_PERFORMED", units: ["api/openapi.yaml", "api/quoted.yml"] });
    expect(analysis(i, "config.ci-yaml")).toMatchObject({ status: "NOT_PERFORMED", units: [".github/workflows/ci.yml", ".gitlab-ci.yml"] });
    expect(analysis(i, "config.yaml")).toMatchObject({ status: "NOT_PERFORMED", units: ["config/settings.yaml", "docker-compose.yml", "k8s/ingress.yaml", "serverless.yml"] });
    expect(analysis(i, "deps.yaml-lockfiles")).toMatchObject({ status: "NOT_PERFORMED", units: ["pnpm-lock.yaml"], deferred_to: "Stage 11" });
    const units = YAML_IDS.flatMap((id) => analysis(i, id)!.units);
    expect(units.length).toBe(new Set(units).size);
    expect(units.sort()).toEqual(Object.keys(fixtureYaml).sort()); // every YAML file in scope, none dropped
  });

  it("YAML that can declare endpoints counts toward endpoint not_performed; CI and lockfile YAML do not", () => {
    // 2 OpenAPI + 4 other YAML; node.endpoints is PARTIAL (not counted).
    expect(i.coverage.endpoints.not_performed).toBe(6);
    expect(i.coverage.consumers.not_performed).toBe(6);
  });

  it("blocks completeness claims: gate blockers name every YAML analysis; no complete coverage literal can be true", () => {
    for (const id of YAML_IDS) expect(i.gate.blockers.some((b) => b.startsWith(`NOT_PERFORMED:${id}:`)), id).toBe(true);
    expect(i.gate).toMatchObject({ complete_endpoint_verification: false, complete_configuration_coverage: false, clean: false });
    expect(i.inventory.contracts.filter((c) => c.status === "NOT_PERFORMED").map((c) => c.path)).toEqual(["api/openapi.yaml", "api/quoted.yml"]);
  });

  it("a repository without YAML gets none of these analyses", () => {
    const n = inv({ "src/app.ts": "export const x = 1;\n" });
    for (const id of YAML_IDS) expect(analysis(n, id)).toBeUndefined();
    expect(n.gate.complete_configuration_coverage).toBe(false);
  });
});

const fixtureYaml: Record<string, true> = Object.fromEntries([
  "api/openapi.yaml", "api/quoted.yml", ".github/workflows/ci.yml", ".gitlab-ci.yml", "docker-compose.yml", "k8s/ingress.yaml",
  "serverless.yml", "config/settings.yaml", "pnpm-lock.yaml",
].map((p) => [p, true]));
