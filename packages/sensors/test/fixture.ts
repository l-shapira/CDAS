import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { computeBinding, type ScopeSpec, type SourceBinding } from "@cdas/store";
import { builtinRegistry, declaredTools, WINDOWS_INHERITED_ENV, type SensorRegistry } from "../src/index.js";
import { fixtureRepo, TEMP_ROOT } from "../../store/test/helpers.js";

export { fixtureRepo, git, tempDir, write } from "../../store/test/helpers.js";

const CDAS = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

/** The child environment: bound into the subject, and the only environment tools see. */
export const ENV: Record<string, string> = {
  // Declared explicitly: on Windows these would otherwise be inherited from the test process (see implicitEnv).
  ...Object.fromEntries(WINDOWS_INHERITED_ENV.flatMap((n) => (process.env[n] !== undefined ? [[n, process.env[n]!]] : []))),
  TEMP: TEMP_ROOT, TMP: TEMP_ROOT,
};
export const SCOPE: ScopeSpec = { allow: ["**"], deny: [], tools: ["eslint", "typescript"] };
export const MODE = "SOURCE_PLUS_LOCAL_EXECUTION" as const;

/** Link CDAS's own installed copy of a tool into the fixture's node_modules (junction: no admin rights needed). */
export function linkTool(root: string, pkg: string): void {
  mkdirSync(join(root, "node_modules"), { recursive: true });
  symlinkSync(join(CDAS, "node_modules", pkg), join(root, "node_modules", pkg), "junction");
}

/** A fake tool package whose bin is `script` (to simulate timeouts, garbage output, crashes). */
export function fakeTool(root: string, pkg: string, bin: string, script: string, version = "0.0.0-fake"): void {
  const dir = join(root, "node_modules", pkg);
  mkdirSync(join(dir, "bin"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: pkg, version, bin: { [bin]: `./bin/${bin}.js` } }));
  writeFileSync(join(dir, "bin", `${bin}.js`), script);
}

export const ESLINT_CONFIG = `import tseslint from "typescript-eslint";
export default [
  { files: ["**/*.ts"], languageOptions: { parser: tseslint.parser } },
  { rules: { "no-unused-vars": "error", "no-console": "warn" } },
];
`;
export const TSCONFIG = '{ "compilerOptions": { "strict": true, "noEmit": true, "types": [], "skipLibCheck": true }, "include": ["src"] }\n';

/** Committed repo with node_modules ignored, so tools are never part of the bound subject. */
export function repo(files: Record<string, string>, tools: readonly ("eslint" | "typescript")[] = ["eslint", "typescript"]): string {
  const root = fixtureRepo({ ".gitignore": "node_modules/\n", ...files });
  for (const t of tools) linkTool(root, t);
  // The fixture's ESLint config imports the TS parser, as real TS repos do.
  if (tools.includes("eslint")) linkTool(root, "typescript-eslint");
  return root;
}

export function bind(root: string, registry: SensorRegistry = builtinRegistry(), over: { scope?: ScopeSpec; tools?: { name: string; version: string }[] } = {}): SourceBinding {
  return computeBinding({
    root, scope: over.scope ?? SCOPE, env: ENV,
    components: { rule_set: registry.hash(), policy: "policy", context: "context", config: "config" },
    tools: over.tools ?? declaredTools(root, registry),
  });
}
