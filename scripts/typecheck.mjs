import { mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const tempRoot = process.env.CDAS_TEMP_DIR;
if (!tempRoot || !ts.sys.directoryExists(tempRoot) || !ts.sys.resolvePath(tempRoot).match(/^(?:[A-Za-z]:[\\/]|\/)/)) {
  console.error("typecheck: CDAS_TEMP_DIR must be set to an existing absolute user-selected temp directory before starting Node");
  process.exit(2);
}
const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const cache = join(tempRoot, "typescript-build-info");
mkdirSync(cache, { recursive: true });
const host = ts.createSolutionBuilderHost();
host.getParsedCommandLine = (fileName) => {
  const parseHost = {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic: (diagnostic) => host.onUnRecoverableConfigFileDiagnostic?.(diagnostic),
  };
  const parsed = ts.getParsedCommandLineOfConfigFile(fileName, {}, parseHost);
  if (!parsed) return parsed;
  const project = ts.sys.resolvePath(dirname(fileName)).replace(/[\\/]+/g, "_").replace(/[^A-Za-z0-9_.-]/g, "_");
  parsed.options.tsBuildInfoFile = join(cache, `${project}.tsbuildinfo`);
  return parsed;
};
const builder = ts.createSolutionBuilder(host, [join(repo, "tsconfig.json")], { verbose: false });
process.exitCode = builder.build();
