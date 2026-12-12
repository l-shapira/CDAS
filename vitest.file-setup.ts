import { afterAll } from "vitest";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { isAbsolute, join, relative } from "node:path";

const runRoot = process.env.CDAS_TEST_RUN_ROOT;
if (!runRoot || !isAbsolute(runRoot)) throw new Error("global setup must select an absolute test run directory");
const fileRoot = mkdtempSync(join(runRoot, "file-"));
process.env.CDAS_TEST_TEMP_ROOT = fileRoot;
process.env.CDAS_TEMP_DIR = fileRoot;
process.env.TEMP = fileRoot;
process.env.TMP = fileRoot;
process.env.TMPDIR = fileRoot;
const persistentIntegrationCache = process.env.CDAS_INTEGRATION === "1" ? process.env.CDAS_TEST_PERSISTENT_CACHE_ROOT : undefined;
if (persistentIntegrationCache) {
  if (!isAbsolute(persistentIntegrationCache)) throw new Error("CDAS_TEST_PERSISTENT_CACHE_ROOT must be absolute");
  process.env.CDAS_CACHE_ROOT = persistentIntegrationCache;
} else {
  process.env.CDAS_CACHE_ROOT = join(fileRoot, "cache");
}
process.env.CDAS_REPORTS_DIR = join(fileRoot, "reports");
mkdirSync(process.env.CDAS_CACHE_ROOT, { recursive: true });

afterAll(() => {
  const rel = relative(runRoot, fileRoot);
  if (!rel || isAbsolute(rel) || rel.startsWith("..")) throw new Error("test cleanup escaped its run directory");
  if (existsSync(fileRoot) && !lstatSync(fileRoot).isSymbolicLink()) rmSync(fileRoot, { recursive: true, force: true });
}, 60000);
