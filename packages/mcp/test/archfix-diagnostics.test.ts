import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterAll, expect, it } from "vitest";
import { logSwallowed, setDefaultLogger } from "@cdas/core";
import { dockerCheckedRunAsync, discoverDocker, dockerExec } from "@cdas/runner";
import { classifyResult } from "../src/report-builder.js";
import { testTempRoot } from "../../store/test/helpers.js";

it.each(["SKIPPED", "NOT_TESTED", "NOT_PERFORMED"])("L07 %s cannot become a completed/passed test result", (status) => {
  expect(classifyResult("cdas_test", { status, reasons: ["controlled unavailable prerequisite"] }, false).status).toBe("INCOMPLETE");
  expect(classifyResult("cdas_test", { status: "EXECUTED", commands: [{ outcome: status }] }, false).status).toBe("INCOMPLETE");
});
const root = mkdtempSync(join(testTempRoot(import.meta.url), "diagnostics-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const daemon = await dockerExec(discoverDocker(), ["info", "--format", "{{.OSType}}"]);
it.skipIf(process.env.CDAS_INTEGRATION !== "1" || daemon.stdout.trim() !== "linux")("L09 failing real Docker output and secret-bearing arguments stay out of ordinary and persisted diagnostics", async () => {
  const file = join(root, "diagnostics.jsonl");
  const events: unknown[] = [];
  const secret = "archfix-unregistered-output-secret-123456";
  setDefaultLogger({ event: (event, fields, level) => { const r = { event, fields, level }; events.push(r); appendFileSync(file, `${JSON.stringify(r)}\n`); } });
  try {
    let error: Error | null = null;
    try {
      await dockerCheckedRunAsync(["run", "--rm", "--network=none", "--env", `CDAS_TEST_TOKEN=${secret}`, "node@sha256:6449e19d8184d84062525b6a7524def03146c2cb04a7f08b076680d0e8e4240a", "node", "-e", "process.stderr.write(process.env.CDAS_TEST_TOKEN);process.exit(1)"], undefined, 30_000);
    } catch (e) { error = e as Error; logSwallowed("acceptance.docker_failure", e, {}, "ERROR"); }
    expect(error).not.toBeNull();
    expect(error!.message).not.toContain(secret);
    expect(JSON.stringify(events)).not.toContain(secret);
    expect(readFileSync(file, "utf8")).not.toContain(secret);
    expect(events.some((e) => (e as { level: string }).level === "ERROR")).toBe(true);
  } finally { setDefaultLogger({ event: () => {} }); }
}, 60_000);
