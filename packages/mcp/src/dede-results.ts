/** Application result evaluation belongs to CDAS, never to the DEDE package. */
import type { Command, Observation } from "@cdas/dede";
import type { SandboxResult } from "@cdas/runner";

export function dedeHostResults(command: Command, run: Pick<SandboxResult, "outcome" | "exit_code" | "stdout"> & Partial<Pick<SandboxResult, "stderr">>): Observation["hostResults"] {
  const reference = command.parser.status === "available" ? { status: "available" as const, value: { id: command.parser.value.id, version: command.parser.value.version, format: command.parser.value.format } } : command.parser;
  if (!command.purpose.startsWith("test")) return { status: "absent", reason: "Non-test action has no application test verdict" };
  const unavailable = (verdict: string): Observation["hostResults"] => ({ status: "available", value: { authority: "CDAS", verdict, discovered: null, executed: null, passed: null, failed: null, skipped: null, parser: reference, complete: false, individual: [] } });
  if (command.parser.status !== "available") return unavailable("parser-unavailable");
  if (run.outcome !== "EXITED") return unavailable(run.outcome === "OUTPUT_LIMIT" ? "incomplete-report" : "execution-incomplete");
  const parser = command.parser.value;
  if (["cdas-python-harness", "cdas-node-harness", "ctest-console"].includes(parser.id)) {
    const pattern = parser.id === "cdas-python-harness" ? /^\[cdas-test-harness\] Summary: (\d+) passed, (\d+) failed, (\d+) skipped\/xfail\.\s*$/gm
      : parser.id === "cdas-node-harness" ? /^\[cdas-test-harness\] Completed (\d+) verification check\(s\) successfully\.\s*$/gm
        : /^(\d+)% tests passed, (\d+) tests failed out of (\d+)\s*$/gm;
    const matches = [...run.stdout.matchAll(pattern)];
    if (matches.length !== 1) return unavailable("parser-failure");
    const match = matches[0]!;
    const failed = Number(match[2] ?? 0), skipped = parser.id === "cdas-python-harness" ? Number(match[3]) : 0;
    const total = parser.id === "ctest-console" ? Number(match[3]) : Number(match[1]) + failed + skipped;
    const passed = total - failed - skipped;
    if (![failed, skipped, total, passed].every(n => Number.isSafeInteger(n) && n >= 0)) return unavailable("parser-failure");
    const individual = parser.id === "cdas-python-harness" ? [
      ...[...run.stdout.matchAll(/^\[cdas-test-harness\] PASS (.+::test_\w+)\r?$/gm)].map(row => ({ name: row[1]!, outcome: "passed" })),
      ...[...(run.stderr ?? "").matchAll(/^\[cdas-test-harness\] FAIL (.+::test_\w+): /gm)].map(row => ({ name: row[1]!, outcome: "failed" })),
    ] : [];
    if (individual.filter(test => test.outcome === "passed").length > passed || individual.filter(test => test.outcome === "failed").length > failed) return unavailable("parser-failure");
    return { status: "available", value: { authority: "CDAS", verdict: failed ? "assertion-failure" : run.exit_code !== 0 ? "process-failure" : total === 0 ? "zero-tests" : parser.id === "ctest-console" ? "passing-tests" : "passing-checks",
      discovered: total, executed: passed + failed, passed, failed, skipped, parser: reference, complete: true, individual } };
  }
  if (parser.id === "vstest-console") {
    const summaries = [...run.stdout.matchAll(/(?:Passed!|Failed!)\s*-\s*Failed:\s*(\d+),\s*Passed:\s*(\d+),\s*Skipped:\s*(\d+),\s*Total:\s*(\d+)/g)];
    if (!summaries.length) return unavailable("parser-failure");
    if (summaries.some(row => row.slice(1, 5).some(value => !Number.isSafeInteger(Number(value))))) return unavailable("parser-failure");
    const failed = summaries.reduce((sum, row) => sum + Number(row[1]), 0), passed = summaries.reduce((sum, row) => sum + Number(row[2]), 0);
    const skipped = summaries.reduce((sum, row) => sum + Number(row[3]), 0), total = summaries.reduce((sum, row) => sum + Number(row[4]), 0);
    if (![failed, passed, skipped, total, failed + passed + skipped].every(Number.isSafeInteger)) return unavailable("parser-failure");
    const complete = passed + failed + skipped === total;
    return { status: "available", value: { authority: "CDAS", verdict: !complete ? "incomplete-report" : failed ? "assertion-failure" : run.exit_code !== 0 ? "process-failure" : total === 0 ? "zero-tests" : "passing-tests", discovered: total, executed: passed + failed, passed, failed, skipped, parser: reference, complete, individual: [] } };
  }
  if (parser.id === "node-tap") {
    const number = (key: string) => { const matches = [...run.stdout.matchAll(new RegExp(`^# ${key} (\\d+)\\s*$`, "gm"))]; return matches.length ? Number(matches.at(-1)![1]) : null; };
    const total = number("tests"), passed = number("pass"), failed = number("fail"), skipped = number("skipped"), cancelled = number("cancelled"), todo = number("todo");
    if (total === null || passed === null || failed === null || skipped === null || cancelled === null || todo === null) return unavailable("parser-failure");
    const complete = passed + failed + skipped + cancelled + todo === total;
    const individual = [...run.stdout.matchAll(/^\s*(not ok|ok)\s+\d+\s+-\s+([^\r\n]+)/gm)].map(match => ({ name: match[2]!, outcome: /#\s*(SKIP|TODO)/i.test(match[2]!) ? "skipped" : match[1] === "not ok" ? "failed" : "passed" }));
    return { status: "available", value: { authority: "CDAS", verdict: !complete ? "incomplete-report" : failed ? "assertion-failure" : cancelled ? "cancelled-tests" : run.exit_code !== 0 ? "process-failure" : total === 0 ? "zero-tests" : "passing-tests", discovered: total, executed: total - skipped - todo - cancelled, passed, failed, skipped, parser: reference, complete, individual } };
  }
  if (parser.format.toLowerCase() === "json") {
    try {
      const value = JSON.parse(run.stdout) as Record<string, unknown>;
      const count = (key: string): number => { const result = value[key]; if (typeof result !== "number" || !Number.isSafeInteger(result) || result < 0) throw new Error("Missing count"); return result; };
      const total = count("numTotalTests"), passed = count("numPassedTests"), failed = count("numFailedTests"), skipped = count("numPendingTests");
      const complete = total === passed + failed + skipped;
      return { status: "available", value: { authority: "CDAS", verdict: !complete ? "incomplete-report" : failed ? "assertion-failure" : run.exit_code !== 0 ? "process-failure" : total === 0 ? "zero-tests" : "passing-tests", discovered: total, executed: passed + failed, passed, failed, skipped, parser: reference, complete, individual: [] } };
    } catch { return unavailable("parser-failure"); }
  }
  return unavailable("parser-unavailable");
}
