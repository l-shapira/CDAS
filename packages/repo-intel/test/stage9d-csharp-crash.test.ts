import { describe, expect, it, vi } from "vitest";
import { runInventory, type Inventory } from "../src/index.js";
import { repoOf5 } from "./fixtures.js";

vi.setConfig({ testTimeout: 120000 });

describe("Stage 9d Step 7: Static C# crash & file-parsing rules", () => {
  const overlay = (files: Record<string, string>): Inventory => runInventory(repoOf5("csharp-aspnet", files)).inventory;
  const rulesOf = (i: Inventory, ruleId: string) => i.csharp!.rules.filter((r) => r.rule_id === ruleId);

  describe("CDAS-CS-CRASH-ASYNC-VOID (CRASH-001)", () => {
    it("reports async void methods and local functions with exception-handling context as STATICALLY_CONFIRMED without claiming runtime crash is proven", () => {
      const i = overlay({
        "src/Api/Crash/AsyncVoidSample.cs": [
          "using System;",
          "using System.Threading.Tasks;",
          "namespace Api.Crash;",
          "public class AsyncVoidSample",
          "{",
          "    // 1. async void method with no try-catch",
          "    public async void FireAndForgetNoCatch()",
          "    {",
          "        await Task.Delay(1);",
          "        throw new Exception(\"boom\");",
          "    }",
          "",
          "    // 2. async void method with enclosing top-level try-catch",
          "    public async void FireWithCatch()",
          "    {",
          "        try",
          "        {",
          "            await Task.Delay(1);",
          "        }",
          "        catch (Exception ex)",
          "        {",
          "            Console.WriteLine(ex);",
          "        }",
          "    }",
          "",
          "    // 3. async void expression-bodied method",
          "    public async void ExpressionBodied() => await Task.Delay(1);",
          "",
          "    // 4. async Task method (should NOT trigger)",
          "    public async Task SafeAsync()",
          "    {",
          "        await Task.Delay(1);",
          "    }",
          "",
          "    // 5. async void local function",
          "    public void Container()",
          "    {",
          "        async void LocalHandler()",
          "        {",
          "            await Task.Delay(1);",
          "        }",
          "        LocalHandler();",
          "    }",
          "}",
        ].join("\n"),
      });

      const findings = rulesOf(i, "CDAS-CS-CRASH-ASYNC-VOID").filter((r) => r.location.path === "src/Api/Crash/AsyncVoidSample.cs");
      expect(findings.length).toBe(4);

      for (const f of findings) {
        expect(f.status).toBe("STATICALLY_CONFIRMED");
        expect(f.message).toMatch(/static pattern only, runtime crash is not proven/);
        expect(f.message).toMatch(/exception-handling context:/);
      }

      const noCatch = findings.find((f) => f.symbol === "FireAndForgetNoCatch")!;
      expect(noCatch.message).toMatch(/no try-catch block present/);

      const withCatch = findings.find((f) => f.symbol === "FireWithCatch")!;
      expect(withCatch.message).toMatch(/enclosing top-level try-catch block catching all exceptions/);

      const exprBodied = findings.find((f) => f.symbol === "ExpressionBodied")!;
      expect(exprBodied.message).toMatch(/expression-bodied with no try-catch block/);

      const localFunc = findings.find((f) => f.symbol === "LocalHandler")!;
      expect(localFunc.message).toMatch(/async void local function/);
    });

    it("reports event subscriptions with async lambda handlers with exception-handling context", () => {
      const i = overlay({
        "src/Api/Crash/EventHandlerSample.cs": [
          "using System;",
          "using System.Threading.Tasks;",
          "namespace Api.Crash;",
          "public class EventHandlerSample",
          "{",
          "    public event EventHandler? SomethingHappened;",
          "    public void Register()",
          "    {",
          "        SomethingHappened += async (sender, args) =>",
          "        {",
          "            await Task.Delay(10);",
          "        };",
          "    }",
          "}",
        ].join("\n"),
      });

      const findings = rulesOf(i, "CDAS-CS-CRASH-ASYNC-VOID").filter((r) => r.location.path === "src/Api/Crash/EventHandlerSample.cs");
      expect(findings.length).toBe(1);
      expect(findings[0]!.status).toBe("STATICALLY_CONFIRMED");
      expect(findings[0]!.message).toMatch(/async lambda event handler subscribed to 'SomethingHappened'/);
      expect(findings[0]!.message).toMatch(/exception-handling context: no try-catch block present/);
      expect(findings[0]!.message).toMatch(/static pattern only, runtime crash is not proven/);
    });
  });

  describe("CDAS-CS-CRASH-PROCESS-TERMINATION (CRASH-002)", () => {
    it("reports Environment.Exit and Environment.FailFast and marks request-path association", () => {
      const i = overlay({
        "src/Api/Controllers/TermController.cs": [
          "using System;",
          "using Microsoft.AspNetCore.Mvc;",
          "namespace Api.Controllers;",
          "[ApiController]",
          "[Route(\"api/[controller]\")]",
          "public class TermController : ControllerBase",
          "{",
          "    [HttpPost(\"exit\")]",
          "    public IActionResult Terminate()",
          "    {",
          "        Environment.Exit(1);",
          "        return Ok();",
          "    }",
          "}",
        ].join("\n"),
        "src/Api/Crash/NonReqTerm.cs": [
          "using System;",
          "namespace Api.Crash;",
          "public class NonReqTerm",
          "{",
          "    public void Shutdown()",
          "    {",
          "        Environment.FailFast(\"fatal\");",
          "    }",
          "}",
        ].join("\n"),
      });

      const ctrlFindings = rulesOf(i, "CDAS-CS-CRASH-PROCESS-TERMINATION").filter((r) => r.location.path === "src/Api/Controllers/TermController.cs");
      expect(ctrlFindings.length).toBe(1);
      expect(ctrlFindings[0]!.status).toBe("STATICALLY_CONFIRMED");
      expect(ctrlFindings[0]!.message).toMatch(/request-path associated: controller 'TermController', action 'Terminate'/);

      const nonReqFindings = rulesOf(i, "CDAS-CS-CRASH-PROCESS-TERMINATION").filter((r) => r.location.path === "src/Api/Crash/NonReqTerm.cs");
      expect(nonReqFindings.length).toBe(1);
      expect(nonReqFindings[0]!.status).toBe("STATICALLY_CONFIRMED");
      expect(nonReqFindings[0]!.message).toMatch(/unassociated with request-handling path/);
    });
  });

  describe("CDAS-CS-CRASH-UNBOUNDED-STREAM-READ (CRASH-003/007)", () => {
    it("reports ReadToEnd without size bounds as UNRESOLVED and ignores bounded reads", () => {
      const i = overlay({
        "src/Api/Crash/StreamReadSample.cs": [
          "using System.IO;",
          "namespace Api.Crash;",
          "public class StreamReadSample",
          "{",
          "    public string ReadUnbounded(Stream stream)",
          "    {",
          "        using var reader = new StreamReader(stream);",
          "        return reader.ReadToEnd();",
          "    }",
          "    public string ReadBounded(Stream stream)",
          "    {",
          "        if (stream.Length > 1024) throw new InvalidDataException();",
          "        using var reader = new StreamReader(stream);",
          "        return reader.ReadToEnd();",
          "    }",
          "}",
        ].join("\n"),
      });

      const findings = rulesOf(i, "CDAS-CS-CRASH-UNBOUNDED-STREAM-READ").filter((r) => r.location.path === "src/Api/Crash/StreamReadSample.cs");
      expect(findings.length).toBe(1);
      expect(findings[0]!.status).toBe("UNRESOLVED");
      expect(findings[0]!.message).toMatch(/potentially unbounded stream read without identifiable syntactic size bounds/);
    });
  });

  describe("CDAS-CS-CRASH-RECURSION (CRASH-004)", () => {
    it("reports statically identifiable recursion, distinguishing UNRESOLVED guarded vs STATICALLY_CONFIRMED unguarded recursion", () => {
      const i = overlay({
        "src/Api/Crash/RecursionSample.cs": [
          "namespace Api.Crash;",
          "public class RecursionSample",
          "{",
          "    public int Factorial(int n)",
          "    {",
          "        if (n <= 1) return 1;",
          "        return n * Factorial(n - 1);",
          "    }",
          "    public void InfiniteRecursion()",
          "    {",
          "        InfiniteRecursion();",
          "    }",
          "}",
        ].join("\n"),
      });

      const findings = rulesOf(i, "CDAS-CS-CRASH-RECURSION").filter((r) => r.location.path === "src/Api/Crash/RecursionSample.cs");
      expect(findings.length).toBe(2);

      const factorial = findings.find((f) => f.symbol === "Factorial")!;
      expect(factorial.status).toBe("UNRESOLVED");
      expect(factorial.message).toMatch(/conditional branch present; base case condition not evaluated syntactically; unbounded recursion is not claimed/);

      const infinite = findings.find((f) => f.symbol === "InfiniteRecursion")!;
      expect(infinite.status).toBe("STATICALLY_CONFIRMED");
      expect(infinite.message).toMatch(/unconditional direct recursive call; no enclosing syntactic base case condition/);
    });

    it("does not report a same-named call on another object, type or base, or a call that fits only another overload", () => {
      const i = overlay({
        "src/Api/Crash/NotRecursion.cs": [
          "namespace Api.Crash;",
          "public class NotRecursion : Base",
          "{",
          "    private readonly System.IDisposable _inner;",
          "    public void Dispose() { _inner.Dispose(); }",
          "    public System.Threading.Tasks.Task<string> ReadAllTextAsync(string p) => System.IO.File.ReadAllTextAsync(p);",
          "    public override void Run() { base.Run(); }",
          "    public int List(string a) { return List(a, 0); }",
          "    public int List(string a, int b) { return b; }",
          "    public void Walk(NotRecursion child) { child.Walk(null); }",
          "    public int Both(string a, int b = 0) { return Both(a); }",
          "    public int Both(string a) { return 1; }",
          "}",
        ].join("\n"),
      });
      const findings = rulesOf(i, "CDAS-CS-CRASH-RECURSION").filter((r) => r.location.path === "src/Api/Crash/NotRecursion.cs");
      expect(findings.map((f) => f.symbol).sort()).toEqual(["Both", "Walk"]);
      for (const f of findings) expect(f.status).toBe("UNRESOLVED");
      expect(findings.find((f) => f.symbol === "Both")!.message).toMatch(/another 'Both' overload/);
      expect(findings.find((f) => f.symbol === "Walk")!.message).toMatch(/another instance whose declared type is this type/);
    });
  });

  describe("CDAS-CS-CRASH-DESERIALIZER (CRASH-008)", () => {
    it("reports BinaryFormatter, TypeNameHandling, and DtdProcessing as STATICALLY_CONFIRMED pattern findings", () => {
      const i = overlay({
        "src/Api/Crash/DeserializerSample.cs": [
          "using System.IO;",
          "using System.Runtime.Serialization.Formatters.Binary;",
          "using System.Xml;",
          "using Newtonsoft.Json;",
          "namespace Api.Crash;",
          "public class DeserializerSample",
          "{",
          "    public void UnsafeBinary(Stream stream)",
          "    {",
          "        var bf = new BinaryFormatter();",
          "        bf.Deserialize(stream);",
          "    }",
          "    public void UnsafeJson()",
          "    {",
          "        var settings = new JsonSerializerSettings();",
          "        settings.TypeNameHandling = TypeNameHandling.All;",
          "    }",
          "    public void UnsafeXml()",
          "    {",
          "        var xmlSettings = new XmlReaderSettings();",
          "        xmlSettings.DtdProcessing = DtdProcessing.Parse;",
          "    }",
          "}",
        ].join("\n"),
      });

      const findings = rulesOf(i, "CDAS-CS-CRASH-DESERIALIZER").filter((r) => r.location.path === "src/Api/Crash/DeserializerSample.cs");
      expect(findings.length).toBe(4);
      for (const f of findings) {
        expect(f.status).toBe("STATICALLY_CONFIRMED");
        expect(f.message).toMatch(/static pattern finding/);
      }
    });
  });

  describe("CDAS-CS-FILE-UNBOUNDED-READ (D5)", () => {
    it("reports File.ReadAllText / Bytes / Lines as UNRESOLVED unbounded read patterns", () => {
      const i = overlay({
        "src/Api/Crash/FileSample.cs": [
          "using System.IO;",
          "namespace Api.Crash;",
          "public class FileSample",
          "{",
          "    public void Read(string path)",
          "    {",
          "        var text = File.ReadAllText(path);",
          "        var bytes = File.ReadAllBytes(path);",
          "        var lines = File.ReadAllLines(path);",
          "    }",
          "}",
        ].join("\n"),
      });

      const findings = rulesOf(i, "CDAS-CS-FILE-UNBOUNDED-READ").filter((r) => r.location.path === "src/Api/Crash/FileSample.cs");
      expect(findings.length).toBe(3);
      for (const f of findings) {
        expect(f.status).toBe("UNRESOLVED");
        expect(f.message).toMatch(/static pattern reads entire file into memory without apparent size bounds/);
      }
    });
  });

  describe("CDAS-CS-CRASH-REGEX-TIMEOUT (CRASH-009)", () => {
    it("reports Regex without syntactic matchTimeout as UNRESOLVED, and accounts for global timeout when established", () => {
      const withoutGlobal = overlay({
        "src/Api/Crash/RegexSample.cs": [
          "using System;",
          "using System.Text.RegularExpressions;",
          "namespace Api.Crash;",
          "public class RegexSample",
          "{",
          "    public void TestRegex(string input)",
          "    {",
          "        // Without timeout -> UNRESOLVED",
          "        var r = new Regex(\"^foo.*\");",
          "        Regex.IsMatch(input, \"^bar.*\");",
          "",
          "        // With local timeout -> not flagged",
          "        var safeR = new Regex(\"^foo.*\", RegexOptions.None, TimeSpan.FromSeconds(2));",
          "        Regex.IsMatch(input, \"^bar.*\", RegexOptions.None, TimeSpan.FromSeconds(1));",
          "    }",
          "}",
        ].join("\n"),
      });

      const npFindings = rulesOf(withoutGlobal, "CDAS-CS-CRASH-REGEX-TIMEOUT").filter((r) => r.location.path === "src/Api/Crash/RegexSample.cs");
      expect(npFindings.length).toBe(2);
      for (const f of npFindings) {
        expect(f.status).toBe("UNRESOLVED");
        expect(f.message).toMatch(/potentially unbounded regex execution; timeout is not established locally or globally/);
      }

      // When global REGEX_DEFAULT_MATCH_TIMEOUT is established in sources, regex execution is bounded and not reported as unbounded:
      const withGlobal = overlay({
        "src/Api/Crash/RegexSample.cs": [
          "using System;",
          "using System.Text.RegularExpressions;",
          "namespace Api.Crash;",
          "public class RegexSample",
          "{",
          "    public void TestRegex(string input)",
          "    {",
          "        var r = new Regex(\"^foo.*\");",
          "        Regex.IsMatch(input, \"^bar.*\");",
          "    }",
          "}",
        ].join("\n"),
        "src/Api/Program.cs": [
          "using System;",
          "AppDomain.CurrentDomain.SetData(\"REGEX_DEFAULT_MATCH_TIMEOUT\", TimeSpan.FromSeconds(2));",
        ].join("\n"),
      });

      const passFindings = rulesOf(withGlobal, "CDAS-CS-CRASH-REGEX-TIMEOUT").filter((r) => r.location.path === "src/Api/Crash/RegexSample.cs");
      expect(passFindings.length).toBe(0);
    });
  });
});
