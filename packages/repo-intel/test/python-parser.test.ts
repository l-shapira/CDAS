import { describe, expect, it } from "vitest";
import { loadPythonParser } from "../src/python-parser.js";

describe("Python syntax parser artifacts", () => {
  it("loads the hash-locked grammar and parses Python syntax without executing it", async () => {
    const loaded = await loadPythonParser();
    expect(loaded.ok).toBe(true);
    if (!loaded.ok) return;
    expect(loaded.parser.identity.grammar).toMatchObject({ name: "tree-sitter-python", version: "0.25.0", abi: 15 });
    const tree = loaded.parser.parse("async def handler(request):\n    return eval(request)\n");
    expect(tree?.root.type).toBe("module");
    expect(tree?.root.hasError).toBe(false);
    expect(tree?.root.descendantsOfType("function_definition")).toHaveLength(1);
    tree?.delete();
  });

  it("preserves syntax failures in the parse tree", async () => {
    const loaded = await loadPythonParser();
    expect(loaded.ok).toBe(true);
    if (!loaded.ok) return;
    const tree = loaded.parser.parse("def broken(:\n    pass\n");
    expect(tree?.root.hasError).toBe(true);
    tree?.delete();
  });
});
