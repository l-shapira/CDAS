import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { z } from "zod";
import { sha256Hex, logSwallowed, readJsonBounded } from "@cdas/core";

/**
 * Read-only Python syntax parser. Tree-sitter only returns syntax structure; it never imports or executes
 * repository code. All artifacts are hash locked and any failure is returned to callers for NOT_PERFORMED.
 */
const LockSchema = z.object({
  schema: z.literal("cdas.treesitter_artifacts.v1"),
  grammar: z.object({ package: z.string(), version: z.string(), file: z.string(), sha256: z.string(), abi: z.number().int(), license: z.string(), license_file: z.string(), license_sha256: z.string() }),
  runtime: z.object({ package: z.string(), version: z.string(), files: z.record(z.string(), z.string()) }),
});

export interface PythonSyntaxNode {
  readonly type: string;
  readonly text: string;
  readonly startIndex: number;
  readonly endIndex: number;
  readonly startPosition: { row: number; column: number };
  readonly endPosition: { row: number; column: number };
  readonly isMissing: boolean;
  readonly isError: boolean;
  readonly hasError: boolean;
  readonly parent: PythonSyntaxNode | null;
  readonly children: PythonSyntaxNode[];
  readonly namedChildren: PythonSyntaxNode[];
  readonly nextNamedSibling: PythonSyntaxNode | null;
  childForFieldName(name: string): PythonSyntaxNode | null;
  descendantsOfType(types: string | string[]): PythonSyntaxNode[];
}
export interface PythonSyntaxTree { readonly root: PythonSyntaxNode; delete(): void }
export interface PythonParserIdentity {
  runtime: { name: string; version: string; sha256: Record<string, string> };
  grammar: { name: string; version: string; sha256: string; abi: number };
}
export interface PythonParser {
  readonly identity: PythonParserIdentity;
  parse(text: string): PythonSyntaxTree | null;
}
export type PythonParserLoad = { ok: true; parser: PythonParser } | { ok: false; reason: string };

export function pythonTreeSitterDir(env: NodeJS.ProcessEnv = process.env): string {
  return env.CDAS_TREESITTER_PYTHON_DIR || join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "tools", "cdas-treesitter-python");
}

let cached: Promise<PythonParserLoad> | null = null;
let cachedDir = "";
export function loadPythonParser(env: NodeJS.ProcessEnv = process.env): Promise<PythonParserLoad> {
  const dir = pythonTreeSitterDir(env);
  if (cached !== null && cachedDir === dir) return cached;
  cachedDir = dir;
  cached = doLoad(dir);
  return cached;
}

async function doLoad(dir: string): Promise<PythonParserLoad> {
  try {
    const lock = LockSchema.parse(readJsonBounded(join(dir, "artifacts.lock.json")));
    const licenseSha = sha256Hex(readFileSync(join(dir, lock.grammar.license_file)));
    if (licenseSha !== lock.grammar.license_sha256) return { ok: false, reason: "Python grammar license file does not match the artifact lock" };
    const rtJs = fileURLToPath(import.meta.resolve("web-tree-sitter"));
    const rtDir = dirname(rtJs);
    const rtWasm = join(rtDir, "web-tree-sitter.wasm");
    const bytes = { js: readFileSync(rtJs), wasm: readFileSync(rtWasm), grammar: readFileSync(join(dir, lock.grammar.file)) };
    const got = { "web-tree-sitter.js": sha256Hex(bytes.js), "web-tree-sitter.wasm": sha256Hex(bytes.wasm) };
    for (const [file, expected] of Object.entries(lock.runtime.files)) {
      if (got[file as keyof typeof got] !== expected) return { ok: false, reason: `Python parser runtime artifact ${file} differs from its hash lock` };
    }
    const grammarSha = sha256Hex(bytes.grammar);
    if (grammarSha !== lock.grammar.sha256) return { ok: false, reason: "Python grammar differs from its hash lock" };
    const runtimePackage = readJsonBounded(join(rtDir, "package.json")) as { version?: string };
    if (runtimePackage.version !== lock.runtime.version) return { ok: false, reason: `web-tree-sitter ${runtimePackage.version ?? "?"} differs from the Python parser runtime lock` };
    const mod = (await import(/* @vite-ignore */ pathToFileURL(rtJs).href)) as typeof import("web-tree-sitter");
    await mod.Parser.init({ locateFile: (name: string) => join(rtDir, name) });
    const language = await mod.Language.load(new Uint8Array(bytes.grammar));
    if (language.abiVersion !== lock.grammar.abi) return { ok: false, reason: `Python grammar ABI ${language.abiVersion} differs from locked ABI ${lock.grammar.abi}` };
    const parser = new mod.Parser();
    parser.setLanguage(language);
    const identity: PythonParserIdentity = {
      runtime: { name: lock.runtime.package, version: lock.runtime.version, sha256: got },
      grammar: { name: lock.grammar.package, version: lock.grammar.version, sha256: grammarSha, abi: language.abiVersion },
    };
    return { ok: true, parser: { identity, parse: (text) => {
      const tree = parser.parse(text);
      return tree === null ? null : { root: tree.rootNode as unknown as PythonSyntaxNode, delete: () => tree.delete() };
    } } };
  } catch (e) { logSwallowed("python_parser.mod_failed", e, {}, "INFO");
    return { ok: false, reason: `Python parser unavailable: ${e instanceof Error ? e.message : String(e)}` };
  }
}
