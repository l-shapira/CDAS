import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { z } from "zod";
import { sha256Hex, logSwallowed, readJsonBounded } from "@cdas/core";

/**
 * Stage 5B syntax foundation: tree-sitter-cpp (WASM grammar) loaded by web-tree-sitter (WASM runtime).
 * Parse-only: a concrete syntax tree of the text handed over. No preprocessor, no compilation, no include
 * resolution, no execution of reviewed code. The runtime and grammar are hash-locked
 * (`tools/cdas-treesitter-cpp/artifacts.lock.json`); any mismatch or load failure makes the parser unavailable and the
 * caller reports NOT_PERFORMED with the reason, never an empty result.
 */

const LockSchema = z.object({
  schema: z.literal("cdas.treesitter_artifacts.v1"),
  grammar: z.object({ package: z.string(), version: z.string(), file: z.string(), sha256: z.string(), abi: z.number().int(), license: z.string() }),
  runtime: z.object({ package: z.string(), version: z.string(), license: z.string(), files: z.record(z.string(), z.string()) }),
});
export type ParserLock = z.infer<typeof LockSchema>;

export interface CppParserIdentity {
  runtime: { name: string; version: string; sha256: Record<string, string> };
  grammar: { name: string; version: string; sha256: string; abi: number };
}

/** Minimal structural view of a syntax node (only what CDAS extraction uses). */
export interface SyntaxNode {
  readonly type: string;
  readonly text: string;
  readonly startIndex: number;
  readonly endIndex: number;
  readonly isMissing: boolean;
  readonly isError: boolean;
  readonly hasError: boolean;
  readonly parent: SyntaxNode | null;
  readonly children: SyntaxNode[];
  readonly namedChildren: SyntaxNode[];
  readonly nextNamedSibling: SyntaxNode | null;
  childForFieldName(name: string): SyntaxNode | null;
  descendantsOfType(types: string | string[]): SyntaxNode[];
}

export interface CppTree {
  readonly root: SyntaxNode;
  delete(): void;
}

export interface CppParser {
  readonly identity: CppParserIdentity;
  parse(text: string): CppTree | null;
  dispose(): void;
}

export function treeSitterDir(env: NodeJS.ProcessEnv = process.env): string {
  const set = env.CDAS_TREESITTER_CPP_DIR;
  if (set !== undefined && set !== "") return set;
  return join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "tools", "cdas-treesitter-cpp");
}

export type ParserLoad = { ok: true; parser: CppParser } | { ok: false; reason: string };

let cached: Promise<ParserLoad> | null = null;
let cachedKey = "";

/** Load (once per directory) the hash-locked parser. Never throws: failure is a value with a reason. */
export function loadCppParser(env: NodeJS.ProcessEnv = process.env): Promise<ParserLoad> {
  const dir = treeSitterDir(env);
  if (cached !== null && cachedKey === dir) return cached;
  cachedKey = dir;
  cached = doLoad(dir);
  return cached;
}

async function doLoad(dir: string): Promise<ParserLoad> {
  try {
    const lock = LockSchema.parse(readJsonBounded(join(dir, "artifacts.lock.json")));
    const rtJs = fileURLToPath(import.meta.resolve("web-tree-sitter"));
    const rtDir = dirname(rtJs);
    const rtWasm = join(rtDir, "web-tree-sitter.wasm");
    const grammarPath = join(dir, lock.grammar.file);
    const bytes = { js: readFileSync(rtJs), wasm: readFileSync(rtWasm), grammar: readFileSync(grammarPath) };
    const got = { "web-tree-sitter.js": sha256Hex(bytes.js), "web-tree-sitter.wasm": sha256Hex(bytes.wasm) };
    for (const [f, want] of Object.entries(lock.runtime.files)) {
      if ((got as Record<string, string>)[f] !== want) return { ok: false, reason: `runtime artifact ${f} does not match the hash lock (expected ${want}, got ${(got as Record<string, string>)[f] ?? "absent"})` };
    }
    const gSha = sha256Hex(bytes.grammar);
    if (gSha !== lock.grammar.sha256) return { ok: false, reason: `grammar ${lock.grammar.file} does not match the hash lock (expected ${lock.grammar.sha256}, got ${gSha})` };
    const pkg = readJsonBounded(join(rtDir, "package.json")) as { version?: string };
    if (pkg.version !== lock.runtime.version) return { ok: false, reason: `web-tree-sitter ${pkg.version ?? "?"} is installed, lock says ${lock.runtime.version}` };
    const mod = (await import(/* @vite-ignore */ pathToFileURL(rtJs).href)) as typeof import("web-tree-sitter");
    await mod.Parser.init({ locateFile: (name: string) => join(rtDir, name) });
    const language = await mod.Language.load(new Uint8Array(bytes.grammar));
    if (language.abiVersion !== lock.grammar.abi) return { ok: false, reason: `grammar ABI ${language.abiVersion} differs from the locked ${lock.grammar.abi}` };
    const parser = new mod.Parser();
    parser.setLanguage(language);
    const identity: CppParserIdentity = {
      runtime: { name: lock.runtime.package, version: lock.runtime.version, sha256: { ...got } },
      grammar: { name: lock.grammar.package, version: lock.grammar.version, sha256: gSha, abi: language.abiVersion },
    };
    return {
      ok: true,
      parser: {
        identity,
        parse(text: string): CppTree | null {
          const t = parser.parse(text);
          if (t === null) return null;
          return { root: t.rootNode as unknown as SyntaxNode, delete: () => t.delete() };
        },
        dispose: () => { /* parser is shared for the process lifetime; trees are deleted by callers */ },
      },
    };
  } catch (e) { logSwallowed("cpp_parser.parse_failed", e, {}, "INFO");
    return { ok: false, reason: `C++ parser unavailable: ${e instanceof Error ? e.message : String(e)}` };
  }
}
