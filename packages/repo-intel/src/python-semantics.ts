import { posix } from "node:path";
import { loadPythonParser, type PythonSyntaxNode } from "./python-parser.js";

const MAX_FILES = 256;
const MAX_SOURCE_BYTES = 256 * 1024;
const MAX_CHAIN = 24;
const IDENTIFIER = /^[A-Za-z_]\w*$/;
const QUALIFIED = /^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$/;

export interface PythonSemanticSource { path: string; project: string | null; root: string | null; text: string | null }
interface FunctionRef { path: string; symbol: string; line: number }
interface Expression { name: string; args?: string[] }
interface FunctionFact { ref: FunctionRef; parameters: string[]; returned: Expression | null }
interface ModuleFacts { id: string; path: string; project: string; imports: Map<string, string>; functions: Map<string, FunctionFact> }

function collectFunction(node: PythonSyntaxNode, path: string): FunctionFact | null {
  const name = node.childForFieldName("name")?.text;
  const parameters = node.childForFieldName("parameters")?.namedChildren.map(parameter => parameter.text) ?? [];
  if (!name || !IDENTIFIER.test(name)) return null;
  const body = node.childForFieldName("body")?.namedChildren.filter(statement => statement.type !== "comment") ?? [];
  const expression = body.length === 1 && body[0]?.type === "return_statement" ? body[0].namedChildren[0] : undefined;
  let returned: Expression | null = null;
  // Limit parameter forwarding to plain positional functions with one
  // return statement. Other functions stay in the coverage denominator.
  if (!parameters.every(parameter => IDENTIFIER.test(parameter)) || new Set(parameters).size !== parameters.length || /^\s*async\b/.test(node.text)) {
    return { ref: { path, symbol: name, line: node.startPosition.row + 1 }, parameters, returned };
  }
  if (expression?.type === "identifier") returned = { name: expression.text };
  if (expression?.type === "call") {
    const target = expression.childForFieldName("function")?.text ?? "";
    const args = expression.childForFieldName("arguments")?.namedChildren ?? [];
    if (QUALIFIED.test(target) && args.every(arg => arg.type === "identifier" || ["integer", "float", "string", "none", "true", "false"].includes(arg.type))) {
      returned = { name: target, args: args.map(arg => arg.text) };
    }
  }
  return { ref: { path, symbol: name, line: node.startPosition.row + 1 }, parameters, returned };
}

function collectModule(root: PythonSyntaxNode, source: PythonSemanticSource, moduleName: string): ModuleFacts | null {
  const imports = new Map<string, string>();
  const functions = new Map<string, FunctionFact>();
  for (const node of root.namedChildren) {
    if (node.type === "comment") continue;
    if (node.type === "expression_statement" && node.namedChildren[0]?.type === "string") continue;
    if (node.type === "function_definition") {
      const func = collectFunction(node, source.path);
      if (!func || functions.has(func.ref.symbol) || imports.has(func.ref.symbol)) return null;
      functions.set(func.ref.symbol, func);
      continue;
    }
    // A module that assigns, decorates or otherwise executes arbitrary code
    // at import time can change bindings. Do not infer a stable call target.
    if (node.type !== "import_statement" && node.type !== "import_from_statement") return null;
    const prefix = node.childForFieldName("module_name");
    const exported = node.namedChildren.filter(child => child.startIndex !== prefix?.startIndex);
    const packageName = source.path.endsWith("/__init__.py") || source.path === "__init__.py" ? moduleName : moduleName.split(".").slice(0, -1).join(".");
    const rawPrefix = prefix?.text ?? "";
    const relative = /^(\.+)(.*)$/.exec(rawPrefix);
    const packageParts = packageName.split(".").filter(Boolean);
    if (relative && relative[1]!.length > packageParts.length) return null;
    const parent = relative ? [...packageParts.slice(0, packageParts.length - relative[1]!.length + 1), relative[2]].filter(Boolean).join(".") : rawPrefix;
    if (prefix && !QUALIFIED.test(parent)) return null;
    for (const entry of exported) {
      const target = entry.type === "aliased_import" ? entry.childForFieldName("name")?.text : entry.text;
      const alias = entry.type === "aliased_import" ? entry.childForFieldName("alias")?.text : target?.split(".")[0];
      if (!target || !QUALIFIED.test(target) || !alias || imports.has(alias) || functions.has(alias)) return null;
      imports.set(alias, prefix ? parent + "." + target : entry.type === "aliased_import" ? target : alias);
    }
  }
  const project = source.project!;
  return { id: project + ":" + moduleName, project, path: source.path, imports, functions };
}

/** Static, source-bound observations of explicit repository bindings and
 * straight-line argument forwarding. Parsing never imports or executes code. */
export async function analyzePythonSemantics(sources: readonly PythonSemanticSource[]) {
  const parser = await loadPythonParser();
  const modules = new Map<string, ModuleFacts>();
  const ambiguous = new Set<string>();
  const uncovered: Array<{ path: string; reason: string }> = [];
  for (const [index, source] of sources.entries()) {
    const reason = !parser.ok ? "ANALYZER_UNAVAILABLE" : index >= MAX_FILES ? "ANALYSIS_LIMIT"
      : !source.path.endsWith(".py") ? "UNSUPPORTED_SOURCE_KIND" : source.text === null ? "SOURCE_UNAVAILABLE"
        : source.root === null || source.project === null ? "MISSING_UNIQUE_PROJECT_OWNERSHIP"
          : Buffer.byteLength(source.text, "utf8") > MAX_SOURCE_BYTES ? "ANALYSIS_LIMIT" : null;
    if (reason) { uncovered.push({ path: source.path, reason }); continue; }
    if (!parser.ok || source.text === null || source.root === null) continue;
    const relative = posix.relative(source.root, source.path);
    const name = relative.replace(/\/__init__\.py$/, "").replace(/\.py$/, "").replaceAll("/", ".");
    if (!QUALIFIED.test(name)) { uncovered.push({ path: source.path, reason: "UNSUPPORTED_MODULE_PATH" }); continue; }
    const tree = parser.parser.parse(source.text);
    if (!tree) { uncovered.push({ path: source.path, reason: "PARSER_ERROR" }); continue; }
    try {
      if (tree.root.hasError) { uncovered.push({ path: source.path, reason: "PARSE_ERROR" }); continue; }
      const collected = collectModule(tree.root, source, name);
      if (!collected) { uncovered.push({ path: source.path, reason: "DYNAMIC_OR_UNSUPPORTED_MODULE_BINDINGS" }); continue; }
      const prior = modules.get(collected.id);
      if (prior) {
        uncovered.push({ path: prior.path, reason: "AMBIGUOUS_MODULE" }, { path: source.path, reason: "AMBIGUOUS_MODULE" });
        modules.delete(collected.id);
        ambiguous.add(collected.id);
      } else if (ambiguous.has(collected.id)) uncovered.push({ path: source.path, reason: "AMBIGUOUS_MODULE" });
      else modules.set(collected.id, collected);
    } finally { tree.delete(); }
  }
  function target(module: ModuleFacts, func: FunctionFact, name: string) {
    const [head, ...rest] = name.split(".");
    if (!head || func.parameters.includes(head)) return;
    const imported = module.imports.get(head);
    if (!imported) {
      const local = rest.length === 0 ? module.functions.get(head) : undefined;
      return local ? { module, func: local } : undefined;
    }
    const qualified = [imported, ...rest].join(".");
    const separator = qualified.lastIndexOf(".");
    if (separator < 0) return;
    const destination = modules.get(module.project + ":" + qualified.slice(0, separator));
    const callee = destination?.functions.get(qualified.slice(separator + 1));
    if (destination && callee) return { module: destination, func: callee };
  }
  const calls: Array<{ from: FunctionRef; to: FunctionRef }> = [];
  const forwarding: Array<{ function: FunctionRef; parameter: string; through: FunctionRef[] }> = [];
  const unresolved: Array<{ function: FunctionRef; reason: string }> = [];
  for (const module of modules.values()) for (const func of module.functions.values()) {
    let current = { module, func };
    const visited = new Set<FunctionFact>();
    const chain: FunctionRef[] = [];
    // Map each callee parameter to a parameter of the original function.
    let origin = new Map(func.parameters.map(parameter => [parameter, parameter]));
    let traced = false;
    while (current.func.returned && visited.size < MAX_CHAIN && !visited.has(current.func)) {
      visited.add(current.func);
      const expression = current.func.returned;
      if (!expression.args) {
        const parameter = origin.get(expression.name);
        if (parameter) { traced = true; forwarding.push({ function: func.ref, parameter, through: chain }); }
        break;
      }
      const next = target(current.module, current.func, expression.name);
      if (!next || next.func.parameters.length !== expression.args.length) break;
      if (chain.length === 0) calls.push({ from: func.ref, to: next.func.ref });
      const args = expression.args;
      const previous = origin;
      origin = new Map(next.func.parameters.flatMap((parameter, index) => {
        const from = previous.get(args[index]!);
        return from ? [[parameter, from] as const] : [];
      }));
      chain.push(next.func.ref);
      current = next;
    }
    if (!traced) {
      unresolved.push({ function: func.ref, reason: "Return expression does not yield a supported, resolved parameter flow" });
    }
  }
  return {
    schema: "cdas.python_semantic_observations.v1", analyzer: parser.ok ? { syntax: parser.parser.identity.grammar, method: "repository-imports-and-positional-return-forwarding" } : null,
    eligible_units: sources.length, processed_units: modules.size,
    imports: [...modules.values()].flatMap(module => [...module.imports].map(([alias, name]) => ({
      path: module.path, alias, name,
      resolved_path: modules.get(module.project + ":" + name)?.path ?? modules.get(module.project + ":" + name.split(".").slice(0, -1).join("."))?.path ?? null,
    }))),
    calls, forwarding, uncovered, unresolved,
    limits: ["Only direct repository modules and explicit same-project imports are resolved", "Only single-return positional functions are followed", "No dynamic dispatch, control-flow, runtime import behavior or exploitability is established"],
  };
}
