import { posix } from "node:path";

const nativePackages = [
  { name: "LIBPQ", port: "libpq", library: "pq libpq", windowsLibrary: /\/(?:lib)?pq\.lib$/i, include: /\/postgresql\/(?:[^/]+\/)*include\/?$/i, header: "libpq-fe.h", suffix: " PATH_SUFFIXES postgresql" },
  { name: "DUCKDB", port: "duckdb", library: "duckdb", windowsLibrary: /\/duckdb\.lib$/i, include: /\/duckdb(?:\/include)?\/?$/i, header: "duckdb.h", suffix: "" },
] as const;

/** Relocate literal CMake inputs against staged working-tree inputs and resolve known Linux libraries through the toolchain. */
export function adaptLinuxCmake(
  source: string,
  paths: ReadonlySet<string>,
  repoName: string,
): { source: string; replacements: string[]; unresolved: string[]; ports: string[] } {
  const replacements = new Set<string>();
  const unresolved = new Set<string>();
  const ports = new Set<string>();
  const directories = new Set<string>();
  for (const path of paths) {
    for (let dir = posix.dirname(path); dir !== "." && !directories.has(dir); dir = posix.dirname(dir)) directories.add(dir);
  }
  // Tokenize balanced command arguments so comments, bracket strings and nested expressions stay intact.
  const tokens = [...source.matchAll(/#\[(=*)\[[\s\S]*?\]\1\]|#[^\r\n]*|\[(=*)\[[\s\S]*?\]\2\]|"(?:\\[\s\S]|[^"\\])*"|[()]|[^\s()"#]+/g)];
  const edits: { start: number; end: number; text: string }[] = [];
  for (let i = 0; i < tokens.length - 1; i++) {
    const command = tokens[i]!;
    if (!/^\w+$/.test(command[0]) || tokens[i + 1]![0] !== "(") continue;
    const start = command.index!;
    const args: typeof tokens = [];
    let depth = 1;
    i += 2;
    for (; i < tokens.length; i++) {
      const token = tokens[i]!;
      if (token[0] === "(") depth++;
      if (token[0] === ")" && --depth === 0) break;
      if (depth === 1 && !token[0].startsWith("#")) args.push(token);
    }
    if (i === tokens.length) break;
    const name = command[0].toLowerCase();
    const copy = name === "add_custom_command" && args.length === 9 &&
      args[0]![0] === "TARGET" && args[2]![0] === "POST_BUILD" &&
      args.slice(3, 7).map((token) => token[0]).join(" ") === "COMMAND ${CMAKE_COMMAND} -E copy_if_different";
    if (copy && /^[A-Za-z]:[/\\].*\.dll$/i.test(args[7]![0].replace(/^"(.*)"$/, "$1"))) {
      const end = tokens[i]!.index! + 1;
      edits.push({ start, end: start, text: "if(WIN32)\n" }, { start: end, end, text: "\nendif()" });
      replacements.add(`guarded Windows DLL copy for ${args[1]![0]}`);
      continue;
    }
    const discovery = new Set<string>();
    for (const arg of args) {
      const literal = arg[0].replace(/^"(.*)"$/, "$1");
      if (!/^[A-Za-z]:[/\\]/.test(literal) || /[$;]/.test(literal)) continue;
      const path = literal.replace(/\\+/g, "/");
      const lower = path.toLowerCase();
      const library = nativePackages.find((pkg) => pkg.windowsLibrary.test(path));
      const header = nativePackages.find((pkg) => pkg.include.test(path));
      const repoMarker = "/" + repoName.toLowerCase() + "/";
      const marker = lower.indexOf(repoMarker);
      const relative = marker < 0 ? "" : path.slice(marker + repoMarker.length);
      let replacement: string | undefined;
      if (library && /^(?:target_link_libraries|link_libraries)$/.test(name)) {
        const variable = `CDAS_${library.name}_LIBRARY`;
        discovery.add(`find_library(${variable} NAMES ${library.library} REQUIRED)`);
        ports.add(library.port);
        replacement = '"${' + variable + '}"';
      } else if (!/\.(?:lib|dll|exe)$/i.test(path) && (paths.has(relative) || directories.has(relative))) {
        replacement = `"/work/${relative}"`;
      } else if (header && /^(?:target_include_directories|include_directories)$/.test(name)) {
        const variable = `CDAS_${header.name}_INCLUDE`;
        discovery.add(`find_path(${variable} NAMES ${header.header}${header.suffix} REQUIRED)`);
        ports.add(header.port);
        replacement = '"${' + variable + '}"';
      }
      if (replacement) {
        replacements.add(`${literal} → ${replacement}`);
        edits.push({ start: arg.index!, end: arg.index! + arg[0].length, text: replacement });
      } else unresolved.add(literal);
    }
    if (discovery.size) edits.push({ start, end: start, text: [...discovery].join("\n") + "\n" });
  }
  for (const edit of edits.sort((a, b) => b.start - a.start)) source = source.slice(0, edit.start) + edit.text + source.slice(edit.end);
  return { source, replacements: [...replacements], unresolved: [...unresolved], ports: [...ports] };
}
