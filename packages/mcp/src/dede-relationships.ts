import { posix } from 'node:path';
import { defaultLogger, systemClockNowMs } from '@cdas/core';
import { cmakeCommands } from '@cdas/runner';
import type { DiscoveryContainer, Inventory, Project, ProjectRelationship, Requirement, SourceReference, SourceComponent } from '@cdas/dede';

/** Static relationship declarations only. No configure, property expansion or filesystem access. */
export function nativeRelationships(projects: readonly Project[], inventory: Inventory, texts: ReadonlyMap<string, string>) {
  const relationships: ProjectRelationship[] = [], requirements: Requirement[] = [];
  const containers: DiscoveryContainer[] = [];
  const components = new Map<string, SourceComponent[]>();
  const evidence = (path: string, key: string): SourceReference => ({ path, key, digest: inventory.entries.find(e => e.path === path)!.digest! });
  const gap = (id: string, project: string, reason: string, ref: SourceReference | SourceReference[], deferred = false) => requirements.push({ id, subject: project, domain: 'discovery', applicability: 'applicable', required: !deferred, disposition: deferred ? 'unresolved' : 'blocked', predicate: reason, reason, evidence: Array.isArray(ref) ? ref : [ref], evidenceNeeded: ['Bound source declaration or explicit user-reviewed source membership'], severity: deferred ? 'advisory' : 'required', policy: 'cdas.dede-association.v1', owner: 'DEDE', prerequisites: [] });
  const edge = (source: Project, path: string, value: string, key: string, kind: ProjectRelationship['kind'], conditional: boolean) => {
    const target = posix.normalize(posix.join(posix.dirname(path), value.replaceAll('\\', '/')));
    const candidates = projects.filter(p => p.manifest.path === target);
    relationships.push({ id: `${source.id}:${path}:${key}:${kind}`, source: source.id, target, kind, required: true, evidence: [evidence(path, key)],
      resolution: conditional || /[$%;*?]|^\/|^[A-Za-z]:/.test(value) ? { status: 'unsupported', reason: 'Conditional or dynamic relationship requires bound configuration' } : target === '..' || target.startsWith('../') ? { status: 'denied', reason: 'Relationship target is outside the supplied project boundary' } : candidates.length === 1 ? { status: 'available', value: candidates[0]!.id } : { status: candidates.length ? 'conflicting' : 'absent', reason: 'Relationship target is missing or ambiguous in the bound working tree' } });
  };
  for (const [path, text] of [...texts].filter(([p]) => p.endsWith('.sln')).sort(([a], [b]) => a < b ? -1 : 1)) {
    const members: DiscoveryContainer['members'][number][] = [];
    for (const match of text.matchAll(/^\s*Project\("[^"\r\n]+"\)\s*=\s*"[^"\r\n]*",\s*"([^"\r\n]+)",/gm)) {
      const raw = match[1]!.replaceAll('\\', '/');
      if (!/\.[a-z]+proj$/i.test(raw)) continue; // Solution folders are containment, not build projects.
      const target = posix.normalize(posix.join(posix.dirname(path), raw));
      const found = projects.filter(p => p.manifest.path === target);
      members.push({ target, resolution: /^\/|^[A-Za-z]:|^\.\.\//.test(raw) && (target.startsWith('../') || /^\/|^[A-Za-z]:/.test(raw)) ? { status: 'denied', reason: 'Solution member is outside the supplied project boundary' } : found.length === 1 ? { status: 'available', value: found[0]!.id } : { status: found.length ? 'conflicting' : 'absent', reason: 'Solution member is missing, unsupported or ambiguous' } });
    }
    containers.push({ id: `solution:${path}`, kind: 'solution', source: evidence(path, ''), members });
  }
  for (const project of projects) {
    const path = project.manifest.path, text = texts.get(path);
    if (!text) continue;
    if (project.details?.ecosystem === 'dotnet') {
      const xml = text.replace(/<!--[\s\S]*?-->/g, '');
      const conditional = /\bCondition\s*=|<Import\b|<Choose\b/.test(xml);
      for (const [index, m] of [...xml.matchAll(/<ProjectReference\b[^>]*\bInclude\s*=\s*["']([^"']+)["'][^>]*>/g)].entries()) edge(project, path, m[1]!, `/ProjectReference/${index}`, 'build', conditional);
      // Optional explicit declaration for generated files consumed by this
      // project. MSBuild ignores this custom item; CDAS treats it only as
      // source-bound ordering metadata and still verifies the producer project
      // and declared output stay inside the supplied project boundary.
      const attributes = (raw: string) => Object.fromEntries([...raw.matchAll(/([A-Za-z][\w-]*)\s*=\s*(["'])(.*?)\2/g)].map(m => [m[1]!, m[3]! ]));
      for (const [index, match] of [...xml.matchAll(/<CdasArtifactReference\b([^>]*)\/?\s*>/g)].entries()) {
        const attrs = attributes(match[1]!);
        const producer = attrs.Project, output = attrs.Path;
        const refKey = `/CdasArtifactReference/${index}`;
        const denied = (reason: string, status: 'unsupported' | 'denied' = 'unsupported') => relationships.push({
          id: `${project.id}:${path}:${refKey}:artifact`, source: project.id, target: producer ?? '(unresolved)', kind: 'artifact', required: true,
          evidence: [evidence(path, refKey)], resolution: { status, reason },
        });
        if (!producer || !output || conditional || /[$%;*?]|^\/|^[A-Za-z]:/.test(producer) || /[$%;*?]|^\/|^[A-Za-z]:/.test(output)) {
          denied('Artifact references need literal project and output paths without conditional MSBuild configuration');
          continue;
        }
        const producerPath = posix.normalize(posix.join(posix.dirname(path), producer.replaceAll('\\', '/')));
        const outputPath = posix.normalize(posix.join(posix.dirname(path), output.replaceAll('\\', '/')));
        if (producerPath === '..' || producerPath.startsWith('../') || outputPath === '..' || outputPath.startsWith('../')) {
          denied('Artifact producer and output must remain inside the supplied project boundary', 'denied');
          continue;
        }
        const owners = projects.filter(candidate => candidate.manifest.path === producerPath);
        if (owners.length > 1) {
          denied('Artifact producer project is ambiguous');
          continue;
        }
        if (!owners.length) {
          relationships.push({ id: `${project.id}:${path}:${refKey}:artifact`, source: project.id, target: producerPath, kind: 'artifact', required: true,
            evidence: [evidence(path, refKey)], resolution: { status: 'unprobed', reason: 'Producer resolution awaits the merged cross-ecosystem project set' } });
          continue;
        }
        const producerRoot = owners[0]!.root === '.' ? '' : `${owners[0]!.root}/`;
        if (!outputPath.startsWith(producerRoot)) {
          denied('Declared artifact output is outside the producer project root', 'denied');
          continue;
        }
        edge(project, path, producer, refKey, 'artifact', false);
      }
      const strippedXml = xml.replace(/<!--[\s\S]*?-->/g, '');
      const hasUnresolvedMsbuildSourceSet = [...strippedXml.matchAll(/<(Compile|Content|None)\b([^>]*?)(?:\/>|>)/gi)].some((m) => {
        const attrs = m[2] ?? '';
        const spec = /\b(Include|Remove|Exclude|Update)\s*=\s*"([^"]*)"/i.exec(attrs);
        if (!spec) return false;
        const kind = spec[1]!.toLowerCase();
        const raw = spec[2]!;
        if (/\bCondition\s*=/i.test(attrs) || /\$\(/.test(raw)) return true;
        const targets = raw.split(';').map((s) => s.trim().replace(/\\/g, '/')).filter(Boolean);
        if (kind === 'include' || kind === 'update') {
          return targets.some((t) => t.startsWith('/') || /^[A-Za-z]:/.test(t) || t.split('/').includes('..'));
        }
        return false;
      });
      if (hasUnresolvedMsbuildSourceSet) gap(`source-set:${project.id}`, project.id, 'Explicit MSBuild includes/excludes/links require source membership resolution; directory fallback is not compiler input evidence', evidence(path, '/Compile'));
      if (/<Import\b|\$\(/.test(strippedXml)) gap(`source-set:dynamic:${project.id}`, project.id, 'Imported or dynamic MSBuild membership requires authorized configuration observations', evidence(path, ''));
    }
    if (project.details?.ecosystem === 'cpp' && /(?:^|\/)CMakeLists\.txt$/.test(path)) {
      const started = systemClockNowMs();
      const scripts = [...texts].filter(([p]) => p === path || (p.endsWith('/CMakeLists.txt') && (project.root === '.' || p.startsWith(`${project.root}/`))));
      defaultLogger.event('dede.cmake.relationships.start', { manifest: path, project: project.id, scripts: scripts.length, mode: 'static_source_only' }, 'DEBUG');
      const commands = scripts.flatMap(([script, source]) => cmakeCommands(source).map(command => ({ script, command })));
      const vars = new Map<string, string[]>();
      for (const { command } of commands) {
        if (command.name === 'set' && command.args.length >= 2) {
          vars.set(command.args[0]!, command.args.slice(1));
        }
      }
      const expand = (arg: string, script: string, line: number): string[] => {
        const active = new Set<string>();
        let remaining = 256;
        const expandValue = (value: string): string[] => {
          if (--remaining < 0 || active.size >= 32 || value.length > 4096) throw new Error('Static CMake expansion limit reached');
          const reference = /\$\{([A-Za-z0-9_]+)\}/.exec(value);
          if (!reference) return [value];
          const variable = reference[1]!;
          if (active.has(variable)) throw new Error(`Cyclic CMake variable reference: ${variable}`);
          const values = vars.get(variable);
          if (!values) return [value];
          const prefix = value.slice(0, reference.index);
          const suffixes = expandValue(value.slice(reference.index + reference[0].length));
          const expanded: string[] = [];
          for (const item of values) {
            active.add(variable);
            const replacements = expandValue(item);
            active.delete(variable);
            for (const replacement of replacements) for (const suffix of suffixes) {
              if (expanded.length >= 256 || prefix.length + replacement.length + suffix.length > 4096) throw new Error('Static CMake expansion limit reached');
              expanded.push(prefix + replacement + suffix);
            }
          }
          return expanded;
        };
        try {
          return expandValue(arg);
        } catch (error) {
          defaultLogger.event('dede.cmake.relationships.expansion_unresolved', {
            project: project.id, manifest: script, line, reason: (error as Error).message,
          }, 'DEBUG');
          return [];
        }
      };
      const generated = new Map<string, SourceReference>();
      for (const { script, command } of commands.filter(c => c.command.name === 'add_custom_command')) {
        const index = command.args.indexOf('OUTPUT');
        if (index < 0) continue;
        for (const file of command.args.slice(index + 1)) {
          if (['COMMAND', 'DEPENDS', 'BYPRODUCTS', 'WORKING_DIRECTORY', 'COMMENT', 'VERBATIM'].includes(file)) break;
          for (const candidate of expand(file, script, command.line)) {
            generated.set(candidate, evidence(script, `/line/${command.line}`));
            if (!/[$;]/.test(candidate)) generated.set(posix.normalize(posix.join(posix.dirname(script), candidate)), evidence(script, `/line/${command.line}`));
          }
        }
      }
      const isGenerated = (arg: string, script: string, line: number) => {
        const expanded = expand(arg, script, line);
        return expanded.length > 0 && expanded.every(f => generated.has(f) || generated.has(posix.normalize(posix.join(posix.dirname(path), f))));
      };
      const targets: SourceComponent[] = [];
      const targetDefinitions = new Map<string, { ref: SourceReference; conditional: boolean }[]>();
      const declared = new Set<string>();
      for (const [script, source] of scripts) for (const command of cmakeCommands(source)) {
        const ref = evidence(script, `/line/${command.line}`);
        if (command.name === 'add_subdirectory') {
          const value = command.args[0];
          if (value && !command.conditional && !/[$;]/.test(value)) {
            const linked = posix.normalize(posix.join(posix.dirname(script), value, 'CMakeLists.txt'));
            declared.add(linked);
            if (!texts.has(linked)) gap(`source-set:subdirectory-missing:${project.id}:${script}:${command.line}`, project.id, `Declared CMake subdirectory ${linked} is unavailable in the bound working tree`, ref);
          }
          else gap(`source-set:subdirectory:${project.id}:${script}:${command.line}`, project.id, 'Conditional/dynamic CMake subdirectory needs configured membership', ref);
        }
        if (['add_executable', 'add_library', 'target_sources'].includes(command.name)) {
          const [target, ...args] = command.args;
          if (command.name !== 'target_sources' && target) {
            const definitions = targetDefinitions.get(target) ?? [];
            definitions.push({ ref, conditional: command.conditional });
            targetDefinitions.set(target, definitions);
            targets.push({ id: `${project.id}:target:${target}`, name: target, evidence: ref,
              roles: [{ role: command.name === 'add_library' ? 'library' : 'application', confidence: 'declaration', evidence: ref }], sources: [], prerequisites: [], scopeDecision: 'pending-user-review', inclusionReason: 'Discovered target candidate retained; role proposals do not select review scope or execution targets' });
          }
          const component = targets.find(t => t.name === target);
          if (command.name === 'target_sources' && !component) gap(`source-set:unknown-target:${project.id}:${script}:${command.line}`, project.id, `CMake target_sources requires unresolved target ${target ?? '(dynamic)'}`, ref);
          if (component) {
            const comments = source.split(/\r?\n/).slice(Math.max(0, command.line - 6), command.line - 1).filter(line => line.trimStart().startsWith('#')).join('\n');
            for (const [pattern, role] of [[/benchmark/i, 'benchmark'], [/harness|qualification/i, 'harness']] as const) if (pattern.test(comments)) (component.roles as SourceComponent['roles'][number][]).push({ role, confidence: 'indicator', evidence: { ...ref, key: `/preceding-comments/${command.line}` } });
          }
          const dynamicArgs = args.filter(a => /[$;]/.test(a) && !isGenerated(a, script, command.line));
          const configuredMembership = command.conditional && !dynamicArgs.length;
          if (command.conditional || dynamicArgs.length) gap(`${configuredMembership ? 'configured-membership' : 'source-set'}:target:${project.id}:${script}:${command.line}`, project.id, `CMake target ${target ?? '(dynamic)'} requires configured source membership`, ref, configuredMembership);
          // Only literal source-like arguments are checked. Missing files may block generation globally,
          // even when a user later chooses a different target. No role-based exclusion is made.
          for (const arg of args.filter(a => /\.(?:c|cc|cpp|cxx|h|hpp|cu)$/.test(a) && !/[$;]/.test(a))) {
            const sourcePath = posix.normalize(posix.join(posix.dirname(script), arg));
            const available = inventory.entries.some(e => e.path === sourcePath && e.type === 'file' && e.status === 'available');
            if (component) (component.sources as SourceComponent['sources'][number][]).push({ path: sourcePath, status: configuredMembership ? 'unresolved' : available ? 'available' : generated.has(sourcePath) ? 'generated' : 'missing', evidence: generated.get(sourcePath) ?? ref });
            if (!configuredMembership && !available && !generated.has(sourcePath)) gap(`source-set:missing:${project.id}:${script}:${command.line}:${sourcePath}`, project.id, `CMake target ${target ?? '(unknown)'} declares unavailable source ${sourcePath}; configure/generate may block all selected targets. Provide source, supported configuration or explicitly authorized build adaptation`, ref);
          }
        }
      }
      for (const [target, definitions] of targetDefinitions) {
        if (definitions.length < 2) continue;
        const deferred = /[$;]/.test(target) || definitions.filter(definition => !definition.conditional).length < 2;
        gap(`source-set:duplicate:${project.id}:${target}`, project.id,
          `CMake target ${target} has multiple declarations; resolve configured target identity`, definitions.map(definition => definition.ref), deferred);
      }
      let activeCondition = '';
      for (const { script, command } of commands) {
        if (command.name === 'if') activeCondition = command.args[0] ?? '';
        if (command.name === 'endif') activeCondition = '';
        if (command.name === 'add_dependencies' || command.name === 'target_link_libraries') {
          const target = targets.find(t => t.name === command.args[0]);
          if (target) {
            const names = command.args.slice(1).filter(name => !['PUBLIC', 'PRIVATE', 'INTERFACE', 'debug', 'optimized', 'general'].includes(name));
            const dynamic = names.some(name => /[$;]/.test(name));
            const platformConditional = command.conditional && /^(WIN32|MSVC|APPLE|UNIX|LINUX)$/i.test(activeCondition);
            const deferred = (command.conditional && !dynamic) || platformConditional;
            if (command.conditional || dynamic) gap(`${deferred ? 'configured-membership' : 'source-set'}:dependencies:${project.id}:${script}:${command.line}`, project.id, 'Conditional or dynamic target dependencies require configured membership', evidence(script, `/line/${command.line}`), deferred);
            else (target.prerequisites as string[]).push(...names.filter(name => command.name === 'add_dependencies' || targets.some(t => t.name === name)).map(name => `${project.id}:target:${name}`));
          }
        }
        if (command.name === 'add_test') {
          const ref = evidence(script, `/line/${command.line}`);
          const index = command.args.indexOf('COMMAND');
          const executable = command.args[index >= 0 ? index + 1 : 1];
          const target = targets.find(t => t.name === executable);
          if (target) (target.roles as SourceComponent['roles'][number][]).push({ role: 'test', confidence: 'declaration', evidence: ref });
          const scriptArgument = command.args[index >= 0 ? index + 2 : 2];
          if (executable === 'python3' && scriptArgument?.endsWith('.py')) {
            const source = /^\$\{CMAKE_CURRENT_SOURCE_DIR\}\/([A-Za-z0-9_./-]+\.py)$/.exec(scriptArgument)?.[1];
            const name = command.args[index >= 0 ? 1 : 0];
            const testPath = source ? posix.normalize(posix.join(posix.dirname(script), source)) : undefined;
            const bound = testPath && !source?.startsWith('/') && !source?.split('/').includes('..') ? inventory.entries.find(entry => entry.path === testPath && entry.status === 'available' && entry.type === 'file') : undefined;
            const id = `${project.id}:ctest:${script}:${command.line}`;
            if (!command.conditional && name && bound?.digest) {
              targets.push({ id, name, evidence: ref,
                roles: [{ role: 'test', confidence: 'declaration', evidence: ref }],
                sources: [{ path: bound.path, status: 'available', evidence: evidence(bound.path, '') }], prerequisites: [],
                scopeDecision: 'pending-user-review', inclusionReason: 'CTest declares a Python script in this CMake configuration. The worker still requires a verified python3 interpreter.' });
            } else {
              gap(`${id}:python`, project.id, 'CTest Python command requires a bound script path and an unconditional registration to establish its execution inputs', ref);
            }
          }
        }
      }
      components.set(project.id, targets);
      for (const [script] of scripts.filter(([p]) => p !== path && !declared.has(p))) gap(`source-set:unlinked:${project.id}:${script}`, project.id, 'Nested CMakeLists is a candidate, not established configured project membership; no literal add_subdirectory link was captured', evidence(script, ''));
      defaultLogger.event('dede.cmake.relationships.complete', { manifest: path, project: project.id, targets: targets.length, elapsed_ms: systemClockNowMs() - started }, 'DEBUG');
    }
  }
  return { relationships, containers, requirements, projects: projects.map(project => {
    const targets = components.get(project.id);
    if (!project.details || !targets) return project;
    const candidates = targets.filter(target => target.roles.some(role => role.role === "application" && role.confidence === "declaration"));
    const unique = candidates.filter(target => /^[A-Za-z0-9_.+-]+$/.test(target.name) && candidates.filter(candidate => candidate.id === target.id).length === 1);
    return { ...project, details: { ...project.details, components: targets,
      entryPoints: [...(project.details.entryPoints ?? []), ...unique.map(target => ({
        subject: project.id, value: target.name, evidenceClass: "declared" as const,
        collector: { name: "cdas-cmake-target-declarations", version: "1" }, source: target.evidence,
        limitations: ["Executable declaration. Configured target, runnable entry and control-flow edges remain unverified."],
      }))],
    } };
  }) };
}
