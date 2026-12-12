import { digest, immutable } from './canonical.js';
import { requirement } from './capture.js';
import { selectVersion } from './versions.js';
import { DedeError, RULES_VERSION, SCHEMA_VERSION } from './types.js';
import { diagnostics } from './diagnostics.js';
import { sanitizer } from './privacy.js';
import { associateProjects } from './association.js';
import { noDependencySetup } from './dependency-setup.js';
import { normalizeExecution, planExecution, primaryTool, selectPrimaryRuntime } from './execution-plan.js';
export function plan(profile, supplied, options = {}) {
    const scrub = sanitizer(options.privacy);
    let inputs = scrub.clean(structuredClone(supplied));
    if (digest(inputs) !== digest(supplied))
        throw new (class extends Error {
            code = 'INVALID_INPUT';
        })('Planning inputs contain sensitive or truncated data');
    const normalized = { ...inputs, ...(inputs.execution ? { execution: normalizeExecution(inputs.execution) } : {}), ...(inputs.context ? { context: { ...inputs.context,
                overlays: [...inputs.context.overlays].sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : a.identity < b.identity ? -1 : 1),
                exclusions: [...new Set(inputs.context.exclusions)].sort(), managedToolchains: [...new Set(inputs.context.managedToolchains)].sort(),
                approvalRequirements: [...new Set(inputs.context.approvalRequirements)].sort(),
                ...(inputs.context.hostCommands ? { hostCommands: { ...inputs.context.hostCommands, projects: [...inputs.context.hostCommands.projects].sort((a, b) => a.project < b.project ? -1 : a.project > b.project ? 1 : 0) } } : {}),
            } } : {}), capabilities: { ...inputs.capabilities, tools: [...new Set(inputs.capabilities.tools)].sort() },
        catalog: { ...inputs.catalog, tools: Object.fromEntries(Object.entries(inputs.catalog.tools).map(([tool, candidates]) => [tool, [...candidates].sort((a, b) => a.version < b.version ? -1 : a.version > b.version ? 1 : Number(a.testedDefault) - Number(b.testedDefault))])) } };
    inputs = normalized;
    const log = diagnostics(options.logger, options.correlation, options.privacy);
    const requirements = [];
    const recipes = [];
    const graphRequirements = [];
    if (profile.discovery)
        associateProjects(profile.projects, profile.inventory, graphRequirements, profile.discovery.relationships, [], profile.discovery.containers);
    const hostCommands = inputs.context?.hostCommands;
    if (hostCommands && (hostCommands.sourceDigest !== profile.sourceDigest || !hostCommands.provider || new Set(hostCommands.projects.map(p => p.project)).size !== hostCommands.projects.length || hostCommands.projects.some(p => !profile.projects.some(project => project.id === p.project))))
        throw new DedeError('BINDING_MISMATCH', 'Host command adaptations differ from bound projects');
    for (const project of profile.projects) {
        const noSetup = noDependencySetup(project, profile.inventory);
        const overlay = inputs.context?.overlays.find(o => o.sourceDigest === profile.sourceDigest && ['node', 'npm'].includes(project.details?.ecosystem ?? 'node') && [project.root === '.' ? 'package-lock.json' : `${project.root}/package-lock.json`, project.root === '.' ? 'npm-shrinkwrap.json' : `${project.root}/npm-shrinkwrap.json`].includes(o.path));
        const effectiveLock = project.lock.status === 'available' ? project.lock : overlay ? { status: 'available', value: { path: overlay.path, digest: overlay.digest, key: '' } } : project.lock;
        // Enumerate requirements before selection; tool availability never removes them.
        requirements.push(requirement(`${project.id}:runtime`, project.id, 'unresolved', 'Selected runtime must be observed by CDAS', project.runtime.map(d => d.evidence), 'setup', inputs.policy.identity));
        requirements.push(noSetup ? { ...requirement(`${project.id}:dependencies`, project.id, 'resolved', 'Bound collector declares no dependency installation; tools and application actions still require observations', project.details.dependencySetup.evidence, 'setup', inputs.policy.identity), applicability: 'not-applicable', required: false } : requirement(`${project.id}:dependencies`, project.id, 'unresolved', 'Declared/locked dependencies must be installed by CDAS', [project.manifest], 'setup', inputs.policy.identity));
        const tool = primaryTool(profile, project);
        const runtime = inputs.execution ? selectPrimaryRuntime(profile, project, inputs) : selectVersion({ tool, declarations: project.runtime, userChoice: inputs.userChoices[tool] ?? null, catalog: inputs.catalog, policy: inputs.policy });
        log.emit({ operation: 'selection', level: runtime.status === 'selected' ? 'info' : 'warn', source: profile.sourceDigest, project: project.id, outcome: runtime.status });
        const unresolved = [];
        const affectedSubjects = new Set([project.id, ...(profile.discovery?.containers?.filter(c => c.members.some(m => m.resolution.status === 'available' && m.resolution.value === project.id)).map(c => c.id) ?? [])]);
        const associationBlocked = [...profile.requirements, ...graphRequirements].some(r => affectedSubjects.has(r.subject) && r.disposition !== 'resolved' &&
            /^(association:|relationship:|workspace-conflict:|source-set:)/.test(r.id));
        if (associationBlocked)
            unresolved.push('Project association or relationship requires resolution');
        const ecosystemSupported = ['node', 'npm', 'python', 'dotnet', 'cpp'].includes(project.details?.ecosystem ?? 'npm');
        if (!ecosystemSupported)
            unresolved.push('Unsupported ecosystem requires resolution');
        if (runtime.status !== 'selected')
            unresolved.push('Runtime selection unresolved or policy-rejected');
        if (!inputs.capabilities.tools.includes(tool))
            unresolved.push(`Host reports no available ${tool} runtime; provisioning remains host-owned`);
        if (tool === 'node' && !inputs.capabilities.tools.includes('npm'))
            unresolved.push('Host reports no npm capability; package manager provisioning unresolved');
        if (project.workspaces.status !== 'absent' && project.workspaces.status !== 'available')
            unresolved.push('Workspace installation scope unresolved');
        if (options.signal?.aborted)
            unresolved.push('Planning cancelled; commands withheld');
        const context = inputs.context;
        if (!context)
            unresolved.push('Host execution limits, overlay and approval context unavailable');
        else {
            if (context.limits.status !== 'available')
                unresolved.push('Host execution limits unresolved');
            if (context.platform.status !== 'available' && (project.details?.target.os.length || project.details?.target.cpu.length))
                unresolved.push('Target platform comparison unresolved');
            if (context.platform.status === 'available') {
                const permits = (rules, value) => !rules.includes(`!${value}`) && (!rules.some(r => !r.startsWith('!')) || rules.includes(value));
                if (!permits(project.details?.target.os ?? [], context.platform.value.os) || !permits(project.details?.target.cpu ?? [], context.platform.value.architecture))
                    unresolved.push('Target platform incompatible with execution context');
            }
            if (context.overlays.some(o => o.sourceDigest !== profile.sourceDigest))
                unresolved.push('Cached/generated overlay source mismatch');
        }
        const unresolvedConfiguration = profile.requirements.some(r => r.subject === project.id &&
            (r.id.startsWith('configuration:') || r.id.startsWith('engine:')) && r.disposition !== 'resolved');
        if (unresolvedConfiguration)
            unresolved.push('Declared package manager, tool or platform configuration requires resolution');
        const owner = project.details?.workspaceRoot;
        const workspace = owner ?? (project.workspaces.status === 'available' ? project.id : null);
        const members = workspace ? profile.projects.filter(p => p.id === workspace || p.details?.workspaceRoot === workspace) : [];
        const dependencyFreeWorkspace = members.length > 0 && members.every(p => p.details?.ecosystem === 'npm' && p.dependencies.length === 0 && p.lock.status === 'absent' && !inputs.context?.overlays.some(o => o.path === (p.root === '.' ? 'package-lock.json' : `${p.root}/package-lock.json`)));
        const install = tool === 'node' && !owner && effectiveLock.status === 'available' && (project.workspaces.status === 'absent' || project.workspaces.status === 'available') && !unresolvedConfiguration ? [{
                id: `${project.id}:install`, purpose: 'install', cwd: project.root, kind: 'exec', executable: 'npm', argv: ['ci'],
                prerequisites: [`${project.id}:runtime`], evidence: [effectiveLock.value], parser: { status: 'absent', reason: 'Install command is not an application test' },
            }] : [];
        const adapted = hostCommands?.projects.find(p => p.project === project.id);
        if (!install.length && !owner && !noSetup && !dependencyFreeWorkspace && !project.commands.some(c => c.purpose === 'install') && !adapted?.commands.some(c => c.purpose === 'install')) {
            unresolved.push('Locked installation command unavailable');
            if (project.commands.some(c => c.prerequisites.includes(`${project.id}:install`)))
                requirements.push(requirement(`${project.id}:install`, project.id, 'unresolved', 'Host dependency setup prerequisite unresolved', [project.manifest], 'setup', inputs.policy.identity));
        }
        const declared = project.commands.map(c => ({ ...c, prerequisites: c.prerequisites.flatMap(p => p === `${project.id}:install` && (dependencyFreeWorkspace || noSetup) ? [`${project.id}:runtime`] : [owner && p === `${project.id}:install` ? `${owner}:install` : p]) }));
        const rank = (c) => c.purpose === 'install' ? 0 : c.purpose === 'build' ? 1 : c.purpose.startsWith('test') ? 3 : 2;
        const ordered = [...install, ...declared].sort((a, b) => rank(a) - rank(b) || (a.id < b.id ? -1 : 1));
        const builds = ordered.filter(c => c.purpose === 'build').map(c => c.id);
        const commands = options.signal?.aborted || associationBlocked || !ecosystemSupported ? [] : adapted ? structuredClone(adapted.commands) : ordered.map(c => c.purpose.startsWith('test') ? { ...c, prerequisites: [...new Set([...c.prerequisites, ...builds])] } : c);
        const recipe = { project: project.id, cwd: project.root, runtime, packageManager: project.details?.packageManager.status === 'available' ? project.details.packageManager.value.name : tool === 'node' ? 'npm' : tool,
            manifest: project.manifest, lock: effectiveLock, lockOrigin: project.lock.status === 'available' ? 'repository' : overlay?.origin ?? 'absent', commands, unresolved, setupOrder: commands.map(c => c.id),
            requestedLimits: context?.limits ?? { status: 'unprobed', reason: 'Host limits not supplied' }, approvalRequirements: context?.approvalRequirements ?? ['Host authorization required'], alternatives: runtime.alternatives };
        recipes.push({ ...recipe, recipeId: digest(recipe) });
    }
    const execution = inputs.execution ? planExecution(profile, inputs, recipes, requirements) : undefined;
    if (execution)
        for (const group of execution.groups)
            log.emit({ operation: 'execution-group', level: group.status === 'planned' ? 'info' : 'warn', source: profile.sourceDigest, project: null, outcome: group.status });
    const configuration = { schemaVersion: SCHEMA_VERSION, rulesVersion: RULES_VERSION, sourceDigest: profile.sourceDigest, inputs: normalized, requirements, recipes, cancelled: options.signal?.aborted ?? false, ...(execution ? { execution } : {}) };
    return immutable({ ...configuration, environmentId: digest(configuration) });
}
