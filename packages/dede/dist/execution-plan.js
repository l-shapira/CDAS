import { canonical, digest } from './canonical.js';
import { selectVersion } from './versions.js';
import { DedeError } from './types.js';
const sorted = (values) => [...values].sort((a, b) => canonical(a) < canonical(b) ? -1 : canonical(a) > canonical(b) ? 1 : 0);
const unique = (values) => [...new Set(values)].sort();
const supported = new Set(['node', 'npm', 'python', 'dotnet', 'cpp']);
export function primaryTool(profile, project) {
    const ecosystem = project.details?.ecosystem ?? 'npm';
    if (ecosystem === 'cpp') {
        const compilers = profile.declarations?.filter(d => d.subject === project.id && d.kind === 'cmake.cxx_compiler' && d.context === 'requirement').map(d => d.value) ?? [];
        return compilers.length && compilers.every(c => c === 'clang++') ? 'clang' : 'gcc';
    }
    return ecosystem === 'python' ? 'python' : ecosystem === 'dotnet' ? 'dotnet' : ['node', 'npm'].includes(ecosystem) ? 'node' : 'unsupported';
}
export function selectPrimaryRuntime(profile, project, inputs) {
    const tool = primaryTool(profile, project);
    const choice = (id) => inputs.execution?.projectChoices[id]?.[tool] ?? inputs.userChoices[tool] ?? null;
    const localDeclarations = [...project.runtime, ...(inputs.execution?.requirements.filter(r => r.project === project.id && r.tool === tool).flatMap(r => r.declarations) ?? [])];
    const local = selectVersion({ tool, declarations: localDeclarations, userChoice: choice(project.id), catalog: inputs.catalog, policy: inputs.policy });
    if (choice(project.id) !== null)
        return local;
    const declarations = [...profile.projects.filter(p => primaryTool(profile, p) === tool && choice(p.id) === null).flatMap(p => p.runtime),
        ...(inputs.execution?.requirements.filter(r => r.tool === tool && choice(r.project) === null).flatMap(r => r.declarations) ?? [])];
    const shared = selectVersion({ tool, declarations, userChoice: null, catalog: inputs.catalog, policy: inputs.policy });
    return shared.status === 'selected' ? { ...shared, declarations: localDeclarations, reasons: [...shared.reasons, 'Selected from combined unoverridden project constraints'] } : local;
}
export function normalizeExecution(input) {
    return { ...input, projects: sorted(input.projects), profiles: sorted(input.profiles), requirements: sorted(input.requirements.map(r => ({ ...r,
            actions: unique(r.actions), declarations: sorted(r.declarations), evidence: sorted(r.evidence) }))) };
}
/** Pure planning only. The host owns the supplied compatibility facts and worker probes. */
export function planExecution(profile, inputs, recipes, planRequirements) {
    const input = inputs.execution;
    const projectIds = new Set(profile.projects.map(p => p.id));
    const fail = (message) => { throw new DedeError('INVALID_INPUT', message); };
    if (input.version !== '1.0.0')
        throw new DedeError('UNSUPPORTED_VERSION', 'Unsupported combined execution planning version');
    if (input.sourceDigest !== profile.sourceDigest || !input.provider.trim())
        throw new DedeError('BINDING_MISMATCH', 'Combined execution inputs differ from bound source');
    if (new Set(input.projects.map(p => p.project)).size !== input.projects.length || new Set(input.profiles.map(p => p.id)).size !== input.profiles.length)
        fail('Duplicate compatibility identity');
    for (const id of [...input.projects.map(p => p.project), ...Object.keys(input.projectChoices), ...input.requirements.map(r => r.project)])
        if (!projectIds.has(id))
            fail('Unknown project in combined planning inputs');
    for (const p of input.profiles)
        if (![p.id, p.os, p.architecture, p.libc, p.abi].every(v => v.trim()))
            fail('Empty combination profile identity or compatibility declaration');
    const commands = new Map(recipes.flatMap(r => r.commands.map(c => [c.id, { command: c, recipe: r }])));
    if (commands.size !== recipes.reduce((n, r) => n + r.commands.length, 0))
        fail('Duplicate combined action identity');
    const requirements = [];
    const unresolved = profile.requirements.filter(r => r.required && r.applicability !== 'not-applicable' && !['resolved', 'waived'].includes(r.disposition) && !projectIds.has(r.subject)).map(r => `Required discovery ${r.id} requires resolution`);
    const projectReasons = new Map();
    for (const p of profile.projects) {
        const reasons = [];
        projectReasons.set(p.id, reasons);
        const ecosystem = p.details?.ecosystem ?? 'npm';
        if (!supported.has(ecosystem)) {
            reasons.push('Unsupported ecosystem requires resolution');
            continue;
        }
        const compatibility = input.projects.find(c => c.project === p.id);
        if (!compatibility || ![compatibility.libc, compatibility.abi, compatibility.isolation].every(v => v.trim()))
            reasons.push('Project compatibility or isolation requires resolution');
        const primary = recipes.find(r => r.project === p.id).runtime.tool;
        const add = (tool, role, declarations = []) => requirements.push({ project: p.id, tool, role, actions: [], declarations, evidence: [p.manifest] });
        add(primary, ecosystem === 'cpp' ? 'compiler' : ecosystem === 'dotnet' ? 'sdk' : 'runtime', p.runtime);
        if (ecosystem === 'node' || ecosystem === 'npm')
            add('npm', 'package-manager', p.details?.packageManager.status === 'available' && p.details.packageManager.value.constraint ? [{ constraint: p.details.packageManager.value.constraint, context: 'requirement', evidence: p.manifest }] : []);
        if (ecosystem === 'cpp')
            add('cmake', 'build-system', (profile.declarations ?? []).filter(d => d.subject === p.id && d.kind === 'cmake.minimum_required').map(d => ({
                constraint: /^\d+(?:\.\d+){0,2}(?:\.\.\.\d+(?:\.\d+){0,2})?$/.test(d.value) ? `>=${d.value.split('...')[0]}` : d.value,
                context: d.context, evidence: d.source
            })));
        if (ecosystem === 'python' && p.details?.packageManager.status === 'available' && p.details.packageManager.value.name !== 'python')
            add(p.details.packageManager.value.name, 'package-manager', p.details.packageManager.value.constraint ? [{ constraint: p.details.packageManager.value.constraint, context: 'requirement', evidence: p.manifest }] : []);
    }
    for (const r of input.requirements) {
        if (!r.tool.trim() || !r.evidence.length)
            fail('Tool requirements need a tool and source evidence');
        for (const action of r.actions)
            if (commands.get(action)?.recipe.project !== r.project)
                fail('Tool requirement action differs from owning project');
        requirements.push(r);
    }
    // Merge repeated requirements without discarding their action scopes or constraints.
    const merged = new Map();
    for (const r of requirements) {
        const key = canonical([r.project, r.tool]);
        const previous = merged.get(key);
        if (previous && previous.role !== r.role)
            fail('One project tool has conflicting roles');
        merged.set(key, previous ? { ...previous, actions: !previous.actions.length || !r.actions.length ? [] : unique([...previous.actions, ...r.actions]),
            declarations: sorted([...previous.declarations, ...r.declarations]), evidence: sorted([...previous.evidence, ...r.evidence]) } : r);
    }
    const choice = (project, tool) => input.projectChoices[project]?.[tool] ?? inputs.userChoices[tool] ?? null;
    const tools = sorted([...merged.values()]).map(r => ({ id: `tool:${digest([r.project, r.tool])}`, project: r.project, role: r.role, actions: r.actions,
        selection: selectVersion({ tool: r.tool, declarations: r.declarations, userChoice: choice(r.project, r.tool), catalog: inputs.catalog, policy: inputs.policy }), evidence: r.evidence }));
    // A shared compatible version is preferable to an avoidable split on tested defaults.
    for (const tool of unique(tools.map(t => t.selection.tool))) {
        const members = tools.filter(t => t.selection.tool === tool && choice(t.project, tool) === null);
        const shared = selectVersion({ tool, declarations: members.flatMap(t => t.selection.declarations), userChoice: null, catalog: inputs.catalog, policy: inputs.policy });
        if (shared.status === 'selected')
            for (const member of members)
                member.selection = selectVersionForShared(member, shared);
    }
    function selectVersionForShared(member, shared) {
        // Keep the project's own declarations; the shared decision and all constraints
        // remain auditable through the other scoped selections in the same plan.
        return { ...shared, declarations: member.selection.declarations, reasons: [...shared.reasons, 'Selected from combined unoverridden project constraints'] };
    }
    for (const t of tools) {
        const reasons = projectReasons.get(t.project);
        if (t.selection.status !== 'selected')
            reasons.push(`${t.selection.tool} selection requires resolution`);
        if (!inputs.capabilities.tools.includes(t.selection.tool))
            reasons.push(`${t.selection.tool} capability requires resolution`);
    }
    const permits = (rules, value) => !rules.includes(`!${value}`) && (!rules.some(r => !r.startsWith('!')) || rules.includes(value));
    const profilesFor = (ids) => input.profiles.filter(p => ids.every(id => {
        const project = profile.projects.find(v => v.id === id);
        const compatibility = input.projects.find(v => v.project === id);
        const platform = inputs.context?.platform;
        return compatibility && compatibility.libc === p.libc && compatibility.abi === p.abi &&
            (!platform || platform.status !== 'available' || (platform.value.os === p.os && platform.value.architecture === p.architecture)) &&
            permits(project.details?.target.os ?? [], p.os) && permits(project.details?.target.cpu ?? [], p.architecture) &&
            tools.filter(t => t.project === id).every(t => t.selection.status === 'selected' && p.tools[t.selection.tool] === t.selection.selected);
    }));
    const groups = [];
    const ids = [...projectIds].sort();
    const conflicts = (members) => {
        const facts = input.projects.filter(p => members.includes(p.project));
        const reasons = [];
        if (new Set(facts.map(p => p.isolation).filter(Boolean)).size > 1)
            reasons.push('Explicit isolation requirements differ');
        if (new Set(facts.map(p => p.libc).filter(Boolean)).size > 1 || new Set(facts.map(p => p.abi).filter(Boolean)).size > 1)
            reasons.push('Declared libc or native ABI requirements differ');
        for (const tool of unique(tools.map(t => t.selection.tool))) {
            if (new Set(tools.filter(t => members.includes(t.project) && t.selection.tool === tool && t.selection.status === 'selected').map(t => t.selection.selected)).size > 1)
                reasons.push(`Conflicting ${tool} versions; verified side-by-side execution unavailable`);
        }
        for (const axis of ['os', 'cpu']) {
            const rules = profile.projects.filter(p => members.includes(p.id)).map(p => p.details?.target[axis] ?? []);
            const declared = rules.flatMap(r => r.filter(v => !v.startsWith('!')));
            if (declared.length && !declared.some(value => rules.every(r => permits(r, value))))
                reasons.push(`Declared target ${axis} requirements conflict`);
        }
        return reasons;
    };
    const splitReasons = conflicts(ids);
    const partitions = [];
    if (!splitReasons.length)
        partitions.push(ids);
    else
        for (const id of ids) {
            const existing = partitions.find(part => !conflicts([...part, id]).length);
            if (existing)
                existing.push(id);
            else
                partitions.push([id]);
        }
    for (const projects of partitions) {
        const candidate = profilesFor(projects)[0];
        const blockers = projects.flatMap(id => projectReasons.get(id));
        if (!candidate)
            blockers.push('No declared exact-version combination profile satisfies required tools and compatibility');
        const reasons = [...blockers];
        if (partitions.length > 1)
            reasons.push(...splitReasons.map(reason => `Split required: ${reason}`));
        groups.push({ id: `group:${digest(projects)}`, projects, profile: candidate ? { status: 'available', value: candidate } : { status: 'unprobed', reason: 'Compatible combination profile unavailable' },
            status: blockers.length ? 'blocked' : 'planned', reasons: unique(reasons) });
        unresolved.push(...blockers.map(reason => `${projects.join(',')}: ${reason}`));
    }
    const actions = recipes.flatMap(recipe => recipe.commands.map(command => {
        const group = groups.find(g => g.projects.includes(recipe.project));
        const reasons = [...recipe.unresolved, ...(group.status === 'blocked' ? group.reasons : []),
            ...profile.requirements.filter(r => (r.subject === recipe.project || r.subject === 'repository') && r.required && r.applicability !== 'not-applicable' && !['resolved', 'waived'].includes(r.disposition)).map(r => `Required discovery ${r.id} requires resolution`)];
        const prerequisites = [...command.prerequisites];
        for (const edge of profile.discovery?.relationships ?? []) {
            if (!edge.required || edge.source !== recipe.project || ['workspace', 'solution', 'package'].includes(edge.kind))
                continue;
            if (edge.resolution.status !== 'available') {
                reasons.push(`Required relationship ${edge.id} requires resolution`);
                continue;
            }
            const target = edge.resolution.value;
            const producerGroup = groups.find(g => g.projects.includes(target));
            if (producerGroup?.id !== group.id) {
                reasons.push(`Required relationship ${edge.id} needs verified cross-group handoff`);
                continue;
            }
            // Same-worker artifact consumption is ordinary producer/consumer ordering:
            // the shared workspace carries the generated bytes. Cross-worker movement
            // remains blocked above until a verified handoff adapter is available.
            if (edge.kind !== 'build' && edge.kind !== 'artifact') {
                reasons.push(`Required relationship ${edge.id} needs supported action ordering`);
                continue;
            }
            if (command.purpose === 'build' || command.purpose.startsWith('test')) {
                const builds = recipes.find(r => r.project === target)?.commands.filter(c => c.purpose === 'build') ?? [];
                if (!builds.length)
                    reasons.push(`Required relationship ${edge.id} has no producer build action`);
                prerequisites.push(...builds.map(c => c.id));
            }
        }
        return { id: command.id, project: recipe.project, group: group.id, command: command.id, tools: tools.filter(t => t.project === recipe.project && (!t.actions.length || t.actions.includes(command.id))).map(t => t.id).sort(),
            prerequisites: unique(prerequisites), status: (reasons.length ? 'blocked' : 'planned'), reasons: unique(reasons) };
    }));
    for (const recipe of recipes) {
        unresolved.push(...recipe.unresolved.map(reason => `${recipe.project}: ${reason}`));
        if (!recipe.commands.length)
            unresolved.push(`${recipe.project}: No executable actions; project remains in required population`);
    }
    const known = new Set([...profile.requirements, ...planRequirements].map(r => r.id));
    const byId = new Map(actions.map(a => [a.id, a]));
    for (const a of actions)
        for (const prerequisite of a.prerequisites)
            if (!byId.has(prerequisite) && !known.has(prerequisite))
                a.reasons.push(`Unknown action prerequisite ${prerequisite}`);
    for (const a of actions)
        for (const prerequisite of a.prerequisites)
            if (byId.has(prerequisite) && byId.get(prerequisite).group !== a.group)
                a.reasons.push(`Action prerequisite ${prerequisite} needs verified cross-group handoff`);
    // Kahn's algorithm also retains cycles and their dependents as blocked work.
    const order = [], remaining = new Set(actions.map(a => a.id));
    while (remaining.size) {
        const ready = [...remaining].filter(id => byId.get(id).prerequisites.every(p => !remaining.has(p))).sort();
        if (!ready.length)
            break;
        for (const id of ready) {
            order.push(id);
            remaining.delete(id);
        }
    }
    for (const id of remaining)
        byId.get(id).reasons.push('Action cycle or prerequisite cycle dependency requires resolution');
    for (const id of order) {
        const action = byId.get(id);
        if (action.prerequisites.some(p => byId.get(p)?.reasons.length))
            action.reasons.push('Producer action is blocked');
    }
    for (const a of actions) {
        a.reasons = unique(a.reasons);
        a.status = a.reasons.length ? 'blocked' : 'planned';
        unresolved.push(...a.reasons.map(reason => `${a.id}: ${reason}`));
    }
    return { version: '1.0.0', tools, groups, actions: sorted(actions), order, unresolved: unique(unresolved) };
}
