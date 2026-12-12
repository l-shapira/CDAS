import { canonical, relativePath } from './canonical.js';
import { posix } from 'node:path';
import { requirement } from './capture.js';
import { DedeError } from './types.js';
export const CAPABILITIES = [
    { ecosystem: 'npm', discovery: 'supported', preparation: 'host-required', execution: 'host-required' },
    ...['cpp', 'dotnet', 'python'].map(ecosystem => ({ ecosystem, discovery: 'collector-required', preparation: 'host-required', execution: 'host-required' })),
    ...['go', 'rust', 'jvm', 'unknown'].map(ecosystem => ({ ecosystem, discovery: 'unsupported', preparation: 'unsupported', execution: 'unsupported' })),
];
export const within = (root, path) => root === '.' || path === root || path.startsWith(`${root}/`);
export function projectIdentity(project) {
    return `${project.details?.ecosystem ?? 'unknown'}:${relativePath(project.manifest.path)}`;
}
/** Deterministic post-collector association. Never equates directory association with compiler membership. */
export function associateProjects(suppliedProjects, inventory, requirements, supplied = [], changed = [], suppliedContainers = []) {
    const projects = [...suppliedProjects].sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    const entries = new Map(inventory.entries.map(e => [e.path, e]));
    const byId = new Map(projects.map(p => [p.id, p]));
    const containers = [...suppliedContainers].sort((a, b) => a.id < b.id ? -1 : 1);
    const containerIds = new Set(containers.map(c => c.id));
    if (containerIds.size !== containers.length || containers.some(c => byId.has(c.id)))
        throw new DedeError('INVALID_INPUT', 'Duplicate containment identity');
    const explicit = new Map();
    for (const project of projects)
        for (const component of project.details?.components ?? [])
            for (const source of component.sources.filter(s => s.status === 'available')) {
                const prior = explicit.get(source.path) ?? [];
                if (!prior.some(p => p.id === project.id))
                    prior.push(project);
                explicit.set(source.path, prior);
            }
    const add = (id, subject, disposition, reason, evidence) => {
        if (!requirements.some(r => r.id === id))
            requirements.push(requirement(id, subject, disposition, reason, evidence));
    };
    const deepest = (path) => {
        if (explicit.has(path))
            return explicit.get(path);
        const candidates = projects.filter(p => within(p.root, path));
        const depth = Math.max(-1, ...candidates.map(p => p.root === '.' ? 0 : p.root.split('/').length));
        return candidates.filter(p => (p.root === '.' ? 0 : p.root.split('/').length) === depth);
    };
    const associations = [];
    const identities = new Map();
    for (const project of projects)
        identities.set(projectIdentity(project), (identities.get(projectIdentity(project)) ?? 0) + 1);
    for (const project of projects) {
        const manifest = entries.get(project.manifest.path);
        const valid = manifest?.type === 'file' && manifest.status === 'available' && manifest.digest === project.manifest.digest;
        add(`association:project:${project.id}`, project.id, valid && identities.get(projectIdentity(project)) === 1 ? 'resolved' : 'blocked', valid ? 'Stable ecosystem/manifest identity; directory is not project identity' : 'Project manifest is not an available bound source', valid ? [project.manifest] : []);
        const files = inventory.entries.filter(e => e.type === 'file' && deepest(e.path).some(p => p.id === project.id)).map(e => ({ path: e.path, basis: explicit.has(e.path) ? 'declared-source' : 'directory-fallback',
            status: deepest(e.path).length === 1 ? 'associated' : explicit.has(e.path) ? 'shared' : 'ambiguous' }));
        // Co-located manifests are valid projects, but a unique directory association cannot be claimed.
        if (files.some(f => f.status === 'ambiguous'))
            add(`association:files:${project.id}`, project.id, 'unresolved', 'Co-located projects require explicit source membership before uniquely associated actions', [project.manifest]);
        const owner = project.details?.workspaceRoot ?? project.id;
        associations.push({ project: project.id, identity: projectIdentity(project), manifest: project.manifest,
            installProject: byId.has(owner) ? { status: 'available', value: owner } : { status: 'conflicting', reason: 'Installation project is missing' }, files });
    }
    for (const project of projects) {
        const components = new Map((project.details?.components ?? []).map(c => [c.id, c]));
        const cyclic = (start, id, seen = new Set()) => {
            if (id === start)
                return true;
            if (seen.has(id))
                return false;
            seen.add(id);
            return components.get(id)?.prerequisites.some(dep => cyclic(start, dep, seen)) ?? false;
        };
        for (const component of components.values())
            for (const dep of component.prerequisites) {
                add(`relationship:component:${component.id}:${dep}`, project.id, components.has(dep) && !cyclic(component.id, dep) ? 'resolved' : 'blocked', components.has(dep) ? 'Required target prerequisite must be acyclic' : 'Required target prerequisite is missing', [component.evidence]);
            }
    }
    const edges = [...supplied];
    for (const container of containers) {
        add(`association:container:${container.id}`, container.id, entries.get(container.source.path)?.digest === container.source.digest ? 'resolved' : 'blocked', 'Solution containment requires bound declaration evidence', [container.source]);
        for (const [index, member] of container.members.entries())
            if (!edges.some(e => e.id === `${container.id}:member:${index}`))
                edges.push({ id: `${container.id}:member:${index}`, source: container.id, target: member.target, kind: 'solution', required: true, evidence: [container.source], resolution: member.resolution });
    }
    for (const project of projects.filter(p => p.details?.ecosystem === 'npm'))
        for (const dependency of project.dependencies.filter(d => d.constraint?.startsWith('file:'))) {
            if (edges.some(e => e.id === `${project.id}:local:${dependency.relationship}:${dependency.name}`))
                continue;
            const raw = dependency.constraint.slice(5);
            const target = posix.normalize(posix.join(project.root === '.' ? '' : project.root, raw, 'package.json'));
            const candidates = projects.filter(p => p.manifest.path === target && p.details?.ecosystem === 'npm');
            edges.push({ id: `${project.id}:local:${dependency.relationship}:${dependency.name}`, source: project.id, target, kind: 'package', required: dependency.relationship !== 'optional', evidence: [dependency.evidence],
                resolution: /^\/|^[A-Za-z]:/.test(raw) || target.startsWith('../') ? { status: 'denied', reason: 'Local package target is outside snapshot' } : candidates.length === 1 ? { status: 'available', value: candidates[0].id } : { status: candidates.length ? 'conflicting' : 'absent', reason: 'Local package target is missing, ambiguous or not a supported directory package' } });
        }
    for (const project of projects)
        for (const edge of project.details?.relationships ?? []) {
            if (edges.some(e => e.source === project.id && e.target === edge.project && e.kind === (edge.kind === 'workspace' ? 'workspace' : 'package')))
                continue;
            edges.push({ id: `${project.id}:${edge.kind}:${edge.project}`, source: project.id, target: edge.project,
                kind: edge.kind === 'workspace' ? 'workspace' : 'package', required: true, evidence: [project.manifest],
                resolution: byId.has(edge.project) ? { status: 'available', value: edge.project } : { status: 'absent', reason: 'Declared target project is missing' } });
        }
    const relationships = edges.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : canonical(a).localeCompare(canonical(b))).map(edge => {
        const validEvidence = edge.evidence.length > 0 && edge.evidence.every(ref => entries.get(ref.path)?.digest === ref.digest && entries.get(ref.path)?.status === 'available');
        const target = edge.resolution.status === 'available' ? byId.get(edge.resolution.value) : undefined;
        const resolution = (!byId.has(edge.source) && !containerIds.has(edge.source)) || !validEvidence ? { status: 'conflicting', reason: 'Relationship source/evidence is not bound to this snapshot' } :
            edge.resolution.status === 'available' && !target ? { status: 'absent', reason: 'Required relationship target is missing' } : edge.resolution;
        const result = { ...edge, resolution };
        if (edge.required)
            add(`relationship:${edge.id}`, edge.source, resolution.status === 'available' ? 'resolved' : 'blocked', resolution.status === 'available' ? 'Source-evidenced relationship target resolved' : `${resolution.reason}; target: ${edge.target}`, validEvidence ? edge.evidence : []);
        return result;
    });
    if (new Set(relationships.map(e => e.id)).size !== relationships.length)
        throw new DedeError('INVALID_INPUT', 'Duplicate relationship identity');
    // Containment and required build/artifact order are acyclic. Package/service connectivity may cycle.
    for (const kinds of [['workspace', 'solution'], ['build', 'artifact']]) {
        const graph = relationships.filter(e => e.required && kinds.includes(e.kind) && e.resolution.status === 'available');
        const reaches = (start, target) => {
            const pending = [start], seen = new Set();
            while (pending.length) {
                const id = pending.pop();
                if (id === target)
                    return true;
                if (seen.has(id))
                    continue;
                seen.add(id);
                for (const e of graph.filter(e => e.source === id))
                    if (e.resolution.status === 'available')
                        pending.push(e.resolution.value);
            }
            return false;
        };
        for (const e of graph)
            if (e.resolution.status === 'available' && reaches(e.resolution.value, e.source)) {
                add(`relationship:cycle:${e.id}`, e.source, 'blocked', 'Required build/artifact or containment cycle prevents ordering', e.evidence);
            }
    }
    const updated = projects.map(project => {
        const association = associations.find(a => a.project === project.id);
        const paths = new Set(association.files.map(f => f.path));
        return project.details ? { ...project, languages: project.languages.filter(f => f.collector.name !== 'inventory-language' || paths.has(f.source.path)), details: { ...project.details,
                files: [...project.details.files.filter(f => paths.has(f.path)), ...association.files.filter(f => f.basis === 'declared-source' && !project.details.files.some(old => old.path === f.path)).map(f => ({ path: f.path, classification: 'source' }))].sort((a, b) => a.path < b.path ? -1 : 1), changedFiles: changed.filter(p => paths.has(p)).sort() } } : project;
    });
    return { projects: updated, graph: { version: '1.0.0', associations, relationships, ...(containers.length ? { containers } : {}), capabilities: CAPABILITIES,
            limitations: ['Directory fallback is association only, not exact build-input membership.', 'Roles are proposals only; scope choices require explicit user review.', 'Preparation/execution capabilities require independent CDAS validation.'] } };
}
