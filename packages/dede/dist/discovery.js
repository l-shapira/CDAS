import { relativePath } from './canonical.js';
import { requirement } from './capture.js';
export function parserFor(expression) {
    if (/(?:^|\s)node\s+--test(?:\s|$)/.test(expression) && /--test-reporter(?:=|\s+)tap(?:\s|$)/.test(expression)) {
        return { status: 'available', value: { id: 'node-tap', version: '1.0.0', format: 'TAP', configuration: { reporter: 'tap' } } };
    }
    const runner = /(?:^|\s)(jest|vitest)(?:\s|$)/.exec(expression)?.[1];
    const report = /--(?:outputFile|output-file)(?:=|\s+)([^\s;&|]+)/.exec(expression)?.[1];
    if (runner && report && /--reporters?(?:=|\s+)(?:jest-junit|junit)(?:\s|$)/.test(expression) && !/["'$`]/.test(report)) {
        return { status: 'available', value: { id: `${runner}-junit`, version: '1.0.0', format: 'JUnit XML', configuration: { report: relativePath(report) } } };
    }
    return { status: 'unsupported', reason: 'No explicit supported machine-readable test reporter configuration' };
}
export function workspacePatterns(value) {
    const patterns = Array.isArray(value) ? value : value && typeof value === 'object' ? value.packages : undefined;
    if (value === undefined)
        return { status: 'absent', reason: 'No workspace declaration' };
    if (!Array.isArray(patterns) || !patterns.every(p => typeof p === 'string' && !/[!{}[\]?]/.test(p)))
        return { status: 'unsupported', reason: 'Unsupported workspace shape or pattern' };
    try {
        return { status: 'available', value: patterns.map(p => relativePath(p.replace(/\/$/, ''))).sort() };
    }
    catch {
        return { status: 'unsupported', reason: 'Unsafe workspace path' };
    }
}
function matches(path, pattern) {
    const re = pattern.split('/').map(p => p === '**' ? '(?:[^/]+/)*' : p.replace(/[.+^${}()|\\]/g, '\\$&').replaceAll('*', '[^/]*')).join('/').replaceAll('(?:[^/]+/)*/', '(?:[^/]+/)*');
    return new RegExp(`^${re}$`).test(path);
}
export function lockDetails(node, location, locations) {
    const array = (v) => Array.isArray(v) ? v.filter((s) => typeof s === 'string') : [];
    const resolve = (name) => {
        let base = location;
        while (true) {
            const candidate = `${base ? `${base}/` : ''}node_modules/${name}`;
            if (locations.has(candidate))
                return candidate;
            if (!base)
                return null;
            const parent = base.lastIndexOf('/node_modules/');
            base = parent < 0 ? '' : base.slice(0, parent);
        }
    };
    const edges = [];
    for (const [key, relationship] of [['dependencies', 'direct'], ['optionalDependencies', 'optional'], ['peerDependencies', 'peer']]) {
        const raw = node[key];
        if (raw && typeof raw === 'object' && !Array.isArray(raw))
            for (const [name, constraint] of Object.entries(raw).sort()) {
                if (typeof constraint === 'string')
                    edges.push({ name, constraint, relationship, target: resolve(name) });
            }
    }
    return { resolvedSource: typeof node.resolved === 'string' ? node.resolved : null,
        conditions: { os: array(node.os), cpu: array(node.cpu) },
        nativePrerequisites: node.hasInstallScript === true ? ['Host-controlled install-script/native prerequisite assessment'] : [],
        link: node.link === true && typeof node.resolved === 'string' ? node.resolved : null, edges };
}
/** Enrichment uses already parsed declarations and inventory only, never live filesystem heuristics. */
export function enrichProjects(projects, manifests, inventory, requirements, changed = [], locks = new Map()) {
    const roots = projects.map(p => p.root).sort((a, b) => b.length - a.length);
    const owns = (root, path) => (roots.find(r => r === '.' || path.startsWith(`${r}/`)) ?? '.') === root;
    const workspaceOwner = new Map();
    const conflicts = new Set();
    for (const project of projects)
        if (project.workspaces.status === 'available') {
            for (const pattern of project.workspaces.value) {
                const full = project.root === '.' ? pattern : `${project.root}/${pattern}`;
                const members = projects.filter(p => p.root !== project.root && matches(p.root, full));
                if (!members.length)
                    requirements.push(requirement(`workspace-member:${project.id}:${pattern}`, project.id, 'unavailable', 'Declared workspace pattern has no captured member', [project.manifest]));
                for (const member of members) {
                    const previous = workspaceOwner.get(member.id);
                    if (previous && previous !== project.id) {
                        if (!conflicts.has(member.id))
                            requirements.push(requirement(`workspace-conflict:${member.id}`, member.id, 'unresolved', 'Workspace member has multiple declared owners', [member.manifest]));
                        conflicts.add(member.id);
                    }
                    else
                        workspaceOwner.set(member.id, project.id);
                }
            }
        }
    for (const id of conflicts)
        workspaceOwner.delete(id);
    return projects.map(project => {
        const manifest = manifests.get(project.id) ?? {};
        const facts = (value, key, inferred = false) => ({ subject: project.id, value,
            evidenceClass: inferred ? 'inferred' : 'declared', collector: { name: 'npm-project', version: '2.0.0' },
            source: { ...project.manifest, key }, limitations: inferred ? ['Dependency presence is an indicator, not runtime verification'] : [] });
        const entryPoints = [];
        function entries(value, key) {
            if (typeof value === 'string')
                entryPoints.push(facts(value, key));
            else if (value && typeof value === 'object')
                for (const [name, item] of Object.entries(value).sort())
                    entries(item, `${key}/${name}`);
        }
        for (const key of ['main', 'module', 'bin', 'exports'])
            entries(manifest[key], `/${key}`);
        const files = inventory.entries.filter(e => owns(project.root, e.path)).map(e => ({ path: e.path,
            classification: /(^|\/)(node_modules|vendor|third_party)(\/|$)/.test(e.path) ? 'vendor' : /(^|\/)(dist|build|out|obj|generated)(\/|$)/.test(e.path) ? 'generated' : /(^|\/)(__tests__|test|tests|spec)(\/|$)|\.(test|spec)\./.test(e.path) ? 'test' : 'source' }));
        const languageExtensions = { ts: 'TypeScript', tsx: 'TypeScript', js: 'JavaScript', jsx: 'JavaScript', mjs: 'JavaScript', cjs: 'JavaScript', py: 'Python', rs: 'Rust', cs: 'C#', cpp: 'C++', c: 'C', java: 'Java', go: 'Go' };
        const languages = new Map(project.languages.map(f => [f.value, f]));
        for (const file of files.filter(f => f.classification !== 'vendor' && f.classification !== 'generated')) {
            const language = languageExtensions[file.path.split('.').at(-1)];
            const source = inventory.entries.find(e => e.path === file.path);
            if (language && source?.digest && !languages.has(language))
                languages.set(language, { ...facts(language, '', true),
                    collector: { name: 'inventory-language', version: '2.0.0' }, source: { path: file.path, digest: source.digest, key: '' }, limitations: ['Filename extension indicator only'] });
        }
        const frameworks = project.dependencies.filter(d => ['express', 'next', 'react', 'vue', '@angular/core', 'fastify', 'koa', 'svelte'].includes(d.name) && d.relationship !== 'transitive').map(d => facts(d.name, d.evidence.key, true));
        const owner = workspaceOwner.get(project.id) ?? null;
        const rootProject = projects.find(p => p.id === owner);
        const workspace = owner ?? (project.workspaces.status === 'available' ? project.id : null);
        const members = workspace ? projects.filter(p => p.id === workspace || workspaceOwner.get(p.id) === workspace) : [];
        const dependencyFree = members.length > 0 && members.every(p => !conflicts.has(p.id) && p.dependencies.length === 0 && p.lock.status === 'absent');
        let lock = project.lock.status === 'absent' && rootProject ? rootProject.lock : project.lock;
        if (conflicts.has(project.id))
            lock = { status: 'conflicting', reason: 'Competing workspace installation scopes' };
        if (rootProject && project.lock.status !== 'absent')
            lock = { status: 'conflicting', reason: 'Workspace member declares a competing dependency lock' };
        if (rootProject && lock.status === 'available') {
            const packages = locks.get(rootProject.id)?.packages;
            const memberPath = rootProject.root === '.' ? project.root : project.root.slice(rootProject.root.length + 1);
            const hasLink = packages && Object.values(packages).some(v => v && typeof v === 'object' && v.link === true && v.resolved === memberPath);
            if (!packages?.[memberPath] || !hasLink)
                lock = { status: 'conflicting', reason: 'Workspace root lock lacks the declared member entry/link' };
        }
        if (owner && lock.status !== 'available' && !dependencyFree)
            requirements.push(requirement(`association:workspace-lock:${project.id}`, project.id, 'blocked', lock.reason, [project.manifest, rootProject.manifest]));
        if (dependencyFree) {
            const req = requirements.find(r => r.id === `lock:${project.manifest.path}`);
            if (req)
                requirements[requirements.indexOf(req)] = { ...req, applicability: 'not-applicable', disposition: 'resolved', evidence: members.map(p => p.manifest), reason: 'Entire declared npm workspace has no dependencies or locks; no locked installation required' };
        }
        if (owner && lock.status === 'available') {
            const req = requirements.find(r => r.id === `lock:${project.manifest.path}`);
            if (req)
                requirements[requirements.indexOf(req)] = { ...req, disposition: 'resolved', evidence: [lock.value], reason: 'Declared workspace uses root npm lock' };
        }
        const targetArray = (key) => Array.isArray(manifest[key]) ? manifest[key].filter((v) => typeof v === 'string') : [];
        const manager = manifest.packageManager;
        const managerMatch = typeof manager === 'string' ? /^(npm)@([^+]+)(?:\+.*)?$/.exec(manager) : null;
        const packageManager = manager === undefined ? { status: 'available', value: { name: 'npm', constraint: null } } :
            managerMatch ? { status: 'available', value: { name: 'npm', constraint: managerMatch[2] } } : { status: 'unsupported', reason: 'Non-npm or dynamic package manager declaration requires host collector' };
        return { ...project, lock, languages: [...languages.values()].sort((a, b) => a.value < b.value ? -1 : 1), details: {
                ecosystem: 'npm', frameworks, entryPoints, files, changedFiles: changed.filter(p => owns(project.root, p)).sort(), workspaceRoot: owner,
                relationships: [...workspaceOwner].filter(([, parent]) => parent === project.id).map(([member]) => ({ project: member, kind: 'workspace' })),
                target: { os: targetArray('os'), cpu: targetArray('cpu') }, packageManager, lockOrigin: lock.status === 'available' ? 'repository' : 'absent', services: [],
            } };
    });
}
