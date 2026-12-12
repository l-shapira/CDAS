import { canonical, digest, digestBytes, immutable, relativePath } from './canonical.js';
import { discoveryCoverage } from './coverage.js';
import { enrichProjects, lockDetails, parserFor, workspacePatterns } from './discovery.js';
import { sanitizer } from './privacy.js';
import { diagnostics } from './diagnostics.js';
import { associateProjects } from './association.js';
import { collectStatic } from './static.js';
import { noDependencySetup } from './dependency-setup.js';
import { validate } from './schema.js';
import { DedeError, RULES_VERSION, SCHEMA_VERSION } from './types.js';
export function requirement(id, subject, disposition, reason, evidence = [], domain = 'discovery', policy = `rules:${RULES_VERSION}`) {
    return { id, subject, domain, applicability: 'applicable', required: true, disposition,
        predicate: reason, reason, evidence, evidenceNeeded: ['Bound source declaration or explicitly supported collector'],
        severity: 'required', policy, owner: domain === 'setup' ? 'CDAS' : 'DEDE', prerequisites: [] };
}
function object(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value))
        throw new Error('Expected object');
    return value;
}
function parse(bytes) { return object(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))); }
function strings(value) {
    if (value === undefined)
        return {};
    const record = object(value);
    if (!Object.values(record).every(v => typeof v === 'string'))
        throw new Error('Expected string values');
    return record;
}
const unsupported = /(^|\/)(pyproject\.toml|requirements[^/]*\.txt|setup\.(?:py|cfg)|Pipfile(?:\.lock)?|poetry\.lock|uv\.lock|Makefile|GNUmakefile|meson\.build|configure\.ac|BUILD\.bazel|WORKSPACE|Cargo\.(?:toml|lock)|go\.(?:mod|sum)|pom\.xml|build\.gradle(?:\.kts)?|[^/]+\.(?:csproj|fsproj|vbproj|vcxproj|sln|props|targets)|global\.json|CMakeLists\.txt|CMakePresets\.json|vcpkg\.json|conanfile\.(?:txt|py)|Dockerfile|compose\.ya?ml|docker-compose\.ya?ml|[^/]+\.ya?ml)$/;
/** No direct filesystem, process, network or host singleton access. */
export async function capture(input) {
    // Copy caller-owned data before awaiting the host reader.
    const inventory = structuredClone(input.inventory);
    const scrub = sanitizer(input.privacy);
    for (const id of [inventory.rootIdentity, inventory.scopeIdentity, inventory.binding, ...inventory.entries.map(e => e.path)])
        scrub.identity(id);
    const safeInventory = scrub.clean(inventory);
    if (canonical(safeInventory) !== canonical(inventory))
        throw new DedeError('INVALID_INPUT', 'Inventory contains sensitive metadata; host must sanitize it before binding');
    if (input.reader.binding !== inventory.binding)
        throw new DedeError('BINDING_MISMATCH', 'Reader and inventory bindings differ');
    const seen = new Set();
    for (const entry of inventory.entries) {
        const path = relativePath(entry.path);
        if (seen.has(path))
            throw new DedeError('INVALID_INPUT', 'Duplicate normalized inventory path');
        seen.add(path);
        if (entry.bytes !== null && (!Number.isSafeInteger(entry.bytes) || entry.bytes < 0))
            throw new DedeError('INVALID_INPUT', 'Invalid inventory size');
        if (entry.digest !== null && !/^sha256:[0-9a-f]{64}$/.test(entry.digest))
            throw new DedeError('INVALID_INPUT', 'Invalid inventory digest');
    }
    const normalized = { ...inventory, entries: inventory.entries.map(e => ({ ...e, path: relativePath(e.path) })).sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0) };
    for (const limit of Object.values(normalized.limits))
        if (!Number.isSafeInteger(limit) || limit < 0)
            throw new DedeError('INVALID_INPUT', 'Invalid inventory limits');
    canonical(normalized);
    const sourceDigest = digest(normalized);
    const requirements = [];
    const projects = [];
    const manifests = new Map();
    const locks = new Map();
    const limitations = new Set();
    const cannotStart = !inventory.rootIdentity || !inventory.scopeIdentity || !inventory.binding;
    let bytesRead = 0;
    let reads = 0;
    const diagnostic = diagnostics(input.logger, input.correlation, input.privacy);
    const emit = (outcome) => {
        // Diagnostics contain only controlled labels and digests, never source text or exceptions.
        diagnostic.emit({ level: outcome === 'COMPLETE' ? 'info' : 'warn', operation: 'capture', source: sourceDigest, project: null, outcome });
        for (const failure of diagnostic.failures)
            limitations.add(failure);
    };
    const readOnce = async (path) => {
        const entry = normalized.entries.find(e => e.path === path);
        if (!entry)
            return { status: 'absent', reason: 'No inventory entry' };
        if (entry.status !== 'available')
            return { status: entry.status, reason: `Inventory status: ${entry.status}` };
        if (entry.type !== 'file')
            return { status: 'unsupported', reason: 'Only authorized regular files are read' };
        if (/(^|\/)(node_modules|vendor|\.git|dist|build|out|obj|\.venv)(\/|$)|(^|\/)(\.env(?:\..*)?|.*\.(?:pem|key|pfx)|credentials(?:\..*)?)$/i.test(path))
            return { status: 'denied', reason: 'Credential/vendor/build-output exclusion' };
        if (entry.bytes === null || entry.digest === null)
            return { status: 'unreadable', reason: 'Missing byte binding' };
        if (entry.bytes > inventory.limits.maxFileBytes || bytesRead + entry.bytes > inventory.limits.maxTotalBytes || reads >= inventory.limits.maxFiles) {
            return { status: 'truncated', reason: 'Effective read limit exceeded' };
        }
        if (input.signal?.aborted)
            return { status: 'unreadable', reason: 'Cancelled before read' };
        reads++;
        bytesRead += entry.bytes;
        let result;
        try {
            result = await input.reader.read(path, input.signal);
        }
        catch {
            return { status: 'unreadable', reason: 'Bound reader failed or was cancelled' };
        }
        if (input.reader.binding !== inventory.binding)
            throw new DedeError('BINDING_MISMATCH', 'Reader binding changed during capture');
        if (result.status !== 'available')
            return { status: result.status, reason: `Bound reader status: ${result.status}` };
        if (result.value.byteLength !== entry.bytes || digestBytes(result.value) !== entry.digest)
            throw new DedeError('INTEGRITY_MISMATCH', 'Read bytes differ from bound inventory');
        return { status: 'available', value: result.value.slice() };
    };
    const cachedReads = new Map();
    const read = async (path) => {
        let result = cachedReads.get(path);
        if (!result) {
            result = readOnce(path);
            cachedReads.set(path, result);
        }
        const value = await result;
        return value.status === 'available' ? { status: 'available', value: value.value.slice() } : value;
    };
    if (cannotStart)
        requirements.push(requirement('source:identity', '.', 'blocked', 'Source identity, scope or binding missing'));
    if (!cannotStart)
        for (const entry of normalized.entries) {
            if (input.signal?.aborted)
                break;
            const path = entry.path;
            if (!path.endsWith('/package.json') && path !== 'package.json') {
                if (unsupported.test(path))
                    requirements.push(requirement(`collector:${path}`, path, 'unsupported', 'Static collector not implemented for declaration'));
                continue;
            }
            const result = await read(path);
            if (result.status !== 'available') {
                requirements.push(requirement(`manifest:${path}`, path, result.status === 'unsupported' ? 'unsupported' : 'unavailable', result.reason));
                continue;
            }
            const root = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '.';
            const ref = (key) => ({ path, digest: entry.digest, key });
            let manifest;
            let scripts;
            const dependencies = [];
            try {
                manifest = scrub.clean(parse(result.value), `manifest/${path}`);
                manifests.set(root, manifest);
                scripts = strings(manifest.scripts);
                for (const [field, relationship] of [['dependencies', 'direct'], ['devDependencies', 'dev'], ['peerDependencies', 'peer'], ['optionalDependencies', 'optional']]) {
                    for (const [name, constraint] of Object.entries(strings(manifest[field])).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) {
                        dependencies.push({ name, relationship, constraint, version: null, integrity: null, location: null, evidence: ref(`/${field}/${name}`) });
                    }
                }
                strings(manifest.engines);
            }
            catch {
                requirements.push(requirement(`manifest:${path}`, root, 'unsupported', 'Invalid or unsupported package manifest shape', [ref('')]));
                continue;
            }
            requirements.push(requirement(`manifest:${path}`, root, 'resolved', 'Manifest statically parsed', [ref('')]));
            // Recognize declarations this collector cannot yet resolve; never substitute npm
            // for an explicitly selected manager or ignore target platform requirements.
            for (const field of ['packageManager', 'os', 'cpu', 'devEngines']) {
                if (manifest[field] !== undefined) {
                    const supported = field === 'packageManager' && typeof manifest[field] === 'string' && /^npm@[^\s]+$/.test(manifest[field]) ||
                        (field === 'os' || field === 'cpu') && Array.isArray(manifest[field]) && manifest[field].every(v => typeof v === 'string');
                    requirements.push(requirement(`configuration:${path}:${field}`, root, supported ? 'resolved' : 'unsupported', supported ? `Declared ${field} retained as a target requirement` : `Declared ${field} requires additional collection`, [ref(`/${field}`)]));
                }
            }
            const lockPath = root === '.' ? 'package-lock.json' : `${root}/package-lock.json`;
            const otherLocks = ['npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml'].map(name => root === '.' ? name : `${root}/${name}`).filter(p => seen.has(p));
            let lock = { status: 'absent', reason: 'No supported repository lock' };
            if (seen.has(lockPath)) {
                const lockResult = await read(lockPath);
                if (lockResult.status === 'available') {
                    const lockEntry = normalized.entries.find(e => e.path === lockPath);
                    const lockRef = { path: lockPath, digest: lockEntry.digest, key: '/packages' };
                    try {
                        const data = scrub.clean(parse(lockResult.value), `lock/${lockPath}`);
                        if (data.lockfileVersion !== 2 && data.lockfileVersion !== 3)
                            throw new Error('Unsupported lock version');
                        const packages = object(data.packages);
                        const lockRoot = object(packages['']);
                        for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
                            const declared = strings(manifest[field]);
                            const recorded = strings(lockRoot[field]);
                            const names = [...new Set([...Object.keys(declared), ...Object.keys(recorded)])].sort();
                            const mismatch = names.find(name => declared[name] !== recorded[name]);
                            if (mismatch !== undefined)
                                throw new Error(`Repository package lock does not match ${field} declaration '${mismatch}'`);
                        }
                        const locations = new Set(Object.keys(packages));
                        for (const [location, raw] of Object.entries(packages).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) {
                            if (!location)
                                continue;
                            const node = object(raw);
                            if (node.hasInstallScript === true) {
                                requirements.push(requirement(`lock-detail:${lockPath}:${location}`, root, 'unresolved', 'Native/install-script prerequisites need host assessment', [lockRef], 'setup'));
                            }
                            dependencies.push({ name: typeof node.name === 'string' ? node.name : location.split('node_modules/').at(-1),
                                relationship: 'transitive', constraint: null, version: typeof node.version === 'string' ? node.version : null,
                                integrity: typeof node.integrity === 'string' ? node.integrity : null, location,
                                evidence: { ...lockRef, key: `/packages/${location}` }, ...lockDetails(node, location, locations) });
                        }
                        locks.set(root, data);
                        lock = { status: 'available', value: lockRef };
                    }
                    catch {
                        lock = { status: 'unsupported', reason: 'Invalid or unsupported npm lock shape/version' };
                    }
                }
                else
                    lock = lockResult;
            }
            if (otherLocks.length)
                lock = { status: 'conflicting', reason: `Additional lock declarations: ${otherLocks.join(', ')}` };
            requirements.push(requirement(`lock:${path}`, root, lock.status === 'available' ? 'resolved' : 'unavailable', lock.status === 'available' ? 'Repository npm lock parsed' : lock.reason, lock.status === 'available' ? [lock.value] : []));
            const commands = Object.entries(scripts).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).filter(([name, expression]) => {
                if (/\[(REDACTED|TRUNCATED)\]/.test(expression)) {
                    requirements.push(requirement(`command:${path}:${name}`, root, 'unavailable', 'Sensitive or truncated command withheld', [ref(`/scripts/${name}`)]));
                    return false;
                }
                return true;
            }).map(([name, expression]) => ({
                id: `${root}:script:${name}`, purpose: name, cwd: root, kind: 'shell', expression, prerequisites: [`${root}:install`], evidence: [ref(`/scripts/${name}`)],
                parser: name === 'test' || name.startsWith('test:') ? parserFor(expression) : { status: 'absent', reason: 'Not a test command' },
            }));
            for (const command of commands.filter(c => c.purpose === 'test' || c.purpose.startsWith('test:')))
                requirements.push(requirement(`parser:${path}:${command.purpose}`, root, command.parser.status === 'available' ? 'resolved' : 'unsupported', command.parser.status === 'available' ? 'Explicit test parser specification collected' : command.parser.reason, command.evidence));
            const workspaces = workspacePatterns(manifest.workspaces);
            if (manifest.workspaces !== undefined)
                requirements.push(requirement(`workspaces:${path}`, root, workspaces.status === 'available' ? 'resolved' : 'unsupported', 'Workspace declaration statically collected', [ref('/workspaces')]));
            const engines = strings(manifest.engines);
            for (const tool of Object.keys(engines).filter(t => t !== 'node').sort())
                requirements.push(requirement(`engine:${path}:${tool}`, root, 'unsupported', 'Additional declared tool constraint requires resolution', [ref(`/engines/${tool}`)]));
            projects.push({ id: root, root, manifest: ref(''), languages: [{ subject: root, value: 'JavaScript', evidenceClass: 'inferred',
                        collector: { name: 'npm-manifest', version: '1.0.0' }, source: ref(''), limitations: ['npm manifest does not establish the complete source language set'] }],
                runtime: engines.node === undefined ? [] : [{ constraint: engines.node, context: 'requirement', evidence: ref('/engines/node') }],
                dependencies, commands, lock, workspaces });
        }
    let enriched = enrichProjects(projects, manifests, normalized, requirements, (input.changedPaths ?? []).map(p => relativePath(scrub.identity(p))), locks);
    const declarations = [];
    const relationships = [];
    const containers = [];
    const collectorCoverage = [{ name: 'npm', version: '2.0.0', formats: ['package.json', 'package-lock.json v2/v3', 'npm workspaces'] }];
    for (const adapter of [...(input.collectors ?? [])].sort((a, b) => a.name < b.name ? -1 : 1)) {
        if (cannotStart || input.signal?.aborted)
            break;
        scrub.identity(adapter.name);
        scrub.identity(adapter.version);
        try {
            const result = scrub.clean(await adapter.collect({ inventory: immutable(structuredClone(normalized)), read,
                ...(input.signal ? { signal: input.signal } : {}) }), `collector/${adapter.name}`);
            validate('CollectorResult', result);
            relationships.push(...(result.relationships ?? []));
            containers.push(...(result.containers ?? []));
            const ids = new Set(enriched.map(p => p.id));
            for (const project of result.projects) {
                noDependencySetup(project, normalized);
                if (ids.has(project.id))
                    throw new DedeError('INVALID_INPUT', 'Collector project identity collision');
                ids.add(project.id);
                enriched.push(project);
            }
            for (const path of result.handledPaths) {
                if (!seen.has(relativePath(path)))
                    throw new DedeError('INVALID_INPUT', 'Collector evidence outside inventory');
                const existing = requirements.find(r => r.id === `collector:${path}`);
                if (existing) {
                    const accounted = result.projects.some(p => p.manifest.path === path) || result.requirements.some(r => r.evidence.some(e => e.path === path)) || result.declarations?.some(d => d.source.path === path) || result.containers?.some(c => c.source.path === path);
                    if (accounted)
                        requirements.splice(requirements.indexOf(existing), 1);
                }
            }
            requirements.push(...result.requirements);
            result.limitations.forEach(v => limitations.add(v));
            declarations.push(...(result.declarations ?? []));
            collectorCoverage.push({ name: adapter.name, version: adapter.version, formats: [...adapter.formats] });
        }
        catch (error) {
            if (error instanceof DedeError)
                throw error;
            requirements.push(requirement(`adapter:${adapter.name}`, '.', 'unavailable', 'Host collector failed; details withheld'));
        }
    }
    const staticResult = await collectStatic(normalized, enriched, read, requirements, input.privacy, input.signal);
    enriched = staticResult.projects;
    declarations.push(...staticResult.declarations);
    // Ecosystem adapters run independently, so an explicitly declared artifact
    // producer may be owned by another collector (for example npm referenced by
    // an MSBuild consumer). Resolve that bound manifest path only after all
    // project sets have been merged; never guess a project by directory order.
    const resolvedRelationships = relationships.map(edge => {
        if (edge.kind !== 'artifact' || edge.resolution.status !== 'unprobed')
            return edge;
        const candidates = enriched.filter(project => project.manifest.path === edge.target);
        const resolution = candidates.length === 1 ? { status: 'available', value: candidates[0].id } :
            candidates.length > 1 ? { status: 'conflicting', reason: 'Artifact producer manifest is ambiguous across collectors' } :
                { status: 'absent', reason: 'Artifact producer manifest is missing from all collectors' };
        return { ...edge, resolution };
    });
    if (new Set(enriched.map(p => p.id)).size !== enriched.length || new Set(requirements.map(r => r.id)).size !== requirements.length)
        throw new DedeError('INVALID_INPUT', 'Duplicate discovery identity');
    const changed = (input.changedPaths ?? []).map(p => relativePath(scrub.identity(p)));
    const associated = associateProjects(enriched, normalized, requirements, resolvedRelationships, changed, containers);
    enriched = associated.projects;
    for (const req of requirements.filter(r => /^(association:|relationship:)/.test(r.id)))
        diagnostic.emit({ operation: 'association', level: req.disposition === 'resolved' ? 'info' : 'warn', source: sourceDigest, project: null, outcome: req.disposition });
    if (!enriched.length && !cannotStart && !input.signal?.aborted)
        requirements.push(requirement('projects', '.', 'unsupported', 'No supported project manifest captured'));
    const coverage = discoveryCoverage(requirements, { cancelled: input.signal?.aborted ?? false, cannotStart });
    emit(coverage.status);
    const facts = [];
    for (const project of [...enriched].sort((a, b) => a.id < b.id ? -1 : 1)) {
        const add = (kind, value, source, limitations, evidenceClass = 'declared') => facts.push({ subject: project.id, kind, value, evidenceClass, collector: { name: `static-${kind}`, version: RULES_VERSION }, source, limitations });
        for (const declaration of project.runtime)
            add('runtime', declaration.constraint, declaration.evidence, [`Declaration context: ${declaration.context}; not an installed-runtime observation`]);
        for (const dependency of project.dependencies) {
            const { evidence, ...value } = dependency;
            add('dependency', canonical(value), evidence, ['Static dependency identity; neither acquisition authenticity nor installed-state proof']);
        }
        for (const command of project.commands)
            add('command', canonical(command), command.evidence[0] ?? project.manifest, ['Declared instructions and parser specification; no execution or approval implied']);
        if (project.lock.status === 'available')
            add('lock', canonical(project.lock.value), project.lock.value, ['Repository lock identity; not proof of installation or upstream authenticity']);
        if (project.workspaces.status === 'available')
            add('workspace', canonical(project.workspaces.value), { ...project.manifest, key: '/workspaces' }, ['Static workspace membership; not shared runtime or service readiness']);
        if (project.details) {
            if (project.details.packageManager.status === 'available')
                add('package-manager', canonical(project.details.packageManager.value), project.manifest, ['Collector-selected manager for static declarations; not an installed-tool observation'], 'inferred');
            if (project.details.target.os.length || project.details.target.cpu.length)
                add('target-platform', canonical(project.details.target), project.manifest, ['Declared target constraints; not observations of the host or execution platform']);
            for (const service of project.details.services)
                add('service', canonical(service), service.evidence, ['Static service topology, image and health declarations; readiness requires host observations']);
        }
    }
    const host = input.host ? { ...scrub.clean({ ...input.host, environment: {} }), environment: scrub.environment(input.host.environment) } : undefined;
    return immutable({ schemaVersion: SCHEMA_VERSION, rulesVersion: RULES_VERSION, parserVersions: Object.fromEntries(collectorCoverage.map(c => [c.name, c.version])),
        sourceDigest, inventory: normalized, projects: enriched.sort((a, b) => a.id < b.id ? -1 : 1), requirements: requirements.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0), coverage,
        discovery: associated.graph, declarations, facts, privacy: { redacted: [...scrub.report().redacted, ...staticResult.privacy.redacted].sort(), truncated: [...scrub.report().truncated, ...staticResult.privacy.truncated].sort(), omitted: [...scrub.report().omitted, ...staticResult.privacy.omitted].sort() }, collectorCoverage, ...(host ? { host } : {}),
        limitations: [...limitations, 'Static discovery; unsupported formats remain explicit. No execution or application verdict.'] });
}
