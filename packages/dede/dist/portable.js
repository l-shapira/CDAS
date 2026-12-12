import { canonical, digest, digestBytes, immutable, relativePath } from './canonical.js';
import { discoveryCoverage } from './coverage.js';
import { diagnostics } from './diagnostics.js';
import { sanitizer } from './privacy.js';
import { DedeError, RULES_VERSION } from './types.js';
import { plan as derivePlan } from './plan.js';
import { validate } from './schema.js';
import { associateProjects } from './association.js';
export { validate, environmentSchema } from './schema.js';
function validateDocument(doc, context) {
    const profile = doc.profile, plan = doc.plan, inventory = profile.inventory;
    if (profile.schemaVersion !== '1.0.0' || plan.schemaVersion !== '1.0.0')
        throw new DedeError('UNSUPPORTED_VERSION', 'Unsupported environment schema');
    if (profile.rulesVersion !== RULES_VERSION || plan.rulesVersion !== RULES_VERSION)
        throw new DedeError('UNSUPPORTED_VERSION', 'Load with the DEDE package version matching the exported rules');
    if (profile.sourceDigest !== context.sourceDigest || plan.sourceDigest !== profile.sourceDigest || inventory.rootIdentity !== context.rootIdentity ||
        inventory.scopeIdentity !== context.scopeIdentity || inventory.binding !== context.binding || plan.inputs.policy.identity !== context.policyIdentity || digest(plan.inputs.policy) !== context.policyDigest)
        throw new DedeError('BINDING_MISMATCH', 'Export context differs from authorized source, scope or policy');
    if (digest(inventory) !== profile.sourceDigest)
        throw new DedeError('INTEGRITY_MISMATCH', 'Inventory source digest mismatch');
    const { environmentId, ...configuration } = plan;
    if (digest(configuration) !== environmentId)
        throw new DedeError('INTEGRITY_MISMATCH', 'Configuration digest mismatch');
    if (derivePlan(profile, plan.inputs, plan.cancelled ? { signal: AbortSignal.abort() } : {}).environmentId !== plan.environmentId)
        throw new DedeError('INTEGRITY_MISMATCH', 'Plan is inconsistent with production planning rules');
    const paths = new Map(inventory.entries.map(e => [relativePath(e.path), e]));
    if (paths.size !== inventory.entries.length)
        throw new DedeError('SCHEMA_INVALID', 'Duplicate inventory path');
    const refs = (value, allowed) => {
        if (!value || typeof value !== 'object')
            return;
        if ('path' in value && 'digest' in value && 'key' in value) {
            const ref = value;
            if (allowed.get(relativePath(ref.path)) !== ref.digest)
                throw new DedeError('INTEGRITY_MISMATCH', 'Source evidence reference differs from bound inventory or explicit overlay');
        }
        for (const child of Object.values(value))
            refs(child, allowed);
    };
    const sourceReferences = new Map(inventory.entries.filter(e => e.digest !== null).map(e => [e.path, e.digest]));
    refs(profile, sourceReferences);
    const planningReferences = new Map(sourceReferences);
    for (const overlay of plan.inputs.context?.overlays ?? []) {
        const path = relativePath(overlay.path);
        if (overlay.sourceDigest !== profile.sourceDigest || (planningReferences.has(path) && planningReferences.get(path) !== overlay.digest))
            throw new DedeError('BINDING_MISMATCH', 'Overlay cannot replace original source or use a different snapshot');
        planningReferences.set(path, overlay.digest);
        if (overlay.artifact) {
            const artifact = doc.artifacts.find(a => a.path === relativePath(overlay.artifact));
            if (!artifact?.required || artifact.digest !== overlay.digest)
                throw new DedeError('ARTIFACT_UNAVAILABLE', 'Planning overlay requires its matching supporting artifact');
        }
    }
    refs(plan, planningReferences);
    const projectIds = new Set(profile.projects.map(p => p.id));
    if (projectIds.size !== profile.projects.length || plan.recipes.some(r => !projectIds.has(r.project)))
        throw new DedeError('SCHEMA_INVALID', 'Invalid project reference');
    if (profile.discovery) {
        const requirements = [];
        const graph = associateProjects(profile.projects, inventory, requirements, profile.discovery.relationships, profile.projects.flatMap(p => p.details?.changedFiles ?? []), profile.discovery.containers);
        if (digest(graph.graph) !== digest(profile.discovery) || requirements.some(expected => !profile.requirements.some(actual => digest(actual) === digest(expected))))
            throw new DedeError('INTEGRITY_MISMATCH', 'Project association/relationship coverage differs from bound discovery');
    }
    const commands = new Map(plan.recipes.flatMap(r => r.commands.map(c => [c.id, c])));
    if (commands.size !== plan.recipes.reduce((n, r) => n + r.commands.length, 0))
        throw new DedeError('SCHEMA_INVALID', 'Duplicate command identity');
    const requirements = new Set([...profile.requirements, ...plan.requirements].map(r => r.id));
    const visit = (id, stack, done) => {
        if (done.has(id))
            return;
        if (stack.has(id)) {
            if (plan.execution?.actions.find(a => a.id === id)?.status === 'blocked')
                return;
            throw new DedeError('SCHEMA_INVALID', 'Command prerequisite cycle');
        }
        stack.add(id);
        for (const dep of commands.get(id)?.prerequisites ?? []) {
            if (commands.has(dep))
                visit(dep, stack, done);
            else if (!requirements.has(dep) && plan.execution?.actions.find(a => a.id === id)?.status !== 'blocked')
                throw new DedeError('SCHEMA_INVALID', 'Unknown command prerequisite');
        }
        stack.delete(id);
        done.add(id);
    };
    const done = new Set();
    for (const command of commands.values()) {
        if (command.cwd !== '.')
            relativePath(command.cwd);
        visit(command.id, new Set(), done);
    }
    for (const recipe of plan.recipes) {
        const { recipeId, ...configuration } = recipe;
        if (!recipeId || digest(configuration) !== recipeId)
            throw new DedeError('INTEGRITY_MISMATCH', 'Recipe digest mismatch');
        if (recipe.cwd !== '.')
            relativePath(recipe.cwd);
    }
    const expectedCoverage = discoveryCoverage(profile.requirements, { cancelled: profile.coverage.status === 'CANCELLED', cannotStart: profile.coverage.status === 'BLOCKED' });
    if (digest(expectedCoverage) !== digest(profile.coverage))
        throw new DedeError('INTEGRITY_MISMATCH', 'Discovery coverage inconsistent');
    if (digest(doc.reconciliation.observations) !== doc.reconciliation.observationsDigest)
        throw new DedeError('INTEGRITY_MISMATCH', 'Observation digest mismatch');
    if (context.requireSignature && (doc.signature.status !== 'available' || doc.signature.value.outcome !== 'trusted' || doc.signature.value.policy !== context.signaturePolicy))
        throw new DedeError('SIGNATURE_REQUIRED', 'Host-required trusted signature missing');
    if (doc.signature.status === 'available') {
        const { signature: ignored, ...unsigned } = doc;
        void ignored;
        if (digest(unsigned) !== doc.signature.value.signedDigest)
            throw new DedeError('INTEGRITY_MISMATCH', 'Host signature result covers different document content');
    }
}
async function checkArtifacts(doc, context, options) {
    if (options.artifacts.scopeIdentity !== context.scopeIdentity)
        throw new DedeError('BINDING_MISMATCH', 'Artifact access scope differs');
    const limitations = [], seen = new Set();
    let total = 0;
    const all = [...doc.artifacts, ...doc.reconciliation.observations.flatMap(o => o.artifacts)];
    const declarations = new Map();
    for (const artifact of all) {
        const path = relativePath(artifact.path);
        if (declarations.has(path) && digest(declarations.get(path)) !== digest(artifact))
            throw new DedeError('INTEGRITY_MISMATCH', 'Conflicting artifact descriptors');
        declarations.set(path, artifact);
    }
    for (const artifact of declarations.values()) {
        if (seen.has(artifact.path))
            continue;
        seen.add(artifact.path);
        if (options.signal?.aborted)
            throw new DedeError('CANCELLED', 'Artifact inspection cancelled');
        if (!Number.isSafeInteger(artifact.bytes) || artifact.bytes < 0 || !/^sha256:[0-9a-f]{64}$/.test(artifact.digest))
            throw new DedeError('SCHEMA_INVALID', 'Invalid artifact binding');
        total += artifact.bytes;
        if (total > context.maxArtifactBytes)
            throw new DedeError('INVALID_INPUT', 'Artifact byte budget exceeded');
        let result;
        try {
            result = await options.artifacts.read(artifact.path, options.signal);
        }
        catch {
            result = { status: 'unreadable', reason: 'Artifact reader failed' };
        }
        if (result.status !== 'available') {
            if (artifact.required)
                throw new DedeError('ARTIFACT_UNAVAILABLE', 'Required artifact unavailable');
            limitations.push(`Optional artifact unavailable: ${artifact.path}`);
            continue;
        }
        if (options.artifacts.scopeIdentity !== context.scopeIdentity)
            throw new DedeError('BINDING_MISMATCH', 'Artifact access scope changed');
        if (result.value.byteLength !== artifact.bytes || digestBytes(result.value) !== artifact.digest)
            throw new DedeError('INTEGRITY_MISMATCH', 'Artifact bytes differ from declared digest or size');
        if (!artifact.sanitized)
            throw new DedeError('INVALID_INPUT', 'Host artifact sanitization attestation missing');
        if (/^(text\/|application\/(?:json|xml|[^;]+\+json))/.test(artifact.mediaType)) {
            let text;
            try {
                text = new TextDecoder('utf-8', { fatal: true }).decode(result.value);
            }
            catch {
                throw new DedeError('INVALID_INPUT', 'Invalid textual artifact encoding');
            }
            const scrub = sanitizer(options.privacy);
            if (/^application\/(?:json|[^;]+\+json)/.test(artifact.mediaType)) {
                let value;
                try {
                    value = JSON.parse(text);
                }
                catch {
                    throw new DedeError('INVALID_INPUT', 'Invalid JSON artifact');
                }
                if (canonical(scrub.clean(value)) !== canonical(value))
                    throw new DedeError('INVALID_INPUT', 'Unsanitized JSON artifact refused');
            }
            else if (scrub.text(text) !== text)
                throw new DedeError('INVALID_INPUT', 'Unsanitized textual artifact refused');
        }
    }
    return limitations;
}
export function createDocument(profile, plan, reconciliation, artifacts = []) {
    return immutable({ schemaVersion: '1.0.0', profile: structuredClone(profile), plan: structuredClone(plan), reconciliation: structuredClone(reconciliation),
        artifacts: structuredClone(artifacts), privacy: { redacted: [...(profile.privacy?.redacted ?? []), ...reconciliation.privacy.redacted].sort(),
            truncated: [...(profile.privacy?.truncated ?? []), ...reconciliation.privacy.truncated].sort(), omitted: [...(profile.privacy?.omitted ?? []), ...reconciliation.privacy.omitted].sort() },
        signature: { status: 'absent', reason: 'Signing optional unless required by host policy' },
        loaderInstructions: 'Load with @cdas/dede loadBundle and review-authorized artifact reader; supply current source/scope/policy context. Inspection grants no execution authority.' });
}
export async function exportBundle(document, context, options) {
    const bundle = { schemaVersion: '1.0.0', document: structuredClone(document), documentDigest: digest(document) };
    const json = canonical(bundle);
    const loaded = await loadBundle(json, context, options);
    const log = diagnostics(options.logger, options.correlation, options.privacy);
    log.emit({ operation: 'export', source: document.profile.sourceDigest, project: null, level: 'info', outcome: 'validated' });
    return immutable({ json, markdown: renderMarkdown(loaded.bundle.document), bundle: loaded.bundle, limitations: [...loaded.limitations, ...log.failures] });
}
export async function loadBundle(json, context, options) {
    if (!Number.isSafeInteger(context.maxBundleBytes) || !Number.isSafeInteger(context.maxArtifactBytes) || context.maxBundleBytes < 0 || context.maxArtifactBytes < 0 || Buffer.byteLength(json) > context.maxBundleBytes)
        throw new DedeError('INVALID_INPUT', 'Invalid or exceeded portable byte budget');
    if (options.signal?.aborted)
        throw new DedeError('CANCELLED', 'Load cancelled');
    let raw;
    try {
        raw = JSON.parse(json);
    }
    catch {
        throw new DedeError('SCHEMA_INVALID', 'Invalid portable JSON');
    }
    const scrub = sanitizer(options.privacy);
    if (canonical(scrub.clean(raw)) !== canonical(raw))
        throw new DedeError('INVALID_INPUT', 'Portable data contains unsanitized or truncated text');
    if (raw && typeof raw === 'object' && 'schemaVersion' in raw && raw.schemaVersion !== '1.0.0')
        throw new DedeError('UNSUPPORTED_VERSION', 'Unsupported portable schema version');
    validate('PortableBundle', raw);
    if (digest(raw.document) !== raw.documentDigest)
        throw new DedeError('INTEGRITY_MISMATCH', 'Document digest mismatch');
    validateDocument(raw.document, context);
    if (context.requireSignature || raw.document.signature.status === 'available') {
        const { signature, ...unsigned } = raw.document;
        const verified = await options.verifySignature?.(digest(unsigned), signature, options.signal);
        if (context.requireSignature && (verified?.status !== 'available' || verified.value.outcome !== 'trusted' || verified.value.policy !== context.signaturePolicy ||
            signature.status !== 'available' || verified.value.signer !== signature.value.signer))
            throw new DedeError('SIGNATURE_REQUIRED', 'Current host signature verification is required; bundle claims are not trust evidence');
    }
    const limitations = await checkArtifacts(raw.document, context, options);
    return immutable({ bundle: raw, limitations });
}
export function renderMarkdown(document) {
    const escape = (s) => s.replace(/[\\`*_{}[\]<>|]/g, '\\$&').replace(/[\r\n]/g, ' ');
    const lines = [`# DEDE environment specification`, '', `Schema: ${document.schemaVersion}; rules: ${document.profile.rulesVersion}`,
        `Source: ${document.profile.sourceDigest}`, `Configuration: ${document.plan.environmentId}`, '',
        `Discovery: **${document.profile.coverage.status}** (${document.profile.coverage.resolved}/${document.profile.coverage.required}). This is not an execution verdict.`, ''];
    for (const recipe of document.plan.recipes) {
        lines.push(`## ${escape(recipe.project)}`, '', `Runtime: ${escape(recipe.runtime.tool)} ${escape(recipe.runtime.selected ?? 'unresolved')}; manager: ${escape(recipe.packageManager)}; cwd: ${escape(recipe.cwd)}`, '', `Manifest: ${escape(recipe.manifest.path)}; lock: ${escape(recipe.lock.status === 'available' ? recipe.lock.value.path : recipe.lock.status)}`, '', `Alternatives: ${recipe.runtime.alternatives.map(escape).join(', ') || 'none'}`, '');
        for (const command of recipe.commands)
            lines.push(`- ${escape(command.purpose)}: ${escape(command.kind === 'exec' ? [command.executable, ...command.argv].map(v => JSON.stringify(v)).join(' ') : command.expression)}; cwd ${escape(command.cwd)}; requires ${command.prerequisites.map(escape).join(', ') || 'none'}; parser ${escape(command.parser.status === 'available' ? `${command.parser.value.id}@${command.parser.value.version} (${command.parser.value.format})` : command.parser.status)}`);
        lines.push('', ...recipe.unresolved.map(r => `- Unresolved: ${escape(r)}`), '');
    }
    if (document.plan.execution) {
        const execution = document.plan.execution;
        lines.push('## Combined execution plan', '', `Planning rules: ${execution.version}. Profiles are declarations; worker observations and authorization remain required.`, '');
        for (const tool of execution.tools)
            lines.push(`- Tool ${escape(tool.id)}: project ${escape(tool.project)}; ${escape(tool.role)} ${escape(tool.selection.tool)} ${escape(tool.selection.selected ?? tool.selection.status)}; constraints ${tool.selection.declarations.map(d => escape(d.constraint)).join(', ') || 'none'}; origin ${escape(tool.selection.origin ?? 'unresolved')}; alternatives ${tool.selection.alternatives.map(escape).join(', ') || 'none'}`);
        for (const group of execution.groups)
            lines.push(`- Group ${escape(group.id)}: ${group.status}; projects ${group.projects.map(escape).join(', ')}; profile ${escape(group.profile.status === 'available' ? group.profile.value.id : group.profile.status)}; ${group.reasons.map(escape).join('; ')}`);
        for (const action of execution.actions)
            lines.push(`- Action ${escape(action.id)}: ${action.status}; project ${escape(action.project)}; group ${escape(action.group)}; tools ${action.tools.map(escape).join(', ')}; prerequisites ${action.prerequisites.map(escape).join(', ') || 'none'}`);
        lines.push('', ...execution.unresolved.map(reason => `- Unresolved: ${escape(reason)}`), '');
    }
    lines.push('## Environment requirements', '');
    for (const req of [...document.profile.requirements, ...document.plan.requirements])
        lines.push(`- ${escape(req.id)}: ${req.disposition}; ${escape(req.reason)}; evidence ${req.evidence.map(e => escape(`${e.path}#${e.key}`)).join(', ') || 'unavailable'}`);
    lines.push('', '## Environment comparisons and gaps', '');
    for (const gap of document.reconciliation.gaps)
        lines.push(`- ${escape(gap.requirement)}: ${gap.disposition}; expected ${escape(gap.expected)}; observed ${escape(gap.observed.status === 'available' ? gap.observed.value : gap.observed.status)}; evidence ${gap.history.map(escape).join(', ') || 'unprobed'}`);
    lines.push('', '## Artifacts', '', ...document.artifacts.map(a => `- ${escape(a.path)}: ${a.digest}; ${a.bytes} bytes; ${a.completeness}`), '', '## Limitations and privacy', '', ...[...document.profile.limitations, ...document.reconciliation.limitations].map(s => `- ${escape(s)}`), `- Redacted fields: ${document.privacy.redacted.length}; truncated: ${document.privacy.truncated.length}; omitted: ${document.privacy.omitted.length}`, '', document.loaderInstructions, '');
    return lines.join('\n');
}
/** A checked proposal for the host's execution boundary. No process or authorization is created here. */
export function prepareDispatch(bundle, commandId, input) {
    validate('PortableBundle', bundle);
    if (digest(bundle.document) !== bundle.documentDigest)
        throw new DedeError('INTEGRITY_MISMATCH', 'Bundle changed after loading');
    validateDocument(bundle.document, input.context);
    if (!input.authorized)
        throw new DedeError('AUTHORIZATION_REQUIRED', 'Current host execution authorization required');
    if (input.currentBinding !== bundle.document.profile.inventory.binding)
        throw new DedeError('BINDING_MISMATCH', 'Source changed; new baseline required');
    const recipe = bundle.document.plan.recipes.find(r => r.commands.some(c => c.id === commandId));
    const command = recipe?.commands.find(c => c.id === commandId);
    if (!recipe || !command)
        throw new DedeError('INVALID_INPUT', 'Unknown command identity');
    const execution = bundle.document.plan.execution;
    if (execution) {
        const action = execution.actions.find(a => a.command === commandId);
        const group = execution.groups.find(g => g.id === action?.group);
        if (!action || action.status !== 'planned' || group?.status !== 'planned')
            throw new DedeError('INVALID_INPUT', 'Combined action or execution group requires resolution');
        if ([...action.prerequisites, ...action.tools.map(id => `${id}:observed`)].some(id => !input.completedPrerequisites.includes(id)))
            throw new DedeError('INVALID_INPUT', 'Combined graph prerequisites or scoped tool observations not established by host');
    }
    const limits = recipe.requestedLimits;
    if (limits?.status === 'available' && bundle.document.plan.recipes.reduce((count, r) => count + r.commands.length, 0) > limits.value.maxCommands)
        throw new DedeError('INVALID_INPUT', 'Effective command budget exceeded');
    const executionText = command.kind === 'shell' ? command.expression : [command.executable, ...command.argv].join(' ');
    if (/\[(?:REDACTED|TRUNCATED)\]/.test(executionText))
        throw new DedeError('INVALID_INPUT', 'Sanitized display command cannot be executed; host must supply safe executable semantics');
    if (recipe.runtime.status !== 'selected' || recipe.requestedLimits?.status !== 'available' || recipe.unresolved.some(v => /cancelled|incompatible|mismatch|requires resolution|Target platform comparison unresolved/.test(v)))
        throw new DedeError('INVALID_INPUT', 'Recipe has unresolved execution prerequisites');
    if (command.prerequisites.some(p => !input.completedPrerequisites.includes(p)))
        throw new DedeError('INVALID_INPUT', 'Command prerequisites are not established by host');
    return immutable(structuredClone(command));
}
