import semver from 'semver';
import { digest, immutable } from './canonical.js';
import { diagnostics } from './diagnostics.js';
import { sanitizer } from './privacy.js';
import { validate } from './schema.js';
import { noDependencySetup } from './dependency-setup.js';
import { DedeError } from './types.js';
export function reconcile(profile, plan, input) {
    if (profile.sourceDigest !== plan.sourceDigest)
        throw new DedeError('BINDING_MISMATCH', 'Profile and plan sources differ');
    const scrub = sanitizer(input.privacy);
    const log = diagnostics(input.logger, input.correlation, input.privacy);
    const observations = input.observations.map(o => ({ ...scrub.clean({ ...o, environment: {} }, `observation/${o.id}`), environment: scrub.environment(o.environment) }))
        .sort((a, b) => a.sequence - b.sequence || (a.id < b.id ? -1 : 1));
    for (const observation of observations) {
        validate('Observation', observation);
        if (observation.durationMs < 0 || observation.output.capBytes < 0 || observation.output.capturedBytes < 0)
            throw new DedeError('INVALID_INPUT', 'Negative host observation measurement');
    }
    if (new Set(observations.map(o => o.id)).size !== observations.length || observations.some(o => !Number.isSafeInteger(o.sequence) || o.sequence < 0))
        throw new DedeError('INVALID_INPUT', 'Duplicate observation or invalid sequence');
    const comparisons = [], gaps = [], proposals = [];
    const ineligible = [];
    const eligible = observations.filter(o => {
        const recipe = plan.recipes.find(r => r.project === o.project);
        const matches = o.sourceDigest === plan.sourceDigest && o.scopeIdentity === profile.inventory.scopeIdentity && o.policyIdentity === plan.inputs.policy.identity &&
            o.environmentId === plan.environmentId && recipe?.recipeId === o.recipeId;
        if (!matches)
            ineligible.push({ observation: o.id, reason: 'Source, scope, policy, configuration or recipe binding mismatch' });
        return matches;
    });
    const limitations = [];
    if (plan.inputs.context?.replay.required)
        limitations.push(eligible.some(observation => observation.kind === 'replay')
            ? 'Host replay records retained; CDAS owns clean-attempt provenance, predicate enforcement and any reproduction claim'
            : 'Host replay comparison pending: configured predicates have no applicable CDAS replay observation');
    if (input.remedyPolicy.status !== 'available')
        limitations.push('Remedy policy unavailable; no remedies eligible');
    const policy = input.remedyPolicy.status === 'available' ? input.remedyPolicy.value : null;
    if (policy && (![policy.remainingActions, policy.maxAttemptsPerRequirement].every(v => Number.isSafeInteger(v) && v >= 0) || !policy.identity))
        throw new DedeError('INVALID_INPUT', 'Invalid remedy budget');
    const dispositions = scrub.clean(input.dispositions);
    for (const recipe of plan.recipes) {
        const relevant = eligible.filter(o => o.project === recipe.project);
        function compare(requirement, property, expected, matches, kind = 'property') {
            const candidates = relevant.filter(o => kind === 'installation' ? o.kind === 'installation' : (o.kind === 'property' || o.kind === 'execution') && o.properties[property] !== undefined);
            const latest = candidates.at(-1);
            const sameSequence = latest ? candidates.filter(o => o.sequence === latest.sequence) : [];
            const valueOf = (o) => kind === 'installation' ? { status: 'available', value: o.outcome } : o.outcome !== 'succeeded' ? { status: 'unprobed', reason: 'Host property action did not succeed' } :
                o.properties[property]?.status === 'available' ? { status: 'available', value: String(o.properties[property].value) } :
                    { status: o.properties[property]?.status ?? 'unprobed', reason: 'Property observation unavailable' };
            let observed = latest ? valueOf(latest) : { status: 'unprobed', reason: 'No applicable host property observation' };
            if (new Set(sameSequence.map(o => digest(valueOf(o)))).size > 1)
                observed = { status: 'conflicting', reason: 'Contradictory observations at same sequence' };
            const status = observed.status === 'available' ? matches(observed.value) ? 'match' : 'mismatch' : 'unknown';
            const comparison = { requirement, project: recipe.project, property, expected, observed, status,
                observations: sameSequence.map(o => o.id), reason: status === 'match' ? 'Host-attributed property agrees; scope of proof is limited to this predicate' : 'Environment predicate unresolved or differs' };
            comparisons.push(comparison);
            const history = candidates.map(o => o.id);
            const disposition = dispositions.find(d => d.requirement === requirement);
            if (disposition && (!disposition.authority || !disposition.reason))
                throw new DedeError('INVALID_INPUT', 'Host disposition requires authority and justification');
            const gap = { id: `gap:${requirement}`, project: recipe.project, requirement, owner: 'CDAS', expected, observed,
                disposition: status === 'match' ? 'resolved' : disposition?.disposition ?? 'open', history,
                authority: disposition ? { status: 'available', value: { authority: disposition.authority, reason: disposition.reason } } : { status: 'absent', reason: 'No host disposition' }, proposals: [] };
            gaps.push(gap);
            const state = digest({ source: plan.sourceDigest, recipe: recipe.recipeId ?? null, requirement, expected, observed,
                setup: candidates.map(o => ({ kind: o.kind, outcome: o.outcome, properties: o.properties })).filter((o, i, all) => all.findIndex(p => digest(p) === digest(o)) === i) });
            const attempts = input.attempts.filter(a => a.requirement === requirement);
            const lastAttempt = attempts.at(-1);
            const repeated = attempts.some(a => a.state === state);
            if (gap.disposition !== 'open' || !policy || policy.approval === 'denied' || input.signal?.aborted ||
                attempts.length >= policy.maxAttemptsPerRequirement || attempts.some(a => a.classification === 'permanent' && a.state === state) || repeated)
                return;
            const transient = lastAttempt?.classification === 'transient';
            if (lastAttempt && !transient && lastAttempt.classification !== 'changed-input')
                return;
            if (transient && !policy.allowTransientRetry)
                return;
            const candidate = { project: recipe.project, requirement, kind: transient ? 'transient-rerun' : property === 'runtime.version' ? 'provision-runtime' :
                    kind === 'installation' ? 'install-dependencies' : 'probe-property',
                recipeId: recipe.recipeId ?? digest(recipe), prerequisites: property === 'runtime.version' ? [] : [`${recipe.project}:runtime`], state, authority: 'host-authorization-required' };
            const proposal = { ...candidate, id: digest(candidate) };
            proposals.push(proposal);
        }
        const selected = recipe.runtime.selected;
        if (selected !== null)
            compare(`${recipe.project}:runtime`, 'runtime.version', selected, value => {
                const expectedVersion = /^\d+(?:\.\d+){0,2}$/.test(selected) ? semver.coerce(selected) : null, actualVersion = /^v?\d+(?:\.\d+){0,2}$/.test(value) ? semver.coerce(value) : null;
                return expectedVersion !== null && actualVersion !== null && semver.eq(expectedVersion, actualVersion);
            });
        else
            compare(`${recipe.project}:runtime`, 'runtime.version', 'Unresolved selection', () => false);
        const project = profile.projects.find(p => p.id === recipe.project);
        if (!project || !noDependencySetup(project, profile.inventory))
            compare(`${recipe.project}:dependencies`, 'dependencies.installation', 'succeeded', value => value === 'succeeded', 'installation');
        const cwdObservation = relevant.filter(o => (o.kind === 'property' || o.kind === 'execution') && o.properties.cwd !== undefined).at(-1);
        const observedCommand = cwdObservation?.command;
        const declaredCommand = observedCommand?.status === 'available' ? recipe.commands.find(command => command.id === observedCommand.value.id && digest(command) === digest(observedCommand.value)) : undefined;
        const expectedCwd = declaredCommand?.cwd ?? recipe.cwd;
        compare(`${recipe.project}:cwd`, 'cwd', expectedCwd, value => value.replaceAll('\\', '/') === expectedCwd);
        for (const service of profile.projects.find(p => p.id === recipe.project)?.details?.services ?? []) {
            compare(`${recipe.project}:service:${service.name}`, `service.${service.name}.ready`, 'true', value => value === 'true');
            if (service.image.status === 'available')
                compare(`${recipe.project}:image:${service.name}`, `service.${service.name}.image`, service.image.value, value => value === (service.image.status === 'available' ? service.image.value : ''));
        }
        const limits = recipe.requestedLimits;
        if (limits?.status === 'available') {
            compare(`${recipe.project}:network`, 'controls.network', limits.value.network, value => value === limits.value.network);
            compare(`${recipe.project}:memory`, 'controls.memoryBytes', String(limits.value.memoryBytes), value => Number(value) <= limits.value.memoryBytes && Number(value) > 0);
        }
    }
    // Select against the complete comparison graph, rather than spending the budget
    // while traversing observations. A dependent can be proposed only after its
    // prerequisites are resolved or have an earlier eligible proposal. Authorization
    // and successful verification of those prerequisites still belong to CDAS.
    const pending = [...proposals].sort((a, b) => a.project.localeCompare(b.project, 'en') || a.requirement.localeCompare(b.requirement, 'en'));
    proposals.length = 0;
    const established = new Set(gaps.filter(g => g.disposition === 'resolved').map(g => g.requirement));
    while (pending.length && proposals.length < (policy?.remainingActions ?? 0)) {
        const index = pending.findIndex(p => p.prerequisites.every(id => established.has(id)));
        if (index < 0)
            break;
        const proposal = pending.splice(index, 1)[0];
        proposals.push(proposal);
        established.add(proposal.requirement);
    }
    for (let i = 0; i < gaps.length; i++)
        gaps[i] = { ...gaps[i], proposals: proposals.filter(p => p.requirement === gaps[i].requirement).map(p => p.id) };
    for (const item of ineligible)
        log.emit({ operation: 'comparison', level: 'warn', source: plan.sourceDigest, project: null, outcome: item.reason });
    for (const comparison of comparisons)
        log.emit({ operation: 'comparison', level: comparison.status === 'match' ? 'info' : 'warn', source: plan.sourceDigest, project: comparison.project, outcome: comparison.status });
    for (const proposal of proposals)
        log.emit({ operation: 'setup-gap-proposal', level: 'info', source: plan.sourceDigest, project: proposal.project, outcome: proposal.kind });
    return immutable({ observationsDigest: digest(observations), observations, comparisons, gaps, proposals,
        ineligible, limitations: [...limitations, ...log.failures], cancelled: input.signal?.aborted ?? false, privacy: scrub.report() });
}
