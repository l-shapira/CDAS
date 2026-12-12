import semver from 'semver';
import { immutable } from './canonical.js';
import { RULES_VERSION } from './types.js';
function numeric(version) {
    const value = /^(0|[1-9]\d*)(\.(0|[1-9]\d*)){0,2}$/.test(version) ? version.split('.').concat(['0', '0']).slice(0, 3).join('.') : null;
    return value !== null && semver.valid(value) ? value : null;
}
// semver tolerates ~= and ==; those have different meanings in other ecosystems.
function range(value) {
    if (!value.trim() || /~=|==|!=|\d-[\da-z]/i.test(value))
        return null;
    return semver.validRange(value);
}
export function selectVersion(input) {
    const { tool, userChoice, catalog, policy } = input;
    const declarations = structuredClone(input.declarations);
    const constraints = declarations.filter(d => d.context === 'requirement');
    const restriction = policy.tools[tool];
    const candidates = catalog.tools[tool] ?? [];
    const tested = (v) => candidates.some(c => c.testedDefault && numeric(c.version) === numeric(v));
    const policyValid = restriction !== undefined &&
        (restriction.allowed === null || range(restriction.allowed) !== null) &&
        restriction.denied.every(r => range(r) !== null);
    const permits = (v) => {
        const exact = numeric(v);
        return exact !== null && policyValid && restriction !== undefined &&
            (restriction.allowed === null || semver.satisfies(exact, restriction.allowed)) &&
            !restriction.denied.some(r => semver.satisfies(exact, r));
    };
    const base = {
        tool, userChoice, declarations, catalogRevision: catalog.revision,
        policyIdentity: policy.identity, rulesVersion: RULES_VERSION,
    };
    const finish = (status, selected, origin, reasons, alternatives = []) => immutable({
        ...base, status, selected, origin, reasons, alternatives,
        testedDefault: selected !== null && tested(selected),
        mismatches: selected === null ? [] : constraints.flatMap(declaration => {
            const parsed = range(declaration.constraint);
            return parsed === null ? [{ declaration, comparison: 'unknown' }] :
                semver.satisfies(numeric(selected), parsed) ? [] : [{ declaration, comparison: 'mismatch' }];
        }),
    });
    if (!policyValid)
        return finish('unresolved', null, null, ['Missing or unsupported mandatory tool policy']);
    if (userChoice !== null) {
        if (numeric(userChoice) === null)
            return finish('unresolved', null, null, ['Unsupported user version syntax']);
        if (!permits(userChoice))
            return finish('policy-rejected', null, null, ['Explicit user choice violates mandatory policy; no fallback']);
        return finish('selected', userChoice, 'user', ['Permitted explicit user choice takes precedence']);
    }
    if (constraints.some(d => range(d.constraint) === null)) {
        return finish('unresolved', null, null, ['Unsupported repository constraint syntax']);
    }
    const pool = new Map();
    for (const candidate of candidates) {
        const version = numeric(candidate.version);
        if (version)
            pool.set(version, (pool.get(version) ?? false) || candidate.testedDefault);
    }
    for (const d of constraints)
        if (/^\d+\.\d+\.\d+$/.test(d.constraint) && !pool.has(d.constraint))
            pool.set(d.constraint, false);
    const compatible = [...pool].filter(([version, isDefault]) => permits(version) &&
        (constraints.length > 0 || isDefault) && constraints.every(d => semver.satisfies(version, d.constraint)))
        .sort(([a, ad], [b, bd]) => Number(bd) - Number(ad) || semver.rcompare(a, b)).map(([v]) => v);
    const selected = compatible[0];
    if (!selected)
        return finish('unresolved', null, null, ['No compatible permitted candidate; declarations may conflict or catalog may be incomplete']);
    return finish('selected', selected, tested(selected) ? 'tested-default' : 'repository', [constraints.length ? 'Compatible tested default preferred, then descending compatible version' : 'Latest supplied CDAS tested default'], compatible.slice(1));
}
