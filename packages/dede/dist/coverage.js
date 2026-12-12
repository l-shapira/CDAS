import { immutable } from './canonical.js';
export function discoveryCoverage(requirements, state = { cancelled: false, cannotStart: false }) {
    const applicable = requirements.filter(r => r.domain === 'discovery' && r.required && r.applicability !== 'not-applicable');
    const unresolved = applicable.filter(r => r.disposition !== 'resolved').map(r => r.id).sort();
    return immutable({ status: state.cancelled ? 'CANCELLED' : state.cannotStart ? 'BLOCKED' : unresolved.length ? 'PARTIAL' : 'COMPLETE',
        required: applicable.length, resolved: applicable.length - unresolved.length, unresolved });
}
