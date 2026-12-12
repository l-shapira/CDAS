import { sanitizer } from './privacy.js';
/** A failed sink is observable to the caller, never proof of durable storage. */
export function diagnostics(logger, correlation, privacy) {
    const scrub = sanitizer(privacy);
    const failures = [];
    function emit(event) {
        try {
            logger?.event(scrub.clean({ ...event, ...(correlation ? { correlation } : {}) }));
        }
        catch {
            failures.push('Host diagnostic sink failed; diagnostic completeness unavailable');
        }
    }
    return { emit, failures };
}
