import { type PrivacyPolicy } from './privacy.js';
import type { Diagnostic, Logger } from './types.js';
/** A failed sink is observable to the caller, never proof of durable storage. */
export declare function diagnostics(logger?: Logger, correlation?: string, privacy?: PrivacyPolicy): {
    emit: (event: Diagnostic) => void;
    failures: string[];
};
