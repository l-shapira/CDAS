import { type Logger, type Plan, type PlanningInputs, type Profile } from './types.js';
import { type PrivacyPolicy } from './privacy.js';
export declare function plan(profile: Profile, supplied: PlanningInputs, options?: {
    readonly logger?: Logger;
    readonly correlation?: string;
    readonly privacy?: PrivacyPolicy;
    readonly signal?: AbortSignal;
}): Plan;
