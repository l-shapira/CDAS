import { type PrivacyPolicy } from './privacy.js';
import { type Attempt, type Logger, type Observation, type Plan, type Profile, type Reconciliation, type RemedyPolicy, type Result } from './types.js';
export interface ReconcileInputs {
    readonly observations: readonly Observation[];
    readonly remedyPolicy: Result<RemedyPolicy>;
    readonly attempts: readonly Attempt[];
    readonly dispositions: readonly {
        readonly requirement: string;
        readonly disposition: 'scheduled' | 'waived' | 'blocked';
        readonly authority: string;
        readonly reason: string;
    }[];
    readonly privacy?: PrivacyPolicy;
    readonly signal?: AbortSignal;
    readonly logger?: Logger;
    readonly correlation?: string;
}
export declare function reconcile(profile: Profile, plan: Plan, input: ReconcileInputs): Reconciliation;
