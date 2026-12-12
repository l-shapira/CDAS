import type { Coverage, Requirement } from './types.js';
export declare function discoveryCoverage(requirements: readonly Requirement[], state?: {
    readonly cancelled: boolean;
    readonly cannotStart: boolean;
}): Coverage;
