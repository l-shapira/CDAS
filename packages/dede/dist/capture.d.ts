import { type PrivacyPolicy } from './privacy.js';
import { type BoundReader, type Inventory, type CollectorResult, type HostSnapshot, type Logger, type Profile, type Requirement, type SourceReference } from './types.js';
export interface CollectorAdapter {
    readonly name: string;
    readonly version: string;
    readonly formats: readonly string[];
    collect(input: {
        readonly inventory: Inventory;
        readonly read: BoundReader['read'];
        readonly signal?: AbortSignal;
    }): Promise<CollectorResult>;
}
export declare function requirement(id: string, subject: string, disposition: Requirement['disposition'], reason: string, evidence?: readonly SourceReference[], domain?: Requirement['domain'], policy?: string): Requirement;
/** No direct filesystem, process, network or host singleton access. */
export declare function capture(input: {
    readonly inventory: Inventory;
    readonly reader: BoundReader;
    readonly logger?: Logger;
    readonly signal?: AbortSignal;
    readonly privacy?: PrivacyPolicy;
    readonly correlation?: string;
    readonly changedPaths?: readonly string[];
    readonly host?: HostSnapshot;
    readonly collectors?: readonly CollectorAdapter[];
}): Promise<Profile>;
