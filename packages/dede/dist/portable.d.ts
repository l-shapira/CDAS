import { type PrivacyPolicy } from './privacy.js';
import { type ArtifactReference, type Command, type Digest, type EnvironmentDocument, type Logger, type Plan, type PortableBundle, type Profile, type Reconciliation, type Result } from './types.js';
export { validate, environmentSchema } from './schema.js';
export interface LoadContext {
    readonly sourceDigest: Digest;
    readonly rootIdentity: string;
    readonly scopeIdentity: string;
    readonly binding: string;
    readonly policyIdentity: string;
    readonly policyDigest: Digest;
    readonly requireSignature: boolean;
    readonly signaturePolicy: string;
    readonly maxBundleBytes: number;
    readonly maxArtifactBytes: number;
}
export interface ArtifactReader {
    readonly scopeIdentity: string;
    read(path: string, signal?: AbortSignal): Promise<Result<Uint8Array>>;
}
export interface PortableOptions {
    readonly artifacts: ArtifactReader;
    readonly privacy?: PrivacyPolicy;
    readonly signal?: AbortSignal;
    readonly logger?: Logger;
    readonly correlation?: string;
    readonly verifySignature?: (unsignedDigest: Digest, signature: EnvironmentDocument['signature'], signal?: AbortSignal) => Promise<Result<{
        readonly signer: string;
        readonly outcome: 'trusted' | 'untrusted' | 'invalid';
        readonly policy: string;
    }>>;
}
export declare function createDocument(profile: Profile, plan: Plan, reconciliation: Reconciliation, artifacts?: readonly ArtifactReference[]): EnvironmentDocument;
export declare function exportBundle(document: EnvironmentDocument, context: LoadContext, options: PortableOptions): Promise<{
    json: string;
    markdown: string;
    bundle: PortableBundle;
    limitations: string[];
}>;
export declare function loadBundle(json: string, context: LoadContext, options: PortableOptions): Promise<{
    readonly bundle: PortableBundle;
    readonly limitations: readonly string[];
}>;
export declare function renderMarkdown(document: EnvironmentDocument): string;
/** A checked proposal for the host's execution boundary. No process or authorization is created here. */
export declare function prepareDispatch(bundle: PortableBundle, commandId: string, input: {
    readonly context: LoadContext;
    readonly authorized: boolean;
    readonly currentBinding: string;
    readonly completedPrerequisites: readonly string[];
}): Command;
