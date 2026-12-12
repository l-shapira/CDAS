export declare const RULES_VERSION = "3.1.3";
export declare const SCHEMA_VERSION = "1.0.0";
export type Digest = `sha256:${string}`;
export type Availability = 'available' | 'absent' | 'denied' | 'unreadable' | 'unsupported' | 'truncated' | 'conflicting' | 'unprobed';
export type Result<T> = {
    readonly status: 'available';
    readonly value: T;
} | {
    readonly status: Exclude<Availability, 'available'>;
    readonly reason: string;
};
export interface SourceReference {
    readonly path: string;
    readonly digest: Digest;
    readonly key: string;
}
export interface Fact<T> {
    readonly subject: string;
    readonly value: T;
    readonly evidenceClass: 'declared' | 'observed' | 'inferred' | 'verified';
    readonly collector: {
        readonly name: string;
        readonly version: string;
    };
    readonly source: SourceReference;
    readonly limitations: readonly string[];
}
export interface VersionDeclaration {
    readonly constraint: string;
    readonly context: 'requirement' | 'ci-matrix' | 'advisory';
    readonly evidence: SourceReference;
}
export interface ToolPolicy {
    readonly allowed: string | null;
    readonly denied: readonly string[];
}
export interface Catalog {
    readonly revision: string;
    readonly tools: Readonly<Record<string, readonly {
        readonly version: string;
        readonly testedDefault: boolean;
    }[]>>;
}
export interface Policy {
    readonly identity: string;
    readonly tools: Readonly<Record<string, ToolPolicy>>;
}
export interface VersionInput {
    readonly tool: string;
    readonly declarations: readonly VersionDeclaration[];
    readonly userChoice: string | null;
    readonly catalog: Catalog;
    readonly policy: Policy;
}
export interface VersionSelection {
    readonly tool: string;
    readonly declarations: readonly VersionDeclaration[];
    readonly userChoice: string | null;
    readonly selected: string | null;
    readonly status: 'selected' | 'policy-rejected' | 'unresolved';
    readonly origin: 'user' | 'repository' | 'tested-default' | null;
    readonly testedDefault: boolean;
    readonly alternatives: readonly string[];
    readonly mismatches: readonly {
        readonly declaration: VersionDeclaration;
        readonly comparison: 'mismatch' | 'unknown';
    }[];
    readonly reasons: readonly string[];
    readonly catalogRevision: string;
    readonly policyIdentity: string;
    readonly rulesVersion: string;
}
export interface InventoryEntry {
    readonly path: string;
    readonly type: 'file' | 'directory' | 'symlink';
    readonly status: Availability;
    readonly digest: Digest | null;
    readonly bytes: number | null;
}
export interface Inventory {
    readonly rootIdentity: string;
    readonly scopeIdentity: string;
    readonly binding: string;
    readonly entries: readonly InventoryEntry[];
    readonly limits: {
        readonly maxFiles: number;
        readonly maxFileBytes: number;
        readonly maxTotalBytes: number;
    };
    readonly git: Result<{
        readonly revision: string;
        readonly dirty: boolean;
        readonly submodules: readonly string[];
    }>;
    readonly submoduleMetadata?: Result<readonly {
        readonly path: string;
        readonly revision: string;
    }[]>;
}
export interface BoundReader {
    readonly binding: string;
    read(path: string, signal?: AbortSignal): Promise<Result<Uint8Array>>;
}
export interface Diagnostic {
    readonly level: 'debug' | 'info' | 'warn' | 'error';
    readonly operation: string;
    readonly source: Digest | null;
    readonly project: string | null;
    readonly outcome: string;
    readonly correlation?: string;
}
export interface Logger {
    event(event: Diagnostic): void;
}
export interface Requirement {
    readonly id: string;
    readonly subject: string;
    readonly domain: 'discovery' | 'setup';
    readonly applicability: 'applicable' | 'unknown' | 'not-applicable';
    readonly required: boolean;
    readonly disposition: 'resolved' | 'unresolved' | 'unsupported' | 'unavailable' | 'blocked' | 'waived';
    readonly predicate: string;
    readonly evidenceNeeded: readonly string[];
    readonly evidence: readonly SourceReference[];
    readonly severity: 'required' | 'advisory';
    readonly policy: string;
    readonly owner: 'DEDE' | 'CDAS';
    readonly prerequisites: readonly string[];
    readonly reason: string;
}
export interface Coverage {
    readonly status: 'COMPLETE' | 'PARTIAL' | 'BLOCKED' | 'CANCELLED';
    readonly required: number;
    readonly resolved: number;
    readonly unresolved: readonly string[];
}
export interface Dependency {
    readonly name: string;
    readonly relationship: 'direct' | 'dev' | 'peer' | 'optional' | 'transitive';
    readonly constraint: string | null;
    readonly version: string | null;
    readonly integrity: string | null;
    readonly location: string | null;
    readonly evidence: SourceReference;
    readonly resolvedSource?: string | null;
    readonly conditions?: {
        readonly os: readonly string[];
        readonly cpu: readonly string[];
    };
    readonly nativePrerequisites?: readonly string[];
    readonly link?: string | null;
    readonly edges?: readonly {
        readonly name: string;
        readonly constraint: string;
        readonly relationship: 'direct' | 'optional' | 'peer';
        readonly target: string | null;
    }[];
}
export type Command = {
    readonly id: string;
    readonly purpose: string;
    readonly cwd: string;
    readonly prerequisites: readonly string[];
    readonly evidence: readonly SourceReference[];
    readonly parser: Result<{
        readonly id: string;
        readonly version: string;
        readonly format: string;
        readonly configuration?: Readonly<Record<string, string>>;
    }>;
} & ({
    readonly kind: 'exec';
    readonly executable: string;
    readonly argv: readonly string[];
} | {
    readonly kind: 'shell';
    readonly expression: string;
});
export interface Project {
    readonly id: string;
    readonly root: string;
    readonly manifest: SourceReference;
    readonly languages: readonly Fact<string>[];
    readonly runtime: readonly VersionDeclaration[];
    readonly dependencies: readonly Dependency[];
    readonly commands: readonly Command[];
    readonly lock: Result<SourceReference>;
    readonly workspaces: Result<readonly string[]>;
    readonly details?: ProjectDetails;
}
export interface ProjectDetails {
    readonly ecosystem: string;
    /** Required semantics when present. Absence never implies no installation. */
    readonly dependencySetup?: {
        readonly kind: 'none';
        readonly ecosystem: 'cpp' | 'npm';
        readonly provider: string;
        readonly evidence: readonly SourceReference[];
    };
    readonly frameworks: readonly Fact<string>[];
    readonly entryPoints: readonly Fact<string>[];
    readonly files: readonly {
        readonly path: string;
        readonly classification: 'source' | 'test' | 'vendor' | 'generated';
    }[];
    readonly changedFiles: readonly string[];
    readonly workspaceRoot: string | null;
    readonly relationships: readonly {
        readonly project: string;
        readonly kind: 'workspace' | 'dependency';
    }[];
    readonly target: {
        readonly os: readonly string[];
        readonly cpu: readonly string[];
    };
    readonly packageManager: Result<{
        readonly name: string;
        readonly constraint: string | null;
    }>;
    readonly lockOrigin: 'repository' | 'cached' | 'generated' | 'absent';
    readonly services: readonly ServiceDeclaration[];
    readonly components?: readonly SourceComponent[];
}
export interface SourceComponent {
    readonly id: string;
    readonly name: string;
    readonly evidence: SourceReference;
    readonly roles: readonly {
        readonly role: 'application' | 'library' | 'test' | 'benchmark' | 'harness' | 'tool' | 'generated' | 'unknown';
        readonly confidence: 'declaration' | 'indicator';
        readonly evidence: SourceReference;
    }[];
    readonly sources: readonly {
        readonly path: string;
        readonly status: 'available' | 'missing' | 'generated' | 'unresolved';
        readonly evidence: SourceReference;
    }[];
    readonly prerequisites: readonly string[];
    readonly scopeDecision: 'pending-user-review';
    readonly inclusionReason: string;
}
export interface ServiceDeclaration {
    readonly name: string;
    readonly image: Result<string>;
    readonly ports: readonly string[];
    readonly volumes: readonly string[];
    readonly prerequisites: readonly string[];
    readonly health: Result<string>;
    readonly evidence: SourceReference;
}
export interface Profile {
    readonly schemaVersion: string;
    readonly rulesVersion: string;
    readonly parserVersions: Readonly<Record<string, string>>;
    readonly sourceDigest: Digest;
    readonly inventory: Inventory;
    readonly projects: readonly Project[];
    readonly requirements: readonly Requirement[];
    readonly coverage: Coverage;
    readonly limitations: readonly string[];
    readonly privacy?: PrivacyReport;
    readonly host?: HostSnapshot;
    readonly collectorCoverage?: readonly {
        readonly name: string;
        readonly version: string;
        readonly formats: readonly string[];
    }[];
    readonly declarations?: readonly (Fact<string> & {
        readonly kind: string;
        readonly context: 'requirement' | 'ci-matrix' | 'advisory';
    })[];
    /** Provenance index for structural runtime/dependency/command fields. */
    readonly facts?: readonly (Fact<string> & {
        readonly kind: string;
    })[];
    readonly discovery?: DiscoveryGraph;
}
/** Association describes dependency scope, never authorization or exact compiler inputs. */
export interface ProjectAssociation {
    readonly project: string;
    readonly identity: string;
    readonly manifest: SourceReference;
    readonly installProject: Result<string>;
    readonly files: readonly {
        readonly path: string;
        readonly basis: 'directory-fallback' | 'declared-source';
        readonly status: 'associated' | 'ambiguous' | 'shared';
    }[];
}
export interface ProjectRelationship {
    readonly id: string;
    readonly source: string;
    readonly target: string;
    readonly kind: 'workspace' | 'solution' | 'package' | 'build' | 'artifact' | 'service' | 'integration-test';
    readonly required: boolean;
    readonly evidence: readonly SourceReference[];
    readonly resolution: Result<string>;
}
export interface DiscoveryGraph {
    readonly version: '1.0.0';
    readonly associations: readonly ProjectAssociation[];
    readonly relationships: readonly ProjectRelationship[];
    readonly containers?: readonly DiscoveryContainer[];
    readonly capabilities: readonly {
        readonly ecosystem: string;
        readonly discovery: 'supported' | 'collector-required' | 'unsupported';
        readonly preparation: 'host-required' | 'unsupported';
        readonly execution: 'host-required' | 'unsupported';
    }[];
    readonly limitations: readonly string[];
}
export interface DiscoveryContainer {
    readonly id: string;
    readonly kind: 'solution';
    readonly source: SourceReference;
    readonly members: readonly {
        readonly target: string;
        readonly resolution: Result<string>;
    }[];
}
export interface CollectorResult {
    readonly declarations?: Profile['declarations'];
    readonly projects: readonly Project[];
    readonly requirements: readonly Requirement[];
    readonly limitations: readonly string[];
    readonly handledPaths: readonly string[];
    readonly relationships?: readonly ProjectRelationship[];
    readonly containers?: readonly DiscoveryContainer[];
}
export interface PrivacyReport {
    readonly redacted: readonly string[];
    readonly truncated: readonly string[];
    readonly omitted: readonly string[];
}
export interface ExecutionLimits {
    readonly timeoutMs: number;
    readonly memoryBytes: number;
    readonly cpu: number;
    readonly maxOutputBytes: number;
    readonly network: 'none' | 'restricted' | 'allowed';
    readonly maxCommands: number;
}
export interface HostSnapshot {
    readonly provider: string;
    readonly version: string;
    readonly observedAt: string;
    readonly action: string;
    readonly artifact: Result<ArtifactReference>;
    readonly properties: Readonly<Record<string, Result<{
        readonly value: string | number | boolean;
        readonly unit: string | null;
    }>>>;
    readonly environment: Readonly<Record<string, Result<string>>>;
}
export interface PlanningInputs {
    readonly catalog: Catalog;
    readonly policy: Policy;
    readonly userChoices: Readonly<Record<string, string>>;
    readonly capabilities: {
        readonly identity: string;
        readonly tools: readonly string[];
    };
    readonly execution?: ExecutionPlanningInputs;
    readonly context?: {
        readonly identity: string;
        readonly overlays: readonly {
            readonly identity: string;
            readonly origin: 'cached' | 'generated';
            readonly sourceDigest: Digest;
            readonly path: string;
            readonly digest: Digest;
            readonly artifact?: string;
        }[];
        readonly exclusions: readonly string[];
        readonly managedToolchains: readonly string[];
        readonly platform: Result<{
            readonly os: string;
            readonly architecture: string;
        }>;
        readonly limits: Result<ExecutionLimits>;
        readonly approvalRequirements: readonly string[];
        readonly replay: {
            readonly required: boolean;
            readonly predicates: readonly string[];
        };
        /** Source-bound CDAS adaptations (offline setup, native paths, generated harnesses).
         * These are instructions, never evidence of successful execution or approval. */
        readonly hostCommands?: {
            readonly sourceDigest: Digest;
            readonly provider: string;
            readonly projects: readonly {
                readonly project: string;
                readonly commands: readonly Command[];
            }[];
        };
    };
}
export interface Recipe {
    readonly project: string;
    readonly cwd: string;
    readonly runtime: VersionSelection;
    readonly packageManager: string;
    readonly manifest: SourceReference;
    readonly lock: Result<SourceReference>;
    readonly lockOrigin?: 'repository' | 'cached' | 'generated' | 'absent';
    readonly commands: readonly Command[];
    readonly unresolved: readonly string[];
    readonly recipeId?: Digest;
    readonly setupOrder?: readonly string[];
    readonly requestedLimits?: Result<ExecutionLimits>;
    readonly approvalRequirements?: readonly string[];
    readonly alternatives?: readonly string[];
}
export interface Plan {
    readonly schemaVersion: string;
    readonly rulesVersion: string;
    readonly sourceDigest: Digest;
    readonly environmentId: Digest;
    readonly inputs: PlanningInputs;
    readonly requirements: readonly Requirement[];
    readonly recipes: readonly Recipe[];
    readonly cancelled: boolean;
    readonly execution?: CombinedExecutionPlan;
}
/** Required semantics when present; compatibility declarations are not worker observations. */
export interface ExecutionPlanningInputs {
    readonly version: '1.0.0';
    readonly sourceDigest: Digest;
    readonly provider: string;
    readonly projectChoices: Readonly<Record<string, Readonly<Record<string, string>>>>;
    readonly projects: readonly {
        readonly project: string;
        readonly libc: string;
        readonly abi: string;
        readonly isolation: string;
    }[];
    readonly profiles: readonly {
        readonly id: string;
        readonly os: string;
        readonly architecture: string;
        readonly libc: string;
        readonly abi: string;
        readonly tools: Readonly<Record<string, string>>;
    }[];
    readonly requirements: readonly {
        readonly project: string;
        readonly tool: string;
        readonly role: 'runtime' | 'compiler' | 'sdk' | 'package-manager' | 'build-system';
        /** Empty means all actions in the project. */
        readonly actions: readonly string[];
        readonly declarations: readonly VersionDeclaration[];
        readonly evidence: readonly SourceReference[];
    }[];
}
export interface ScopedToolSelection {
    readonly id: string;
    readonly project: string;
    readonly role: ExecutionPlanningInputs['requirements'][number]['role'];
    readonly actions: readonly string[];
    readonly selection: VersionSelection;
    readonly evidence: readonly SourceReference[];
}
export interface CombinedExecutionPlan {
    readonly version: '1.0.0';
    readonly tools: readonly ScopedToolSelection[];
    readonly groups: readonly {
        readonly id: string;
        readonly projects: readonly string[];
        readonly profile: Result<ExecutionPlanningInputs['profiles'][number]>;
        readonly status: 'planned' | 'blocked';
        readonly reasons: readonly string[];
    }[];
    readonly actions: readonly {
        readonly id: string;
        readonly project: string;
        readonly group: string;
        readonly command: string;
        readonly tools: readonly string[];
        readonly prerequisites: readonly string[];
        readonly status: 'planned' | 'blocked';
        readonly reasons: readonly string[];
    }[];
    readonly order: readonly string[];
    readonly unresolved: readonly string[];
}
export interface ArtifactReference {
    readonly path: string;
    readonly digest: Digest;
    readonly bytes: number;
    readonly mediaType: string;
    readonly role: string;
    readonly required: boolean;
    readonly sanitized: boolean;
    readonly completeness: 'complete' | 'truncated' | 'partial';
}
export interface Observation {
    readonly id: string;
    readonly sequence: number;
    readonly sourceDigest: Digest;
    readonly scopeIdentity: string;
    readonly policyIdentity: string;
    readonly environmentId: Digest;
    readonly recipeId: Digest;
    readonly project: string;
    readonly action: string;
    readonly kind: 'acquisition' | 'installation' | 'property' | 'execution' | 'replay';
    readonly outcome: 'succeeded' | 'failed' | 'cancelled' | 'timed-out' | 'denied' | 'unavailable';
    readonly command: Result<Command>;
    readonly cwd: string;
    readonly executor: string;
    readonly startedAt: string;
    readonly endedAt: string;
    readonly durationMs: number;
    readonly exitCode: number | null;
    readonly signal: string | null;
    readonly artifacts: readonly ArtifactReference[];
    readonly output: {
        readonly completeness: 'complete' | 'partial' | 'truncated';
        readonly capBytes: number;
        readonly capturedBytes: number;
    };
    readonly properties: Readonly<Record<string, Result<string | number | boolean>>>;
    readonly environment: Readonly<Record<string, Result<string>>>;
    readonly controls: Result<{
        readonly limits: ExecutionLimits;
        readonly platform: string;
        readonly architecture: string;
        readonly user: string;
        readonly isolation: string;
        readonly mounts: readonly string[];
        readonly network: string;
    }>;
    readonly acquisition: Result<{
        readonly digest: Digest;
        readonly expected: Result<Digest>;
        readonly expectedProvenance: string;
        readonly comparison: 'match' | 'mismatch' | 'unavailable';
    }>;
    readonly hostResults: Result<{
        readonly authority: string;
        readonly verdict: string;
        readonly discovered: number | null;
        readonly executed: number | null;
        readonly passed: number | null;
        readonly failed: number | null;
        readonly skipped: number | null;
        readonly parser: Result<{
            readonly id: string;
            readonly version: string;
            readonly format: string;
        }>;
        readonly complete: boolean;
        readonly individual: readonly {
            readonly name: string;
            readonly outcome: string;
        }[];
    }>;
}
export interface Comparison {
    readonly requirement: string;
    readonly project: string;
    readonly property: string;
    readonly expected: string;
    readonly observed: Result<string>;
    readonly status: 'match' | 'mismatch' | 'unknown';
    readonly observations: readonly string[];
    readonly reason: string;
}
export interface Gap {
    readonly id: string;
    readonly project: string;
    readonly requirement: string;
    readonly owner: 'CDAS';
    readonly expected: string;
    readonly observed: Result<string>;
    readonly disposition: 'open' | 'scheduled' | 'resolved' | 'blocked' | 'waived';
    readonly history: readonly string[];
    readonly authority: Result<{
        readonly authority: string;
        readonly reason: string;
    }>;
    readonly proposals: readonly string[];
}
export interface RemedyPolicy {
    readonly identity: string;
    readonly remainingActions: number;
    readonly maxAttemptsPerRequirement: number;
    readonly allowTransientRetry: boolean;
    readonly approval: 'required' | 'denied';
}
export interface Attempt {
    readonly requirement: string;
    readonly state: Digest;
    readonly classification: 'transient' | 'permanent' | 'changed-input';
    readonly action: string;
}
export interface Proposal {
    readonly id: Digest;
    readonly project: string;
    readonly requirement: string;
    readonly kind: 'provision-runtime' | 'install-dependencies' | 'probe-property' | 'transient-rerun';
    readonly recipeId: Digest;
    readonly prerequisites: readonly string[];
    readonly state: Digest;
    readonly authority: 'host-authorization-required';
}
export interface Reconciliation {
    readonly observationsDigest: Digest;
    readonly observations: readonly Observation[];
    readonly comparisons: readonly Comparison[];
    readonly gaps: readonly Gap[];
    readonly proposals: readonly Proposal[];
    readonly ineligible: readonly {
        readonly observation: string;
        readonly reason: string;
    }[];
    readonly limitations: readonly string[];
    readonly cancelled: boolean;
    readonly privacy: PrivacyReport;
}
export interface EnvironmentDocument {
    readonly schemaVersion: '1.0.0';
    readonly profile: Profile;
    readonly plan: Plan;
    readonly reconciliation: Reconciliation;
    readonly artifacts: readonly ArtifactReference[];
    readonly privacy: PrivacyReport;
    readonly signature: Result<{
        readonly signer: string;
        readonly outcome: 'trusted' | 'untrusted' | 'invalid';
        readonly policy: string;
        readonly signedDigest: Digest;
    }>;
    readonly loaderInstructions: string;
}
export interface PortableBundle {
    readonly schemaVersion: '1.0.0';
    readonly document: EnvironmentDocument;
    readonly documentDigest: Digest;
}
export declare class DedeError extends Error {
    readonly code: 'INVALID_INPUT' | 'BINDING_MISMATCH' | 'INTEGRITY_MISMATCH' | 'SCHEMA_INVALID' | 'ARTIFACT_UNAVAILABLE' | 'AUTHORIZATION_REQUIRED' | 'UNSUPPORTED_VERSION' | 'SIGNATURE_REQUIRED' | 'CANCELLED';
    constructor(code: 'INVALID_INPUT' | 'BINDING_MISMATCH' | 'INTEGRITY_MISMATCH' | 'SCHEMA_INVALID' | 'ARTIFACT_UNAVAILABLE' | 'AUTHORIZATION_REQUIRED' | 'UNSUPPORTED_VERSION' | 'SIGNATURE_REQUIRED' | 'CANCELLED', message: string);
}
