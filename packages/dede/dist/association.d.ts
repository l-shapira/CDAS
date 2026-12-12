import type { DiscoveryContainer, DiscoveryGraph, Inventory, Project, ProjectRelationship, Requirement } from './types.js';
export declare const CAPABILITIES: DiscoveryGraph['capabilities'];
export declare const within: (root: string, path: string) => boolean;
export declare function projectIdentity(project: Project): string;
/** Deterministic post-collector association. Never equates directory association with compiler membership. */
export declare function associateProjects(suppliedProjects: readonly Project[], inventory: Inventory, requirements: Requirement[], supplied?: readonly ProjectRelationship[], changed?: readonly string[], suppliedContainers?: readonly DiscoveryContainer[]): {
    projects: Project[];
    graph: {
        capabilities: readonly {
            readonly ecosystem: string;
            readonly discovery: "supported" | "collector-required" | "unsupported";
            readonly preparation: "host-required" | "unsupported";
            readonly execution: "host-required" | "unsupported";
        }[];
        limitations: string[];
        containers?: DiscoveryContainer[];
        version: "1.0.0";
        associations: import("./types.js").ProjectAssociation[];
        relationships: {
            resolution: import("./types.js").Result<string>;
            id: string;
            source: string;
            target: string;
            kind: "workspace" | "solution" | "package" | "build" | "artifact" | "service" | "integration-test";
            required: boolean;
            evidence: readonly import("./types.js").SourceReference[];
        }[];
    };
};
