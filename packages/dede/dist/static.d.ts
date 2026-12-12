import { type PrivacyPolicy } from './privacy.js';
import type { BoundReader, Inventory, Project, Requirement, SourceReference } from './types.js';
export declare function staticPath(path: string): boolean;
export declare function collectStatic(inventory: Inventory, projects: readonly Project[], read: BoundReader['read'], requirements: Requirement[], privacy?: PrivacyPolicy, signal?: AbortSignal): Promise<{
    projects: {
        details?: import("./types.js").ProjectDetails;
        runtime: import("./types.js").VersionDeclaration[];
        id: string;
        root: string;
        manifest: SourceReference;
        languages: readonly import("./types.js").Fact<string>[];
        dependencies: readonly import("./types.js").Dependency[];
        commands: readonly import("./types.js").Command[];
        lock: import("./types.js").Result<SourceReference>;
        workspaces: import("./types.js").Result<readonly string[]>;
    }[];
    declarations: (import("./types.js").Fact<string> & {
        readonly kind: string;
        readonly context: "requirement" | "ci-matrix" | "advisory";
    })[];
    privacy: import("./types.js").PrivacyReport;
}>;
