export declare const environmentSchema: {
    $schema: string;
    definitions: {
        Digest: {
            type: string;
        };
        Availability: {
            type: string;
            enum: string[];
        };
        SourceReference: {
            type: string;
            properties: {
                path: {
                    type: string;
                };
                digest: {
                    $ref: string;
                };
                key: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        VersionDeclaration: {
            type: string;
            properties: {
                constraint: {
                    type: string;
                };
                context: {
                    type: string;
                    enum: string[];
                };
                evidence: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        ToolPolicy: {
            type: string;
            properties: {
                allowed: {
                    type: string[];
                };
                denied: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Catalog: {
            type: string;
            properties: {
                revision: {
                    type: string;
                };
                tools: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Readonly<Record<string,structure-src_types.ts-1220-1282-src_types.ts-1220-1284-src_types.ts-1211-1284-src_types.ts-1197-1285-src_types.ts-1187-1286-src_types.ts-1169-1287-src_types.ts-1113-1289-src_types.ts-0-21290[]>>": {
            type: string;
            additionalProperties: {
                type: string;
                items: {
                    type: string;
                    properties: {
                        version: {
                            type: string;
                        };
                        testedDefault: {
                            type: string;
                        };
                    };
                    required: string[];
                    additionalProperties: boolean;
                };
            };
        };
        Policy: {
            type: string;
            properties: {
                identity: {
                    type: string;
                };
                tools: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Readonly<Record<string,ToolPolicy>>": {
            type: string;
            additionalProperties: {
                $ref: string;
            };
        };
        VersionInput: {
            type: string;
            properties: {
                tool: {
                    type: string;
                };
                declarations: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                userChoice: {
                    type: string[];
                };
                catalog: {
                    $ref: string;
                };
                policy: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        VersionSelection: {
            type: string;
            properties: {
                tool: {
                    type: string;
                };
                declarations: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                userChoice: {
                    type: string[];
                };
                selected: {
                    type: string[];
                };
                status: {
                    type: string;
                    enum: string[];
                };
                origin: {
                    type: string[];
                    enum: (string | null)[];
                };
                testedDefault: {
                    type: string;
                };
                alternatives: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                mismatches: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            declaration: {
                                $ref: string;
                            };
                            comparison: {
                                type: string;
                                enum: string[];
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                reasons: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                catalogRevision: {
                    type: string;
                };
                policyIdentity: {
                    type: string;
                };
                rulesVersion: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        InventoryEntry: {
            type: string;
            properties: {
                path: {
                    type: string;
                };
                type: {
                    type: string;
                    enum: string[];
                };
                status: {
                    $ref: string;
                };
                digest: {
                    anyOf: ({
                        $ref: string;
                        type?: never;
                    } | {
                        type: string;
                        $ref?: never;
                    })[];
                };
                bytes: {
                    type: string[];
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Inventory: {
            type: string;
            properties: {
                rootIdentity: {
                    type: string;
                };
                scopeIdentity: {
                    type: string;
                };
                binding: {
                    type: string;
                };
                entries: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                limits: {
                    type: string;
                    properties: {
                        maxFiles: {
                            type: string;
                        };
                        maxFileBytes: {
                            type: string;
                        };
                        maxTotalBytes: {
                            type: string;
                        };
                    };
                    required: string[];
                    additionalProperties: boolean;
                };
                git: {
                    $ref: string;
                };
                submoduleMetadata: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Result<structure-src_types.ts-2805-2899-src_types.ts-2797-2900-src_types.ts-2781-2901-src_types.ts-2497-3007-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            revision: {
                                type: string;
                            };
                            dirty: {
                                type: string;
                            };
                            submodules: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Exclude<Availability,\"available\">": {
            type: string;
            enum: string[];
        };
        "Result<structure-src_types.ts-2948-3001-src_types.ts-2948-3003-src_types.ts-2940-3003-src_types.ts-2932-3004-src_types.ts-2901-3005-src_types.ts-2497-3007-src_types.ts-0-21290[]>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        items: {
                            type: string;
                            properties: {
                                path: {
                                    type: string;
                                };
                                revision: {
                                    type: string;
                                };
                            };
                            required: string[];
                            additionalProperties: boolean;
                        };
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        BoundReader: {
            type: string;
            properties: {
                binding: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Diagnostic: {
            type: string;
            properties: {
                level: {
                    type: string;
                    enum: string[];
                };
                operation: {
                    type: string;
                };
                source: {
                    anyOf: ({
                        $ref: string;
                        type?: never;
                    } | {
                        type: string;
                        $ref?: never;
                    })[];
                };
                project: {
                    type: string[];
                };
                outcome: {
                    type: string;
                };
                correlation: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Logger: {
            type: string;
            additionalProperties: boolean;
        };
        Requirement: {
            type: string;
            properties: {
                id: {
                    type: string;
                };
                subject: {
                    type: string;
                };
                domain: {
                    type: string;
                    enum: string[];
                };
                applicability: {
                    type: string;
                    enum: string[];
                };
                required: {
                    type: string;
                };
                disposition: {
                    type: string;
                    enum: string[];
                };
                predicate: {
                    type: string;
                };
                evidenceNeeded: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                evidence: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                severity: {
                    type: string;
                    enum: string[];
                };
                policy: {
                    type: string;
                };
                owner: {
                    type: string;
                    enum: string[];
                };
                prerequisites: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                reason: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Coverage: {
            type: string;
            properties: {
                status: {
                    type: string;
                    enum: string[];
                };
                required: {
                    type: string;
                };
                resolved: {
                    type: string;
                };
                unresolved: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Dependency: {
            type: string;
            properties: {
                name: {
                    type: string;
                };
                relationship: {
                    type: string;
                    enum: string[];
                };
                constraint: {
                    type: string[];
                };
                version: {
                    type: string[];
                };
                integrity: {
                    type: string[];
                };
                location: {
                    type: string[];
                };
                evidence: {
                    $ref: string;
                };
                resolvedSource: {
                    type: string[];
                };
                conditions: {
                    type: string;
                    properties: {
                        os: {
                            type: string;
                            items: {
                                type: string;
                            };
                        };
                        cpu: {
                            type: string;
                            items: {
                                type: string;
                            };
                        };
                    };
                    required: string[];
                    additionalProperties: boolean;
                };
                nativePrerequisites: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                link: {
                    type: string[];
                };
                edges: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            name: {
                                type: string;
                            };
                            constraint: {
                                type: string;
                            };
                            relationship: {
                                type: string;
                                enum: string[];
                            };
                            target: {
                                type: string[];
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Command: {
            anyOf: ({
                type: string;
                additionalProperties: boolean;
                properties: {
                    kind: {
                        type: string;
                        const: string;
                    };
                    executable: {
                        type: string;
                    };
                    argv: {
                        type: string;
                        items: {
                            type: string;
                        };
                    };
                    id: {
                        type: string;
                    };
                    purpose: {
                        type: string;
                    };
                    cwd: {
                        type: string;
                    };
                    prerequisites: {
                        type: string;
                        items: {
                            type: string;
                        };
                    };
                    evidence: {
                        type: string;
                        items: {
                            $ref: string;
                        };
                    };
                    parser: {
                        $ref: string;
                    };
                    expression?: never;
                };
                required: string[];
            } | {
                type: string;
                additionalProperties: boolean;
                properties: {
                    kind: {
                        type: string;
                        const: string;
                    };
                    expression: {
                        type: string;
                    };
                    id: {
                        type: string;
                    };
                    purpose: {
                        type: string;
                    };
                    cwd: {
                        type: string;
                    };
                    prerequisites: {
                        type: string;
                        items: {
                            type: string;
                        };
                    };
                    evidence: {
                        type: string;
                        items: {
                            $ref: string;
                        };
                    };
                    parser: {
                        $ref: string;
                    };
                    executable?: never;
                    argv?: never;
                };
                required: string[];
            })[];
        };
        "Result<structure-src_types.ts-5219-5352-src_types.ts-5211-5353-src_types.ts-5192-5354-src_types.ts-5021-5356-src_types.ts-5021-5509-src_types.ts-4999-5510-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            id: {
                                type: string;
                            };
                            version: {
                                type: string;
                            };
                            format: {
                                type: string;
                            };
                            configuration: {
                                $ref: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Readonly<Record<string,string>>": {
            type: string;
            additionalProperties: {
                type: string;
            };
        };
        Project: {
            type: string;
            properties: {
                id: {
                    type: string;
                };
                root: {
                    type: string;
                };
                manifest: {
                    $ref: string;
                };
                languages: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                runtime: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                dependencies: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                commands: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                lock: {
                    $ref: string;
                };
                workspaces: {
                    $ref: string;
                };
                details: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Fact<string>": {
            type: string;
            properties: {
                subject: {
                    type: string;
                };
                value: {
                    type: string;
                };
                evidenceClass: {
                    type: string;
                    enum: string[];
                };
                collector: {
                    type: string;
                    properties: {
                        name: {
                            type: string;
                        };
                        version: {
                            type: string;
                        };
                    };
                    required: string[];
                    additionalProperties: boolean;
                };
                source: {
                    $ref: string;
                };
                limitations: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Result<SourceReference>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        $ref: string;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Result<string[]>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        items: {
                            type: string;
                        };
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        ProjectDetails: {
            type: string;
            properties: {
                ecosystem: {
                    type: string;
                };
                dependencySetup: {
                    type: string;
                    properties: {
                        kind: {
                            type: string;
                            enum: string[];
                        };
                        ecosystem: {
                            type: string;
                            const: string;
                        };
                        provider: {
                            type: string;
                        };
                        evidence: {
                            type: string;
                            items: {
                                $ref: string;
                            };
                        };
                    };
                    required: string[];
                    additionalProperties: boolean;
                    description: string;
                };
                frameworks: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                entryPoints: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                files: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            path: {
                                type: string;
                            };
                            classification: {
                                type: string;
                                enum: string[];
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                changedFiles: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                workspaceRoot: {
                    type: string[];
                };
                relationships: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            project: {
                                type: string;
                            };
                            kind: {
                                type: string;
                                enum: string[];
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                target: {
                    type: string;
                    properties: {
                        os: {
                            type: string;
                            items: {
                                type: string;
                            };
                        };
                        cpu: {
                            type: string;
                            items: {
                                type: string;
                            };
                        };
                    };
                    required: string[];
                    additionalProperties: boolean;
                };
                packageManager: {
                    $ref: string;
                };
                lockOrigin: {
                    type: string;
                    enum: string[];
                };
                services: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                components: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Result<structure-src_types.ts-6802-6863-src_types.ts-6794-6864-src_types.ts-6767-6865-src_types.ts-5941-7044-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            name: {
                                type: string;
                            };
                            constraint: {
                                type: string[];
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        ServiceDeclaration: {
            type: string;
            properties: {
                name: {
                    type: string;
                };
                image: {
                    $ref: string;
                };
                ports: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                volumes: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                prerequisites: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                health: {
                    $ref: string;
                };
                evidence: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Result<string>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        SourceComponent: {
            type: string;
            properties: {
                id: {
                    type: string;
                };
                name: {
                    type: string;
                };
                evidence: {
                    $ref: string;
                };
                roles: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            role: {
                                type: string;
                                enum: string[];
                            };
                            confidence: {
                                type: string;
                                enum: string[];
                            };
                            evidence: {
                                $ref: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                sources: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            path: {
                                type: string;
                            };
                            status: {
                                type: string;
                                enum: string[];
                            };
                            evidence: {
                                $ref: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                prerequisites: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                scopeDecision: {
                    type: string;
                    const: string;
                };
                inclusionReason: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Profile: {
            type: string;
            properties: {
                schemaVersion: {
                    type: string;
                };
                rulesVersion: {
                    type: string;
                };
                parserVersions: {
                    $ref: string;
                };
                sourceDigest: {
                    $ref: string;
                };
                inventory: {
                    $ref: string;
                };
                projects: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                requirements: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                coverage: {
                    $ref: string;
                };
                limitations: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                privacy: {
                    $ref: string;
                };
                host: {
                    $ref: string;
                };
                collectorCoverage: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            name: {
                                type: string;
                            };
                            version: {
                                type: string;
                            };
                            formats: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                declarations: {
                    type: string;
                    items: {
                        type: string;
                        additionalProperties: boolean;
                        properties: {
                            kind: {
                                type: string;
                            };
                            context: {
                                type: string;
                                enum: string[];
                            };
                            subject: {
                                type: string;
                            };
                            value: {
                                type: string;
                            };
                            evidenceClass: {
                                type: string;
                                enum: string[];
                            };
                            collector: {
                                type: string;
                                properties: {
                                    name: {
                                        type: string;
                                    };
                                    version: {
                                        type: string;
                                    };
                                };
                                required: string[];
                                additionalProperties: boolean;
                            };
                            source: {
                                $ref: string;
                            };
                            limitations: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                        };
                        required: string[];
                    };
                };
                facts: {
                    type: string;
                    items: {
                        type: string;
                        additionalProperties: boolean;
                        properties: {
                            kind: {
                                type: string;
                            };
                            subject: {
                                type: string;
                            };
                            value: {
                                type: string;
                            };
                            evidenceClass: {
                                type: string;
                                enum: string[];
                            };
                            collector: {
                                type: string;
                                properties: {
                                    name: {
                                        type: string;
                                    };
                                    version: {
                                        type: string;
                                    };
                                };
                                required: string[];
                                additionalProperties: boolean;
                            };
                            source: {
                                $ref: string;
                            };
                            limitations: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                        };
                        required: string[];
                    };
                    description: string;
                };
                discovery: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        PrivacyReport: {
            type: string;
            properties: {
                redacted: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                truncated: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                omitted: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        HostSnapshot: {
            type: string;
            properties: {
                provider: {
                    type: string;
                };
                version: {
                    type: string;
                };
                observedAt: {
                    type: string;
                };
                action: {
                    type: string;
                };
                artifact: {
                    $ref: string;
                };
                properties: {
                    $ref: string;
                };
                environment: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Result<ArtifactReference>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        $ref: string;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        ArtifactReference: {
            type: string;
            properties: {
                path: {
                    type: string;
                };
                digest: {
                    $ref: string;
                };
                bytes: {
                    type: string;
                };
                mediaType: {
                    type: string;
                };
                role: {
                    type: string;
                };
                required: {
                    type: string;
                };
                sanitized: {
                    type: string;
                };
                completeness: {
                    type: string;
                    enum: string[];
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Readonly<Record<string,Result<structure-src_types.ts-11470-11545-src_types.ts-11462-11546-src_types.ts-11448-11547-src_types.ts-11438-11548-src_types.ts-11415-11549-src_types.ts-11220-11617-src_types.ts-0-21290>>>": {
            type: string;
            additionalProperties: {
                $ref: string;
            };
        };
        "Result<structure-src_types.ts-11470-11545-src_types.ts-11462-11546-src_types.ts-11448-11547-src_types.ts-11438-11548-src_types.ts-11415-11549-src_types.ts-11220-11617-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            value: {
                                type: string[];
                            };
                            unit: {
                                type: string[];
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Readonly<Record<string,Result<string>>>": {
            type: string;
            additionalProperties: {
                $ref: string;
            };
        };
        DiscoveryGraph: {
            type: string;
            properties: {
                version: {
                    type: string;
                    const: string;
                };
                associations: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                relationships: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                containers: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                capabilities: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            ecosystem: {
                                type: string;
                            };
                            discovery: {
                                type: string;
                                enum: string[];
                            };
                            preparation: {
                                type: string;
                                enum: string[];
                            };
                            execution: {
                                type: string;
                                enum: string[];
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                limitations: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        ProjectAssociation: {
            type: string;
            properties: {
                project: {
                    type: string;
                };
                identity: {
                    type: string;
                };
                manifest: {
                    $ref: string;
                };
                installProject: {
                    $ref: string;
                };
                files: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            path: {
                                type: string;
                            };
                            basis: {
                                type: string;
                                enum: string[];
                            };
                            status: {
                                type: string;
                                enum: string[];
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
            description: string;
        };
        ProjectRelationship: {
            type: string;
            properties: {
                id: {
                    type: string;
                };
                source: {
                    type: string;
                };
                target: {
                    type: string;
                };
                kind: {
                    type: string;
                    enum: string[];
                };
                required: {
                    type: string;
                };
                evidence: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                resolution: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        DiscoveryContainer: {
            type: string;
            properties: {
                id: {
                    type: string;
                };
                kind: {
                    type: string;
                    const: string;
                };
                source: {
                    $ref: string;
                };
                members: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            target: {
                                type: string;
                            };
                            resolution: {
                                $ref: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        CollectorResult: {
            type: string;
            properties: {
                declarations: {
                    type: string;
                    items: {
                        type: string;
                        additionalProperties: boolean;
                        properties: {
                            kind: {
                                type: string;
                            };
                            context: {
                                type: string;
                                enum: string[];
                            };
                            subject: {
                                type: string;
                            };
                            value: {
                                type: string;
                            };
                            evidenceClass: {
                                type: string;
                                enum: string[];
                            };
                            collector: {
                                type: string;
                                properties: {
                                    name: {
                                        type: string;
                                    };
                                    version: {
                                        type: string;
                                    };
                                };
                                required: string[];
                                additionalProperties: boolean;
                            };
                            source: {
                                $ref: string;
                            };
                            limitations: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                        };
                        required: string[];
                    };
                };
                projects: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                requirements: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                limitations: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                handledPaths: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                relationships: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                containers: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        ExecutionLimits: {
            type: string;
            properties: {
                timeoutMs: {
                    type: string;
                };
                memoryBytes: {
                    type: string;
                };
                cpu: {
                    type: string;
                };
                maxOutputBytes: {
                    type: string;
                };
                network: {
                    type: string;
                    enum: string[];
                };
                maxCommands: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        PlanningInputs: {
            type: string;
            properties: {
                catalog: {
                    $ref: string;
                };
                policy: {
                    $ref: string;
                };
                userChoices: {
                    $ref: string;
                };
                capabilities: {
                    type: string;
                    properties: {
                        identity: {
                            type: string;
                        };
                        tools: {
                            type: string;
                            items: {
                                type: string;
                            };
                        };
                    };
                    required: string[];
                    additionalProperties: boolean;
                };
                execution: {
                    $ref: string;
                };
                context: {
                    type: string;
                    properties: {
                        identity: {
                            type: string;
                        };
                        overlays: {
                            type: string;
                            items: {
                                type: string;
                                properties: {
                                    identity: {
                                        type: string;
                                    };
                                    origin: {
                                        type: string;
                                        enum: string[];
                                    };
                                    sourceDigest: {
                                        $ref: string;
                                    };
                                    path: {
                                        type: string;
                                    };
                                    digest: {
                                        $ref: string;
                                    };
                                    artifact: {
                                        type: string;
                                    };
                                };
                                required: string[];
                                additionalProperties: boolean;
                            };
                        };
                        exclusions: {
                            type: string;
                            items: {
                                type: string;
                            };
                        };
                        managedToolchains: {
                            type: string;
                            items: {
                                type: string;
                            };
                        };
                        platform: {
                            $ref: string;
                        };
                        limits: {
                            $ref: string;
                        };
                        approvalRequirements: {
                            type: string;
                            items: {
                                type: string;
                            };
                        };
                        replay: {
                            type: string;
                            properties: {
                                required: {
                                    type: string;
                                };
                                predicates: {
                                    type: string;
                                    items: {
                                        type: string;
                                    };
                                };
                            };
                            required: string[];
                            additionalProperties: boolean;
                        };
                        hostCommands: {
                            type: string;
                            properties: {
                                sourceDigest: {
                                    $ref: string;
                                };
                                provider: {
                                    type: string;
                                };
                                projects: {
                                    type: string;
                                    items: {
                                        type: string;
                                        properties: {
                                            project: {
                                                type: string;
                                            };
                                            commands: {
                                                type: string;
                                                items: {
                                                    $ref: string;
                                                };
                                            };
                                        };
                                        required: string[];
                                        additionalProperties: boolean;
                                    };
                                };
                            };
                            required: string[];
                            additionalProperties: boolean;
                            description: string;
                        };
                    };
                    required: string[];
                    additionalProperties: boolean;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        ExecutionPlanningInputs: {
            type: string;
            properties: {
                version: {
                    type: string;
                    const: string;
                };
                sourceDigest: {
                    $ref: string;
                };
                provider: {
                    type: string;
                };
                projectChoices: {
                    $ref: string;
                };
                projects: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            project: {
                                type: string;
                            };
                            libc: {
                                type: string;
                            };
                            abi: {
                                type: string;
                            };
                            isolation: {
                                type: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                profiles: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            id: {
                                type: string;
                            };
                            os: {
                                type: string;
                            };
                            architecture: {
                                type: string;
                            };
                            libc: {
                                type: string;
                            };
                            abi: {
                                type: string;
                            };
                            tools: {
                                $ref: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                requirements: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            project: {
                                type: string;
                            };
                            tool: {
                                type: string;
                            };
                            role: {
                                type: string;
                                enum: string[];
                            };
                            actions: {
                                type: string;
                                items: {
                                    type: string;
                                };
                                description: string;
                            };
                            declarations: {
                                type: string;
                                items: {
                                    $ref: string;
                                };
                            };
                            evidence: {
                                type: string;
                                items: {
                                    $ref: string;
                                };
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
            description: string;
        };
        "Readonly<Record<string,Readonly<Record<string,string>>>>": {
            type: string;
            additionalProperties: {
                $ref: string;
            };
        };
        "Result<structure-src_types.ts-12297-12351-src_types.ts-12289-12352-src_types.ts-12266-12353-src_types.ts-11925-12915-src_types.ts-11904-12916-src_types.ts-11617-12918-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            os: {
                                type: string;
                            };
                            architecture: {
                                type: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Result<ExecutionLimits>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        $ref: string;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        Recipe: {
            type: string;
            properties: {
                project: {
                    type: string;
                };
                cwd: {
                    type: string;
                };
                runtime: {
                    $ref: string;
                };
                packageManager: {
                    type: string;
                };
                manifest: {
                    $ref: string;
                };
                lock: {
                    $ref: string;
                };
                lockOrigin: {
                    type: string;
                    enum: string[];
                };
                commands: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                unresolved: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                recipeId: {
                    $ref: string;
                };
                setupOrder: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                requestedLimits: {
                    $ref: string;
                };
                approvalRequirements: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                alternatives: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Plan: {
            type: string;
            properties: {
                schemaVersion: {
                    type: string;
                };
                rulesVersion: {
                    type: string;
                };
                sourceDigest: {
                    $ref: string;
                };
                environmentId: {
                    $ref: string;
                };
                inputs: {
                    $ref: string;
                };
                requirements: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                recipes: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                cancelled: {
                    type: string;
                };
                execution: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        CombinedExecutionPlan: {
            type: string;
            properties: {
                version: {
                    type: string;
                    const: string;
                };
                tools: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                groups: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            id: {
                                type: string;
                            };
                            projects: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                            profile: {
                                $ref: string;
                            };
                            status: {
                                type: string;
                                enum: string[];
                            };
                            reasons: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                actions: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            id: {
                                type: string;
                            };
                            project: {
                                type: string;
                            };
                            group: {
                                type: string;
                            };
                            command: {
                                type: string;
                            };
                            tools: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                            prerequisites: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                            status: {
                                type: string;
                                enum: string[];
                            };
                            reasons: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                order: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                unresolved: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        ScopedToolSelection: {
            type: string;
            properties: {
                id: {
                    type: string;
                };
                project: {
                    type: string;
                };
                role: {
                    type: string;
                    enum: string[];
                };
                actions: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                selection: {
                    $ref: string;
                };
                evidence: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Result<structure-src_types.ts-14394-14592-src_types.ts-14394-14594-src_types.ts-14385-14594-src_types.ts-14364-14595-src_types.ts-13893-14986-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            id: {
                                type: string;
                            };
                            os: {
                                type: string;
                            };
                            architecture: {
                                type: string;
                            };
                            libc: {
                                type: string;
                            };
                            abi: {
                                type: string;
                            };
                            tools: {
                                $ref: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        Observation: {
            type: string;
            properties: {
                id: {
                    type: string;
                };
                sequence: {
                    type: string;
                };
                sourceDigest: {
                    $ref: string;
                };
                scopeIdentity: {
                    type: string;
                };
                policyIdentity: {
                    type: string;
                };
                environmentId: {
                    $ref: string;
                };
                recipeId: {
                    $ref: string;
                };
                project: {
                    type: string;
                };
                action: {
                    type: string;
                };
                kind: {
                    type: string;
                    enum: string[];
                };
                outcome: {
                    type: string;
                    enum: string[];
                };
                command: {
                    $ref: string;
                };
                cwd: {
                    type: string;
                };
                executor: {
                    type: string;
                };
                startedAt: {
                    type: string;
                };
                endedAt: {
                    type: string;
                };
                durationMs: {
                    type: string;
                };
                exitCode: {
                    type: string[];
                };
                signal: {
                    type: string[];
                };
                artifacts: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                output: {
                    type: string;
                    properties: {
                        completeness: {
                            type: string;
                            enum: string[];
                        };
                        capBytes: {
                            type: string;
                        };
                        capturedBytes: {
                            type: string;
                        };
                    };
                    required: string[];
                    additionalProperties: boolean;
                };
                properties: {
                    $ref: string;
                };
                environment: {
                    $ref: string;
                };
                controls: {
                    $ref: string;
                };
                acquisition: {
                    $ref: string;
                };
                hostResults: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Result<Command>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        $ref: string;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Readonly<Record<string,Result<(string|number|boolean)>>>": {
            type: string;
            additionalProperties: {
                $ref: string;
            };
        };
        "Result<(string|number|boolean)>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string[];
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Result<structure-src_types.ts-17475-17682-src_types.ts-17467-17683-src_types.ts-17446-17684-src_types.ts-16363-18349-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            limits: {
                                $ref: string;
                            };
                            platform: {
                                type: string;
                            };
                            architecture: {
                                type: string;
                            };
                            user: {
                                type: string;
                            };
                            isolation: {
                                type: string;
                            };
                            mounts: {
                                type: string;
                                items: {
                                    type: string;
                                };
                            };
                            network: {
                                type: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Result<structure-src_types.ts-17716-17874-src_types.ts-17708-17875-src_types.ts-17684-17876-src_types.ts-16363-18349-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            digest: {
                                $ref: string;
                            };
                            expected: {
                                $ref: string;
                            };
                            expectedProvenance: {
                                type: string;
                            };
                            comparison: {
                                type: string;
                                enum: string[];
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Result<Digest>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        $ref: string;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Result<structure-src_types.ts-17908-18345-src_types.ts-17900-18346-src_types.ts-17876-18347-src_types.ts-16363-18349-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            authority: {
                                type: string;
                            };
                            verdict: {
                                type: string;
                            };
                            discovered: {
                                type: string[];
                            };
                            executed: {
                                type: string[];
                            };
                            passed: {
                                type: string[];
                            };
                            failed: {
                                type: string[];
                            };
                            skipped: {
                                type: string[];
                            };
                            parser: {
                                $ref: string;
                            };
                            complete: {
                                type: string;
                            };
                            individual: {
                                type: string;
                                items: {
                                    type: string;
                                    properties: {
                                        name: {
                                            type: string;
                                        };
                                        outcome: {
                                            type: string;
                                        };
                                    };
                                    required: string[];
                                    additionalProperties: boolean;
                                };
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        "Result<structure-src_types.ts-18155-18229-src_types.ts-18147-18230-src_types.ts-18130-18231-src_types.ts-17908-18345-src_types.ts-17900-18346-src_types.ts-17876-18347-src_types.ts-16363-18349-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            id: {
                                type: string;
                            };
                            version: {
                                type: string;
                            };
                            format: {
                                type: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        Comparison: {
            type: string;
            properties: {
                requirement: {
                    type: string;
                };
                project: {
                    type: string;
                };
                property: {
                    type: string;
                };
                expected: {
                    type: string;
                };
                observed: {
                    $ref: string;
                };
                status: {
                    type: string;
                    enum: string[];
                };
                observations: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                reason: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Gap: {
            type: string;
            properties: {
                id: {
                    type: string;
                };
                project: {
                    type: string;
                };
                requirement: {
                    type: string;
                };
                owner: {
                    type: string;
                    const: string;
                };
                expected: {
                    type: string;
                };
                observed: {
                    $ref: string;
                };
                disposition: {
                    type: string;
                    enum: string[];
                };
                history: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                authority: {
                    $ref: string;
                };
                proposals: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Result<structure-src_types.ts-19009-19064-src_types.ts-19001-19065-src_types.ts-18979-19066-src_types.ts-18660-19109-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            authority: {
                                type: string;
                            };
                            reason: {
                                type: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        RemedyPolicy: {
            type: string;
            properties: {
                identity: {
                    type: string;
                };
                remainingActions: {
                    type: string;
                };
                maxAttemptsPerRequirement: {
                    type: string;
                };
                allowTransientRetry: {
                    type: string;
                };
                approval: {
                    type: string;
                    enum: string[];
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Attempt: {
            type: string;
            properties: {
                requirement: {
                    type: string;
                };
                state: {
                    $ref: string;
                };
                classification: {
                    type: string;
                    enum: string[];
                };
                action: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Proposal: {
            type: string;
            properties: {
                id: {
                    $ref: string;
                };
                project: {
                    type: string;
                };
                requirement: {
                    type: string;
                };
                kind: {
                    type: string;
                    enum: string[];
                };
                recipeId: {
                    $ref: string;
                };
                prerequisites: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                state: {
                    $ref: string;
                };
                authority: {
                    type: string;
                    const: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        Reconciliation: {
            type: string;
            properties: {
                observationsDigest: {
                    $ref: string;
                };
                observations: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                comparisons: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                gaps: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                proposals: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                ineligible: {
                    type: string;
                    items: {
                        type: string;
                        properties: {
                            observation: {
                                type: string;
                            };
                            reason: {
                                type: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                };
                limitations: {
                    type: string;
                    items: {
                        type: string;
                    };
                };
                cancelled: {
                    type: string;
                };
                privacy: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        EnvironmentDocument: {
            type: string;
            properties: {
                schemaVersion: {
                    type: string;
                    const: string;
                };
                profile: {
                    $ref: string;
                };
                plan: {
                    $ref: string;
                };
                reconciliation: {
                    $ref: string;
                };
                artifacts: {
                    type: string;
                    items: {
                        $ref: string;
                    };
                };
                privacy: {
                    $ref: string;
                };
                signature: {
                    $ref: string;
                };
                loaderInstructions: {
                    type: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        "Result<structure-src_types.ts-20629-20767-src_types.ts-20621-20768-src_types.ts-20599-20769-src_types.ts-20343-20810-src_types.ts-0-21290>": {
            anyOf: ({
                type: string;
                properties: {
                    status: {
                        type: string;
                        const: string;
                        $ref?: never;
                    };
                    value: {
                        type: string;
                        properties: {
                            signer: {
                                type: string;
                            };
                            outcome: {
                                type: string;
                                enum: string[];
                            };
                            policy: {
                                type: string;
                            };
                            signedDigest: {
                                $ref: string;
                            };
                        };
                        required: string[];
                        additionalProperties: boolean;
                    };
                    reason?: never;
                };
                required: string[];
                additionalProperties: boolean;
            } | {
                type: string;
                properties: {
                    status: {
                        $ref: string;
                        type?: never;
                        const?: never;
                    };
                    reason: {
                        type: string;
                    };
                    value?: never;
                };
                required: string[];
                additionalProperties: boolean;
            })[];
        };
        PortableBundle: {
            type: string;
            properties: {
                schemaVersion: {
                    type: string;
                    const: string;
                };
                document: {
                    $ref: string;
                };
                documentDigest: {
                    $ref: string;
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
        DedeError: {
            type: string;
            properties: {
                name: {
                    type: string;
                };
                message: {
                    type: string;
                };
                stack: {
                    type: string;
                };
                code: {
                    type: string;
                    enum: string[];
                };
            };
            required: string[];
            additionalProperties: boolean;
        };
    };
    $id: string;
};
export declare function validate<T>(name: 'PortableBundle' | 'Profile' | 'Plan' | 'Observation' | 'Reconciliation' | 'EnvironmentDocument' | 'CollectorResult', data: unknown): asserts data is T;
