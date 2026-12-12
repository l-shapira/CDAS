import { type PrivacyReport } from './types.js';
export interface PrivacyPolicy {
    readonly secrets?: readonly string[];
    readonly permittedEnvironment?: readonly string[];
    readonly maxStringLength?: number;
    readonly maxNodes?: number;
    readonly maxDepth?: number;
}
export declare function sanitizer(policy?: PrivacyPolicy): {
    text: (value: string, path?: string) => string;
    clean: <T>(value: T, prefix?: string) => T;
    identity: (value: string) => string;
    environment: (values: Readonly<Record<string, import("./types.js").Result<string>>>) => Record<string, import("./types.js").Result<string>>;
    report: () => PrivacyReport;
};
