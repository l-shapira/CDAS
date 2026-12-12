import type { Command, Dependency, Inventory, Project, Requirement, Result } from './types.js';
export declare function parserFor(expression: string): Command['parser'];
export declare function workspacePatterns(value: unknown): Result<readonly string[]>;
export declare function lockDetails(node: Record<string, unknown>, location: string, locations: ReadonlySet<string>): Pick<Dependency, 'resolvedSource' | 'conditions' | 'nativePrerequisites' | 'link' | 'edges'>;
/** Enrichment uses already parsed declarations and inventory only, never live filesystem heuristics. */
export declare function enrichProjects(projects: readonly Project[], manifests: ReadonlyMap<string, Record<string, unknown>>, inventory: Inventory, requirements: Requirement[], changed?: readonly string[], locks?: ReadonlyMap<string, Record<string, unknown>>): Project[];
