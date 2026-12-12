import { type Inventory, type Project } from './types.js';
/** Empty dependency arrays alone do not establish supported collection. */
export declare function noDependencySetup(project: Project, inventory: Inventory): boolean;
