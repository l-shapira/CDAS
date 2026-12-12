import { type CombinedExecutionPlan, type ExecutionPlanningInputs, type PlanningInputs, type Profile, type Project, type Recipe, type Requirement, type ScopedToolSelection } from './types.js';
export declare function primaryTool(profile: Profile, project: Project): string;
export declare function selectPrimaryRuntime(profile: Profile, project: Project, inputs: PlanningInputs): ScopedToolSelection['selection'];
export declare function normalizeExecution(input: ExecutionPlanningInputs): ExecutionPlanningInputs;
/** Pure planning only. The host owns the supplied compatibility facts and worker probes. */
export declare function planExecution(profile: Profile, inputs: PlanningInputs, recipes: readonly Recipe[], planRequirements: readonly Requirement[]): CombinedExecutionPlan;
