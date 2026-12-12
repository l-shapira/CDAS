import { DedeError } from './types.js';
/** Empty dependency arrays alone do not establish supported collection. */
export function noDependencySetup(project, inventory) {
    const setup = project.details?.dependencySetup;
    if (!setup)
        return false;
    if (setup.kind !== 'none' || !['cpp', 'npm'].includes(setup.ecosystem) || project.details?.ecosystem !== setup.ecosystem ||
        !setup.provider.trim() || project.dependencies.length || project.lock.status !== 'absent' ||
        !setup.evidence.some(ref => ref.path === project.manifest.path && ref.digest === project.manifest.digest) ||
        setup.evidence.some(ref => !inventory.entries.some(entry => entry.path === ref.path && entry.type === 'file' && entry.status === 'available' && entry.digest === ref.digest))) {
        throw new DedeError('INVALID_INPUT', 'No-setup dependency declaration contradicts the bound project or evidence');
    }
    return true;
}
