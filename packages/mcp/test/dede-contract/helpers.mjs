import { capture, digestBytes, plan, reconcile, createDocument, digest } from '@cdas/dede';
export function fixture(files, changes = {}) {
  const data = new Map(Object.entries(files).map(([path, value]) => [path.replaceAll('\\', '/'), new TextEncoder().encode(typeof value === 'string' ? value : JSON.stringify(value))]));
  const inventory = { rootIdentity: 'fixture', scopeIdentity: 'scope', binding: 'binding', entries: [...data].map(([path, bytes]) => ({ path, type: 'file', status: 'available', digest: digestBytes(bytes), bytes: bytes.length })),
    limits: { maxFiles: 100, maxFileBytes: 100000, maxTotalBytes: 1000000 }, git: { status: 'absent', reason: 'Not supplied' }, ...changes };
  const reads = [];
  return { inventory, reads, reader: { binding: inventory.binding, async read(path) { reads.push(path); return data.has(path) ? { status: 'available', value: data.get(path) } : { status: 'absent', reason: 'Absent' }; } } };
}
export const planning = { catalog: { revision: 'r1', tools: { node: [{ version: '22.1.0', testedDefault: true }] } },
  policy: { identity: 'policy', tools: { node: { allowed: '>=20', denied: [] } } }, userChoices: {}, capabilities: { identity: 'capabilities', tools: ['npm', 'node'] },
  context: { identity: 'context', overlays: [], exclusions: [], managedToolchains: [], platform: { status: 'available', value: { os: 'linux', architecture: 'x64' } },
    limits: { status: 'available', value: { timeoutMs: 60000, memoryBytes: 512000000, cpu: 1, maxOutputBytes: 100000, network: 'none', maxCommands: 10 } }, approvalRequirements: ['Host approval'], replay: { required: false, predicates: [] } } };
export const emptyReconcile = { observations: [], remedyPolicy: { status: 'available', value: { identity: 'remedies', remainingActions: 10, maxAttemptsPerRequirement: 2, allowTransientRetry: true, approval: 'required' } }, attempts: [], dispositions: [] };
export async function document(files = { 'package.json': {}, 'package-lock.json': { lockfileVersion: 3, packages: { '': {} } } }, inputs = planning) {
  const profile = await capture(fixture(files)); const proposed = plan(profile, inputs); const result = reconcile(profile, proposed, emptyReconcile);
  const doc = createDocument(profile, proposed, result);
  const context = { sourceDigest: profile.sourceDigest, rootIdentity: profile.inventory.rootIdentity, scopeIdentity: profile.inventory.scopeIdentity, binding: profile.inventory.binding, policyIdentity: inputs.policy.identity,
    policyDigest: digest(inputs.policy), requireSignature: false, signaturePolicy: 'signatures', maxBundleBytes: 1000000, maxArtifactBytes: 1000000 };
  return { profile, plan: proposed, result, doc, context, options: { artifacts: { scopeIdentity: 'scope', async read() { return { status: 'absent', reason: 'Absent' }; } } } };
}
export function observation(profile, plan, changes = {}) {
  return { id: 'action1', sequence: 1, sourceDigest: profile.sourceDigest, scopeIdentity: profile.inventory.scopeIdentity, policyIdentity: plan.inputs.policy.identity, environmentId: plan.environmentId,
    recipeId: plan.recipes[0].recipeId, project: plan.recipes[0].project, action: 'probe-runtime', kind: 'property', outcome: 'succeeded', command: { status: 'unprobed', reason: 'Host probe' }, cwd: '.', executor: 'CDAS',
    startedAt: '2026-11-19T12:00:00Z', endedAt: '2026-11-19T12:00:01Z', durationMs: 1000, exitCode: 0, signal: null, artifacts: [], output: { completeness: 'complete', capBytes: 100, capturedBytes: 20 },
    properties: { 'runtime.version': { status: 'available', value: '22.1.0' } }, environment: {}, controls: { status: 'unprobed', reason: 'Unavailable' }, acquisition: { status: 'absent', reason: 'No download' },
    hostResults: { status: 'absent', reason: 'No application results' }, ...changes };
}
export function rehash(bundle) { bundle.documentDigest = digest(bundle.document); return JSON.stringify(bundle); }
