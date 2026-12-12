import { parseDocument } from 'yaml';
import { canonical } from './canonical.js';
import { requirement } from './capture.js';
import { sanitizer } from './privacy.js';
const record = (v) => v && typeof v === 'object' && !Array.isArray(v) ? v : {};
export function staticPath(path) { return /(^|\/)(Dockerfile(?:\.[^/]+)?|(?:docker-)?compose(?:\.[^/]+)?\.ya?ml|\.nvmrc|\.node-version)$/.test(path) || /^\.github\/workflows\/[^/]+\.ya?ml$/.test(path); }
export async function collectStatic(inventory, projects, read, requirements, privacy, signal) {
    const scrub = sanitizer(privacy);
    const declarations = [];
    const services = new Map();
    const extraRuntime = new Map();
    const strings = (v) => Array.isArray(v) ? v.map(item => typeof item === 'string' ? item : canonical(item)) : [];
    for (const entry of inventory.entries.filter(e => staticPath(e.path))) {
        if (signal?.aborted)
            break;
        const path = entry.path;
        const result = await read(path, signal);
        const existing = requirements.find(r => r.id === `collector:${path}`);
        if (existing)
            requirements.splice(requirements.indexOf(existing), 1);
        if (result.status !== 'available' || !entry.digest) {
            requirements.push(requirement(`static:${path}`, '.', 'unavailable', result.status === 'available' ? 'No byte binding' : result.reason));
            continue;
        }
        const ref = (key) => ({ path, digest: entry.digest, key });
        const candidates = projects.filter(p => (p.root === '.' || path.startsWith(`${p.root}/`)) && (!/(^|\/)(\.nvmrc|\.node-version)$/.test(path) || ['npm', 'node'].includes(p.details?.ecosystem ?? 'npm'))).sort((a, b) => b.root.length - a.root.length || (a.id < b.id ? -1 : 1));
        const deepest = candidates.filter(p => p.root.length === candidates[0]?.root.length);
        const owner = deepest.length === 1 ? deepest[0] : undefined;
        if (deepest.length > 1)
            requirements.push(requirement(`association:static:${path}`, '.', 'unresolved', 'Static configuration has multiple containing projects; no first-project association selected', [ref('')]));
        const subject = owner?.id ?? '.';
        const add = (kind, value, key, context = 'requirement') => declarations.push({ subject, value, kind, context,
            evidenceClass: 'declared', collector: { name: 'static-config', version: '2.0.0' }, source: ref(key), limitations: ['Static declaration only; expressions are not evaluated'] });
        try {
            const text = scrub.text(new TextDecoder('utf-8', { fatal: true }).decode(result.value), `static/${path}`);
            if (/\[(REDACTED|TRUNCATED)\]/.test(text))
                requirements.push(requirement(`static-privacy:${path}`, subject, 'unavailable', 'Sensitive or truncated static declaration; execution instructions withheld', [ref('')]));
            if (/(^|\/)\.nvmrc$|(^|\/)\.node-version$/.test(path)) {
                const constraint = text.trim().replace(/^v/, '');
                const prior = extraRuntime.get(subject) ?? [];
                prior.push({ constraint, context: 'requirement', evidence: ref('') });
                extraRuntime.set(subject, prior);
                add('runtime.node', constraint, '');
            }
            else if (/(^|\/)Dockerfile/.test(path)) {
                let line = 0;
                for (const raw of text.split(/\r?\n/)) {
                    line++;
                    const m = /^\s*(FROM|ARG|ENV|EXPOSE|VOLUME|HEALTHCHECK|WORKDIR|ENTRYPOINT|CMD|RUN)\s+(.+)$/i.exec(raw);
                    if (m)
                        add(`docker.${m[1].toLowerCase()}`, m[2], `/line/${line}`, 'advisory');
                }
                requirements.push(requirement(`docker-context:${path}`, subject, 'unresolved', 'Build arguments, image resolution and executable RUN layers require CDAS observations', [ref('')], 'setup'));
            }
            else {
                const yaml = parseDocument(text, { uniqueKeys: true });
                if (yaml.errors.length)
                    throw new Error('Invalid YAML');
                const data = record(scrub.clean(yaml.toJS({ maxAliasCount: 20 })));
                if (path.startsWith('.github/workflows/')) {
                    for (const [job, config] of Object.entries(record(data.jobs)).sort()) {
                        const j = record(config);
                        if (j['runs-on'] !== undefined)
                            add('ci.platform', canonical(j['runs-on']), `/jobs/${job}/runs-on`, 'ci-matrix');
                        if (j.strategy !== undefined)
                            add('ci.matrix', canonical(j.strategy), `/jobs/${job}/strategy`, 'ci-matrix');
                        const steps = Array.isArray(j.steps) ? j.steps : [];
                        steps.forEach((step, i) => {
                            const s = record(step);
                            if (s.uses !== undefined)
                                add('ci.action', canonical({ uses: s.uses, with: s.with ?? {} }), `/jobs/${job}/steps/${i}`, 'ci-matrix');
                            if (typeof s.run === 'string')
                                add('ci.command', canonical({ expression: s.run, cwd: s['working-directory'] ?? '.', shell: s.shell ?? 'host default' }), `/jobs/${job}/steps/${i}`, 'ci-matrix');
                        });
                    }
                }
                else {
                    const list = services.get(subject) ?? [];
                    for (const [name, raw] of Object.entries(record(data.services)).sort()) {
                        const service = record(raw);
                        list.push({ name, image: typeof service.image === 'string' ? { status: 'available', value: service.image } : { status: 'unprobed', reason: 'Image requires build/host resolution' },
                            ports: strings(service.ports), volumes: strings(service.volumes), prerequisites: Array.isArray(service.depends_on) ? strings(service.depends_on) : Object.keys(record(service.depends_on)).sort(),
                            health: service.healthcheck ? { status: 'available', value: canonical(service.healthcheck) } : { status: 'absent', reason: 'No healthcheck declaration' }, evidence: ref(`/services/${name}`) });
                        add('compose.service', canonical(service), `/services/${name}`);
                    }
                    services.set(subject, list);
                    if (JSON.stringify(data).includes('${'))
                        requirements.push(requirement(`compose-expression:${path}`, subject, 'unresolved', 'Compose interpolation requires supplied host environment', [ref('')], 'setup'));
                }
            }
            requirements.push(requirement(`static:${path}`, subject, 'resolved', 'Static declarations collected without evaluation', [ref('')]));
        }
        catch {
            requirements.push(requirement(`static:${path}`, subject, 'unsupported', 'Invalid or unsupported static configuration shape', [ref('')]));
        }
    }
    return { projects: projects.map(p => ({ ...p, runtime: [...p.runtime, ...(extraRuntime.get(p.id) ?? [])],
            ...(p.details ? { details: { ...p.details, services: [...p.details.services, ...(services.get(p.id) ?? [])] } } : {}) })), declarations, privacy: scrub.report() };
}
