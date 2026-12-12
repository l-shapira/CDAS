import { immutable } from './canonical.js';
import { DedeError } from './types.js';
export function sanitizer(policy = {}) {
    const redacted = new Set(), truncated = new Set(), omitted = new Set();
    const secretKey = /(?:password|passwd|secret|token|credential|authorization|api[-_]?key|private[-_]?key|cookie)/i;
    const secrets = [...(policy.secrets ?? [])].filter(Boolean).sort((a, b) => b.length - a.length);
    const maxString = policy.maxStringLength ?? 65536;
    const maxNodes = policy.maxNodes ?? 100000;
    const maxDepth = policy.maxDepth ?? 64;
    if (![maxString, maxNodes, maxDepth].every(n => Number.isSafeInteger(n) && n >= 1))
        throw new DedeError('INVALID_INPUT', 'Invalid privacy bounds');
    function text(value, path = '$') {
        let result = value;
        for (const secret of secrets)
            result = result.split(secret).join('[REDACTED]');
        result = result.replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/g, '[REDACTED]')
            .replace(/(https?:\/\/)[^\s/@]+@/gi, '$1[REDACTED]@')
            .replace(/((?:password|passwd|secret|token|authorization|api[-_]?key|credential)[\w-]*\s*[=:]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s&;"']+)/gi, '$1[REDACTED]')
            .replace(/\bBearer\s+[a-z\d._~+\/-]+=*/gi, 'Bearer [REDACTED]')
            .replace(/(--(?:password|passwd|secret|token|api[-_]?key|credential)\s+)(?:"[^"]*"|'[^']*'|[^\s;&|]+)/gi, '$1[REDACTED]');
        if (result !== value)
            redacted.add(path);
        if (result.length > maxString) {
            result = result.slice(0, maxString) + '[TRUNCATED]';
            truncated.add(path);
        }
        return result;
    }
    function clean(value, prefix = '$') {
        let count = 0;
        const active = new Set();
        function visit(input, path, depth) {
            if (++count > maxNodes || depth > maxDepth)
                throw new DedeError('INVALID_INPUT', 'Ingress structural bounds exceeded');
            if (typeof input === 'string')
                return text(input, path);
            if (input === null || typeof input === 'boolean' || (typeof input === 'number' && Number.isFinite(input)))
                return input;
            if (!input || typeof input !== 'object' || active.has(input))
                throw new DedeError('INVALID_INPUT', 'Expected acyclic JSON ingress');
            active.add(input);
            let result;
            if (Array.isArray(input)) {
                if (Object.keys(input).length !== input.length)
                    throw new DedeError('INVALID_INPUT', 'Sparse ingress array');
                result = input.map((v, i) => {
                    if (i > 0 && typeof input[i - 1] === 'string' && /^--(?:password|passwd|secret|token|api[-_]?key|credential)$/i.test(input[i - 1])) {
                        redacted.add(`${path}/${i}`);
                        return '[REDACTED]';
                    }
                    return visit(v, `${path}/${i}`, depth + 1);
                });
            }
            else {
                if (Object.getPrototypeOf(input) !== Object.prototype)
                    throw new DedeError('INVALID_INPUT', 'Expected plain ingress object');
                const output = {};
                for (const key of Object.keys(input).sort()) {
                    const safeKey = text(key, `${path}/[key]`);
                    if (Object.hasOwn(output, safeKey))
                        throw new DedeError('INVALID_INPUT', 'Sanitized ingress keys collide');
                    const child = `${path}/${safeKey}`;
                    const raw = input[key];
                    // Structural fields are retained; secret-bearing named fields are explicit omissions.
                    const safeOmission = raw && typeof raw === 'object' && 'status' in raw && ['denied', 'absent', 'unprobed', 'unsupported', 'unreadable'].includes(String(raw.status)) && !('value' in raw);
                    if (secretKey.test(key) && !safeOmission && !/^(?:secretNames|credentialExclusions)$/.test(key)) {
                        Object.defineProperty(output, safeKey, { value: '[REDACTED]', enumerable: true });
                        redacted.add(child);
                    }
                    else
                        Object.defineProperty(output, safeKey, { value: visit(raw, child, depth + 1), enumerable: true });
                }
                result = output;
            }
            active.delete(input);
            return result;
        }
        return visit(value, prefix, 0);
    }
    function identity(value) {
        if (text(value) !== value)
            throw new DedeError('INVALID_INPUT', 'Sensitive identity or path must be replaced by a host opaque identifier');
        return value;
    }
    function environment(values) {
        const result = {};
        for (const name of Object.keys(values).sort()) {
            const safeName = identity(name);
            if (secretKey.test(name) || !policy.permittedEnvironment?.includes(name)) {
                result[safeName] = { status: 'denied', reason: 'Environment value omitted by privacy policy' };
                omitted.add(`environment/${name}`);
            }
            else
                result[safeName] = clean(values[name]);
        }
        return result;
    }
    return { text, clean, identity, environment, report: () => immutable({ redacted: [...redacted].sort(), truncated: [...truncated].sort(), omitted: [...omitted].sort() }) };
}
