import { createHash } from 'node:crypto';
import { DedeError } from './types.js';
export function canonical(value) {
    const active = new Set();
    return encode(value);
    function encode(value) {
        if (value === null || typeof value === 'boolean' || typeof value === 'string')
            return JSON.stringify(value);
        if (typeof value === 'number' && Number.isFinite(value))
            return JSON.stringify(value);
        if (Array.isArray(value)) {
            if (active.has(value))
                throw new DedeError('INVALID_INPUT', 'Cyclic JSON data');
            active.add(value);
            if (Object.keys(value).length !== value.length)
                throw new DedeError('INVALID_INPUT', 'Sparse or decorated array');
            const result = `[${Array.from(value, encode).join(',')}]`;
            active.delete(value);
            return result;
        }
        if (typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
            if (active.has(value))
                throw new DedeError('INVALID_INPUT', 'Cyclic JSON data');
            active.add(value);
            const result = `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${encode(value[key])}`).join(',')}}`;
            active.delete(value);
            return result;
        }
        throw new DedeError('INVALID_INPUT', 'Expected finite plain JSON data');
    }
}
export function digestBytes(value) {
    return `sha256:${createHash('sha256').update(value).digest('hex')}`;
}
export function digest(value) { return digestBytes(canonical(value)); }
export function relativePath(value) {
    const path = value.replaceAll('\\', '/');
    if (!path || /[:\u0000-\u001f]/u.test(path) || path.startsWith('/') || path.split('/').some(p => !p || p === '.' || p === '..')) {
        throw new DedeError('INVALID_INPUT', 'Expected a normalized inventory-relative path');
    }
    return path;
}
export function immutable(value) {
    if (value && typeof value === 'object') {
        Object.freeze(value);
        for (const child of Object.values(value))
            immutable(child);
    }
    return value;
}
