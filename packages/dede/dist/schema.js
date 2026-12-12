import { Ajv } from 'ajv';
import schema from './generated/environment.schema.json' with { type: 'json' };
import { immutable } from './canonical.js';
import { DedeError } from './types.js';
const ajv = new Ajv({ strict: true, allErrors: false, allowUnionTypes: true });
ajv.addSchema(schema);
export const environmentSchema = immutable(structuredClone(schema));
export function validate(name, data) {
    const validator = ajv.getSchema(`${schema.$id}#/definitions/${name}`);
    if (!validator?.(data))
        throw new DedeError('SCHEMA_INVALID', `Invalid ${name} production schema`);
}
