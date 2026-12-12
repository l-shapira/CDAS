export const RULES_VERSION = '3.1.3';
export const SCHEMA_VERSION = '1.0.0';
export class DedeError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.code = code;
        this.name = 'DedeError';
    }
}
