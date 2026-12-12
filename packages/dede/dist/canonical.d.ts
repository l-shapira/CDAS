import { type Digest } from './types.js';
export declare function canonical(value: unknown): string;
export declare function digestBytes(value: Uint8Array | string): Digest;
export declare function digest(value: unknown): Digest;
export declare function relativePath(value: string): string;
export declare function immutable<T>(value: T): T;
