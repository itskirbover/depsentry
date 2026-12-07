// Minimal ambient declarations for Node.js built-in modules used by depsentry.
// Allows `tsc --noEmit` to run cleanly with zero installed npm packages.

declare namespace NodeJS {
  interface ProcessEnv {
    [key: string]: string | undefined;
  }
  interface WriteStream {
    write(chunk: string): boolean;
    isTTY?: boolean;
  }
  interface Process {
    argv: string[];
    env: ProcessEnv;
    stdout: WriteStream;
    stderr: WriteStream;
    exitCode?: number | string | null;
    cwd(): string;
    exit(code?: number): never;
    versions: Record<string, string | undefined>;
  }
}

declare var process: NodeJS.Process;

declare class Buffer extends Uint8Array {
  static from(input: string, encoding?: string): Buffer;
  static from(input: Uint8Array | ArrayBuffer): Buffer;
  toString(encoding?: string): string;
}

declare var console: {
  log(...args: unknown[]): void;
  error(...args: unknown[]): void;
  warn(...args: unknown[]): void;
};

declare module "node:fs" {
  export interface Dirent {
    name: string;
    isDirectory(): boolean;
    isFile(): boolean;
    isSymbolicLink(): boolean;
  }
  export function existsSync(path: string): boolean;
  export function statSync(path: string): { isDirectory(): boolean; isFile(): boolean; size: number };
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function writeFileSync(path: string, data: string, encoding?: "utf8"): void;
  export function mkdirSync(path: string, options?: { recursive?: boolean }): string | undefined;
  export function mkdtempSync(prefix: string): string;
  export function rmSync(path: string, options?: { recursive?: boolean; force?: boolean }): void;
  export function readdirSync(path: string, options: { withFileTypes: true }): Dirent[];
  export function readdirSync(path: string): string[];
}

declare module "node:path" {
  export function join(...paths: string[]): string;
  export function resolve(...paths: string[]): string;
  export function relative(from: string, to: string): string;
  export function basename(path: string, suffix?: string): string;
  export function dirname(path: string): string;
  export function extname(path: string): string;
  export const sep: string;
}

declare module "node:os" {
  export function tmpdir(): string;
}

declare module "node:crypto" {
  export interface Hash {
    update(data: string): Hash;
    digest(encoding: "hex" | "base64"): string;
  }
  export function createHash(algorithm: string): Hash;
  export function randomUUID(): string;
}

declare module "node:child_process" {
  export interface SpawnSyncReturns {
    status: number | null;
    stdout: string;
    stderr: string;
  }
  export function spawnSync(
    command: string,
    args: string[],
    options?: { encoding?: "utf8"; cwd?: string }
  ): SpawnSyncReturns;
}

declare module "node:test" {
  export function describe(name: string, fn: () => void): void;
  export function it(name: string, fn: () => void | Promise<void>): void;
  export function test(name: string, fn: () => void | Promise<void>): void;
}

declare module "node:assert/strict" {
  export function equal<T>(actual: unknown, expected: T, message?: string): asserts actual is T;
  export function deepEqual<T>(actual: unknown, expected: T, message?: string): void;
  export function ok(value: unknown, message?: string): asserts value;
  export function match(str: string, regexp: RegExp, message?: string): void;
  export function rejects(fn: Promise<unknown> | (() => Promise<unknown>)): Promise<void>;
  export function throws(fn: () => unknown, error?: RegExp | ((err: unknown) => boolean)): void;
}
