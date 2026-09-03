import { execSync } from 'node:child_process';
export function sh(cmd) {
  return execSync(cmd, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}
export const OWNED_PREFIXES = [
  'packages/',
  'services/',
  'runtimes/',
  'apps/',
  'tests/',
  'scripts/',
  'docs/',
];
export const OWNED_ROOT_FILES = new Set([
  'package.json',
  'pnpm-workspace.yaml',
  'pnpm-lock.yaml',
  '.npmrc',
  'tsconfig.base.json',
  'tsconfig.json',
  'vitest.config.ts',
  'eslint.config.js',
  '.prettierrc',
  '.prettierignore',
]);
// Pre-existing product directories that must never be modified.
export const FORBIDDEN_PREFIXES = ['xlayer AI -LLM/', 'xlayer-ai-website/', 'xlayer/'];
export function fail(msg) {
  console.error('FAIL: ' + msg);
  process.exit(1);
}
export function ok(msg) {
  console.log('OK: ' + msg);
}
