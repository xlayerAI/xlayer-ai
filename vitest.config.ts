import { defineConfig } from 'vitest/config';
import tsconfigPaths from 'vite-tsconfig-paths';

export default defineConfig({
  plugins: [tsconfigPaths()],
  test: {
    include: [
      'tests/**/*.test.ts',
      'packages/**/*.test.ts',
      'services/**/*.test.ts',
      'runtimes/**/*.test.ts',
      'apps/**/*.test.ts',
    ],
    environment: 'node',
    globals: false,
    testTimeout: 20000,
    hookTimeout: 20000,
    pool: 'threads',
  },
});
