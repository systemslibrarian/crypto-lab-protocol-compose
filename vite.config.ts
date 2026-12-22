/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'protocol-compose-python-kit.zip', prefix: 'protocol-compose-python-kit' }),
  ],
  base: '/crypto-lab-protocol-compose/',
  build: { target: 'es2022' },
  test: {
    // Keep Playwright e2e specs out of the vitest run; they are driven by
    // `npm run test:a11y` (playwright test) instead.
    exclude: ['**/node_modules/**', '**/dist/**', 'e2e/**'],
  },
});
