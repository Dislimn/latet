import { build } from 'esbuild';
import { copyFileSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';

const distDir = resolve('dist');
mkdirSync(distDir, { recursive: true });

const common = {
  bundle: true,
  sourcemap: false,
  target: 'chrome120',
  logLevel: 'info',
  minify: false,
};

await Promise.all([
  build({
    ...common,
    entryPoints: ['src/background.ts'],
    outfile: 'dist/background.js',
    format: 'esm',
  }),
  build({
    ...common,
    entryPoints: ['src/content.ts'],
    outfile: 'dist/content.js',
    format: 'iife',
  }),
  build({
    ...common,
    entryPoints: ['src/inpage.ts'],
    outfile: 'dist/inpage.js',
    format: 'iife',
  }),
  build({
    ...common,
    entryPoints: ['src/popup.ts'],
    outfile: 'dist/popup.js',
    format: 'iife',
  }),
  // Also compile testable ESM modules for automated Node security tests
  build({
    ...common,
    entryPoints: ['src/origin.ts', 'src/wallet.ts', 'src/protocol.ts'],
    outdir: 'dist/lib',
    format: 'esm',
  }),
]);

copyFileSync('manifest.json', resolve(distDir, 'manifest.json'));
copyFileSync('popup.html', resolve(distDir, 'popup.html'));
console.log('Built apps/browser-bridge -> dist/');
