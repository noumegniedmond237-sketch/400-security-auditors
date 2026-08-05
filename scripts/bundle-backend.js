// ---------------------------------------------------------------------------
//  Script de Bundling, Minification et Obfuscation Backend & Electron
//  Usage: node scripts/bundle-backend.js
// ---------------------------------------------------------------------------
import { build } from 'esbuild';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const root = path.resolve(__dirname, '..');

const outDir = path.join(root, 'dist-electron');

async function runBundle() {
  console.log('[Build Backend] Nettoyage de dist-electron...');
  if (fs.existsSync(outDir)) {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
  fs.mkdirSync(outDir, { recursive: true });

  console.log('[Build Backend] Bundling & Minification en cours...');

  // 1. Bundle main.js (Main Process Electron)
  await build({
    entryPoints: [path.join(root, 'electron', 'main.js')],
    outfile: path.join(outDir, 'main.cjs'),
    bundle: true,
    platform: 'node',
    target: 'node18',
    format: 'cjs',
    minify: true,
    minifyIdentifiers: true,
    minifySyntax: true,
    minifyWhitespace: true,
    legalComments: 'none',
    external: ['electron'],
  });

  // 2. Bundle preload.js (Preload Script Electron)
  await build({
    entryPoints: [path.join(root, 'electron', 'preload.js')],
    outfile: path.join(outDir, 'preload.cjs'),
    bundle: true,
    platform: 'node',
    target: 'node18',
    format: 'cjs',
    minify: true,
    minifyIdentifiers: true,
    minifySyntax: true,
    minifyWhitespace: true,
    legalComments: 'none',
    external: ['electron'],
  });

  console.log('✓ Build Backend & Electron minifié avec succès dans dist-electron/');
}

runBundle().catch((err) => {
  console.error('[Build Backend] Erreur :', err);
  process.exit(1);
});
