// Script de génération de l'icône Windows (.ico) depuis le favicon SVG
// Usage: node scripts/generate-icon.js
import sharp from 'sharp';
import pngToIco from 'png-to-ico';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, '..');

const svgPath = path.join(projectRoot, 'public', 'favicon.svg');
const icoPath = path.join(projectRoot, 'build', 'icon.ico');
const pngPath = path.join(projectRoot, 'build', 'icon-256.png');

async function generateIcon() {
  console.log('Génération de l\'icône Windows...');

  // Créer le dossier build s'il n'existe pas
  const buildDir = path.join(projectRoot, 'build');
  if (!fs.existsSync(buildDir)) {
    fs.mkdirSync(buildDir, { recursive: true });
  }

  const svgBuffer = fs.readFileSync(svgPath);

  // Générer les PNGs aux tailles nécessaires pour un ICO multi-résolution
  const sizes = [16, 32, 48, 64, 128, 256];
  const pngBuffers = [];

  for (const size of sizes) {
    const pngBuffer = await sharp(svgBuffer)
      .resize(size, size)
      .png()
      .toBuffer();
    pngBuffers.push(pngBuffer);
  }

  // Sauvegarder le PNG 256x256 (utilisé aussi par electron-builder)
  fs.writeFileSync(pngPath, pngBuffers[pngBuffers.length - 1]);

  // Convertir en ICO
  const icoBuffer = await pngToIco(pngBuffers);
  fs.writeFileSync(icoPath, icoBuffer);

  console.log(`✓ Icône générée : ${icoPath}`);
  console.log(`✓ PNG 256x256 : ${pngPath}`);
}

generateIcon().catch(console.error);
