// ---------------------------------------------------------------------------
//  400 Security Auditors — Electron Preload Script
//
//  Expose des APIs minimales au renderer process de manière sécurisée
//  via contextBridge (contextIsolation activé).
// ---------------------------------------------------------------------------
const { contextBridge } = require('electron');

contextBridge.exposeInMainWorld('electronAPI', {
  isElectron: true,
  platform: process.platform,
  version: process.env.npm_package_version || '1.0.0',
});
