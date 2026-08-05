// ---------------------------------------------------------------------------
//  400 Security Auditors — Electron Main Process
//
//  Démarre le serveur Express backend directement dans le main process Node,
//  puis ouvre une BrowserWindow pointant vers le frontend servi par Express.
// ---------------------------------------------------------------------------
import { app, BrowserWindow, shell, Menu } from 'electron';
import path from 'path';
import fs from 'fs';
import net from 'net';
import { fileURLToPath } from 'url';
import http from 'http';
import { startExpressServer } from '../server.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/** Racine du projet (fonctionne en dev et en prod packagé). */
const appRoot = path.resolve(__dirname, '..');

/** Dossier utilisateur persistant (%APPDATA%/400 Security Auditors). */
const userData = app.getPath('userData');

/** Trouve un port TCP libre. */
function findFreePort(startPort = 3001) {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(startPort, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
    server.on('error', () => {
      if (startPort < 65535) {
        resolve(findFreePort(startPort + 1));
      } else {
        reject(new Error('Aucun port libre trouvé'));
      }
    });
  });
}

/** Attend que le serveur Express réponde sur /api/health. */
function waitForServer(port, timeoutMs = 15000) {
  const start = Date.now();
  return new Promise((resolve, reject) => {
    const check = () => {
      const req = http.get(`http://127.0.0.1:${port}/api/health`, (res) => {
        if (res.statusCode === 200) {
          res.resume();
          resolve();
        } else {
          retry();
        }
      });
      req.on('error', retry);
      req.setTimeout(1000, () => {
        req.destroy();
        retry();
      });
    };

    const retry = () => {
      if (Date.now() - start > timeoutMs) {
        reject(new Error(`Le serveur n'a pas répondu après ${timeoutMs}ms`));
      } else {
        setTimeout(check, 250);
      }
    };

    check();
  });
}

/** Assure l'existence du fichier .env.local dans %APPDATA%. */
function ensureEnvFile() {
  const userEnv = path.join(userData, '.env.local');
  if (!fs.existsSync(userEnv)) {
    const exampleEnv = path.join(appRoot, '.env.example');
    if (fs.existsSync(exampleEnv)) {
      fs.mkdirSync(userData, { recursive: true });
      fs.copyFileSync(exampleEnv, userEnv);
    } else {
      fs.mkdirSync(userData, { recursive: true });
      fs.writeFileSync(userEnv, 'GEMINI_API_KEY=\n', 'utf8');
    }
  }
  return userEnv;
}

let expressServerInstance = null;
let serverPort = null;
let mainWindow = null;

async function initBackend() {
  serverPort = await findFreePort(3001);
  const userEnvPath = ensureEnvFile();
  const distPath = path.join(appRoot, 'dist');

  console.log(`[Electron] Starting embedded Express server on port ${serverPort}...`);
  console.log(`[Electron] App root: ${appRoot}`);
  console.log(`[Electron] Dist path: ${distPath} (exists: ${fs.existsSync(distPath)})`);

  expressServerInstance = startExpressServer({
    port: serverPort,
    isElectron: true,
    userDataPath: userData,
    dotenvPath: userEnvPath,
    distPath: distPath,
  });

  await waitForServer(serverPort);
  console.log(`[Electron] Express server ready on port ${serverPort}`);
}

function createWindow() {
  const iconPath = path.join(appRoot, 'build', 'icon.ico');

  mainWindow = new BrowserWindow({
    width: 1280,
    height: 900,
    minWidth: 900,
    minHeight: 600,
    title: '400 Security Auditors',
    backgroundColor: '#000000',
    icon: fs.existsSync(iconPath) ? iconPath : undefined,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
    show: false,
  });

  Menu.setApplicationMenu(null);

  // Gestion des échecs de chargement avec retry
  mainWindow.webContents.on('did-fail-load', (event, errorCode, errorDescription, validatedURL) => {
    console.error(`[Electron] Failed to load URL ${validatedURL}: ${errorDescription} (${errorCode})`);
    setTimeout(() => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.loadURL(`http://127.0.0.1:${serverPort}`);
      }
    }, 1000);
  });

  const appUrl = `http://127.0.0.1:${serverPort}`;
  console.log(`[Electron] Loading app URL: ${appUrl}`);
  mainWindow.loadURL(appUrl);

  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

app.whenReady().then(async () => {
  try {
    await initBackend();
    createWindow();
  } catch (err) {
    console.error('[Electron] Failed to start backend:', err);
    app.quit();
  }
});

app.on('window-all-closed', () => {
  if (expressServerInstance) {
    expressServerInstance.close();
  }
  app.quit();
});

app.on('before-quit', () => {
  if (expressServerInstance) {
    expressServerInstance.close();
  }
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) {
    createWindow();
  }
});
