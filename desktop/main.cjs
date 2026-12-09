'use strict';
const { app, BrowserWindow, Menu, ipcMain, dialog, shell } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const { fileURLToPath, pathToFileURL } = require('node:url');
const { createServer, safeConfig } = require('./server.cjs');

app.setName('CyberShield');
app.setAppUserModelId('mx.cybershield.desktop');

const fileConfig = () => path.join(app.getPath('userData'), 'desktop-settings.json');
const rendererDir = () => app.isPackaged
  ? path.join(process.resourcesPath, 'renderer')
  : path.resolve(__dirname, '../frontend/dist');
let currentBackend = '';
let window = null;
let origin = '';
let proxy = null;
const setupUrl = () => pathToFileURL(path.join(__dirname, 'setup.html')).href;

function loadConfig() {
  try {
    const record = JSON.parse(fs.readFileSync(fileConfig(), 'utf8'));
    return safeConfig(record.backendUrl);
  } catch { return ''; }
}
function saveConfig(url) {
  const dest = fileConfig();
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, JSON.stringify({ backendUrl: url }, null, 2), { mode: 0o600 });
}
function isSetupSender(event) {
  const link = event.senderFrame && event.senderFrame.url;
  try {
    return typeof link === 'string' &&
      path.normalize(fileURLToPath(link)) === path.normalize(path.join(__dirname, 'setup.html'));
  } catch { return false; }
}
async function backendHealthy(serverUrl) {
  const response = await fetch(serverUrl + '/health', {
    signal: AbortSignal.timeout(6500),
    headers: { Accept: 'application/json' }, redirect: 'error',
  });
  if (!response.ok) throw new Error('El backend respondió HTTP ' + response.status + '.');
  const body = await response.json();
  if (body.status !== 'ok' || body.service !== 'CyberShield Backend') {
    throw new Error('La dirección no corresponde a un backend CyberShield compatible.');
  }
}
async function showSetup() {
  if (window && !window.isDestroyed()) await window.loadFile(path.join(__dirname, 'setup.html'));
}
async function showApp() {
  if (window && !window.isDestroyed()) await window.loadURL(origin + '/#/dashboard');
}
function installMenu() {
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: 'CyberShield', submenu: [
      { label: 'Cambiar servidor...', click: showSetup },
      { label: 'Recargar', role: 'reload' },
      { type: 'separator' },
      { label: 'Salir', role: 'quit' },
    ] },
    { label: 'Ayuda', submenu: [
      { label: 'Acerca de CyberShield Desktop', click: () => dialog.showMessageBox(window, {
        type: 'info', title: 'CyberShield Desktop',
        message: 'CyberShield Desktop · Cliente de seguridad',
        detail: 'Conecta con FastAPI/PostgreSQL/Ollama en tu servidor. Esta edición no instala el backend.',
      }) },
    ] },
  ]));
}
function createWindow() {
  const icon = path.join(__dirname, 'build', 'icon.ico');
  window = new BrowserWindow({
    title: 'CyberShield', width: 1450, height: 900,
    minWidth: 920, minHeight: 620, show: false,
    autoHideMenuBar: true, backgroundColor: '#071626',
    icon: fs.existsSync(icon) ? icon : undefined,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      nodeIntegration: false, contextIsolation: true, sandbox: true,
      webSecurity: true, devTools: !app.isPackaged,
    },
  });
  window.once('ready-to-show', () => window.show());
  window.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('https://')) shell.openExternal(url).catch(() => {});
    return { action: 'deny' };
  });
  window.webContents.on('will-navigate', (event, url) => {
    const isApp = url.startsWith(origin + '/');
    const isSetup = url === setupUrl() || url.startsWith(setupUrl() + '#');
    if (!isApp && !isSetup) event.preventDefault();
  });
  window.on('closed', () => { window = null; });
  installMenu();
}

const singleInstance = app.requestSingleInstanceLock();
if (!singleInstance) app.quit();
else {
app.on('second-instance', () => {
  if (window && !window.isDestroyed()) {
    if (window.isMinimized()) window.restore();
    window.focus();
  }
});
app.whenReady().then(async () => {
  currentBackend = loadConfig();
  if (!fs.existsSync(path.join(rendererDir(), 'index.html'))) {
    dialog.showErrorBox('Falta el frontend compilado',
      'Ejecuta primero `npm run build` en frontend. Para el instalador, compila Vite antes de empaquetar.');
    app.quit();
    return;
  }
  proxy = createServer({ rendererDir: rendererDir(), getBackendUrl: () => currentBackend });
  origin = await proxy.listen();
  ipcMain.handle('desktop:read-config', (event) => {
    if (!isSetupSender(event)) throw new Error('Acceso no autorizado');
    return { backendUrl: currentBackend || 'http://127.0.0.1:8000' };
  });
  ipcMain.handle('desktop:connect', async (event, value) => {
    if (!isSetupSender(event)) throw new Error('Acceso no autorizado');
    try {
      const backend = safeConfig(value);
      await backendHealthy(backend);
      saveConfig(backend);
      currentBackend = backend;
      setTimeout(() => showApp().catch(() => {}), 250);
      return { ok: true };
    } catch (error) {
      return { ok: false, error: String(error?.message || 'Servidor no disponible') };
    }
  });
  createWindow();
  if (currentBackend) {
    try { await backendHealthy(currentBackend); await showApp(); }
    catch { await showSetup(); }
  } else await showSetup();
}).catch((err) => { dialog.showErrorBox('CyberShield Desktop', String(err)); app.quit(); });
}

app.on('window-all-closed', () => { app.quit(); });
app.on('before-quit', () => { if (proxy) proxy.close().catch(() => {}); });
