'use strict';
const { contextBridge, ipcRenderer } = require('electron');
// Exponer exclusivamente estas dos operaciones de configuración. Los handlers
// rechazan llamadas hechas desde las páginas de la aplicación principal.
contextBridge.exposeInMainWorld('cyberDesktop', {
  readConfig: () => ipcRenderer.invoke('desktop:read-config'),
  connect: (url) => ipcRenderer.invoke('desktop:connect', url),
});
