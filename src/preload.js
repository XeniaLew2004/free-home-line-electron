const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('localSettings', {
  get: () => ipcRenderer.invoke('settings:get'),
  saveRelay: (cfg) => ipcRenderer.invoke('settings:save-relay', cfg),
  openDataDir: () => ipcRenderer.invoke('settings:open-data-dir'),
  copyProxy: () => ipcRenderer.invoke('settings:copy-proxy'),
  restartBackend: () => ipcRenderer.invoke('settings:restart-backend'),
  resetPassword: () => ipcRenderer.invoke('settings:reset-password'),
});
