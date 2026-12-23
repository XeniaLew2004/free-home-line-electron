// 家宽自由本地版（Electron 壳）
// - 内置 URNode 后端（打包的 Python 运行时 + app.py），只监听 127.0.0.1
// - 打开窗口自动登录控制台，不用输口令；口令随机生成并保存在本机配置里
// - 配置与 URNode 数据都放在 userData（Windows: %APPDATA%\FreeHomeLine），关掉程序不丢
// - free-home-line 的 relay-entry 中转入口作为子进程运行，填了 CONFIG_URL 后自动启动
const { app, BrowserWindow, Menu, dialog, shell, ipcMain, clipboard, session } = require('electron');
const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');

app.setName('FreeHomeLine');

const isWin = process.platform === 'win32';
let mainWin = null;
let settingsWin = null;
let backend = null;      // URNode python 子进程
let relay = null;        // relay-entry node 子进程
let relayRestartTimer = null;
let quitting = false;
let config = null;

function resPath(...parts) {
  const base = app.isPackaged ? process.resourcesPath : path.join(__dirname, '..', 'resources');
  return path.join(base, ...parts);
}
function userData() { return app.getPath('userData'); }
function configPath() { return path.join(userData(), 'config.json'); }
function dataDir() { return path.join(userData(), 'urnode-data'); }
function logDir() { return path.join(userData(), 'logs'); }

function randomSecret(n = 24) {
  return crypto.randomBytes(n).toString('base64url');
}

function loadConfig() {
  const defaults = {
    adminPassword: randomSecret(),
    proxyPass: randomSecret(18),
    consolePort: 18300,
    proxyPort: 18301,
    relay: { enabled: false, port: 3000, configUrl: '', configToken: '' },
  };
  try {
    const saved = JSON.parse(fs.readFileSync(configPath(), 'utf8'));
    config = {
      ...defaults, ...saved,
      relay: { ...defaults.relay, ...(saved.relay || {}) },
    };
  } catch {
    config = defaults;
  }
  saveConfig();
  return config;
}
function saveConfig() {
  fs.mkdirSync(userData(), { recursive: true });
  const tmp = configPath() + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(config, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, configPath());
}

function openLog(name) {
  fs.mkdirSync(logDir(), { recursive: true });
  const file = path.join(logDir(), name);
  try { if (fs.statSync(file).size > 2 * 1024 * 1024) fs.truncateSync(file, 0); } catch {}
  return fs.createWriteStream(file, { flags: 'a' });
}
function logLine(name, text) {
  try { fs.appendFileSync(path.join(logDir(), name), `[${new Date().toISOString()}] ${text}\n`); } catch {}
}

function portFree(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once('error', () => resolve(false));
    srv.listen(port, '127.0.0.1', () => srv.close(() => resolve(true)));
  });
}
async function pickPort(preferred, exclude = []) {
  if (preferred && !exclude.includes(preferred) && await portFree(preferred)) return preferred;
  for (let p = preferred + 1; p < preferred + 50; p++) {
    if (!exclude.includes(p) && await portFree(p)) return p;
  }
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => { const p = srv.address().port; srv.close(() => resolve(p)); });
  });
}

function httpRequest(method, url, body) {
  return new Promise((resolve, reject) => {
    const data = body ? Buffer.from(JSON.stringify(body)) : null;
    const req = http.request(url, {
      method,
      headers: data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : {},
      timeout: 5000,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitBackendReady(port, child, timeoutMs = 45000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`URNode 后端启动后退出（代码 ${child.exitCode}），看日志 logs/urnode.log`);
    try {
      const r = await httpRequest('GET', `http://127.0.0.1:${port}/`);
      if (r.status === 200) return;
    } catch {}
    await sleep(400);
  }
  throw new Error('URNode 后端启动超时，看日志 logs/urnode.log');
}

function pythonExe() {
  if (isWin) return resPath('python', 'python.exe');
  return 'python3'; // 仅开发调试用；正式 exe 内置 Windows Python
}

async function startBackend() {
  config.consolePort = await pickPort(config.consolePort || 18300);
  config.proxyPort = await pickPort(config.proxyPort || 18301, [config.consolePort]);
  saveConfig();
  fs.mkdirSync(dataDir(), { recursive: true });
  const log = openLog('urnode.log');
  log.write(`\n[${new Date().toISOString()}] starting URNode console=${config.consolePort} proxy=${config.proxyPort} data=${dataDir()}\n`);
  const env = {
    ...process.env,
    URNODE_HOME: dataDir(),
    URNODE_BIND: '127.0.0.1',
    URNODE_PORT: String(config.consolePort),
    URNODE_PUBLIC: `http://127.0.0.1:${config.consolePort}`,
    URNODE_PASSWORD: config.adminPassword,
    URNODE_PROXY_PORT: String(config.proxyPort),
    URNODE_PROXY_PASS: config.proxyPass,
    PYTHONUTF8: '1',
    PYTHONIOENCODING: 'utf-8',
    PYTHONDONTWRITEBYTECODE: '1',
  };
  backend = spawn(pythonExe(), [resPath('urnode', 'app.py')], {
    env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
  });
  backend.stdout.pipe(log, { end: false });
  backend.stderr.pipe(log, { end: false });
  backend.on('exit', (code) => {
    logLine('urnode.log', `URNode exited code=${code}`);
    if (!quitting && mainWin && !mainWin.isDestroyed()) {
      dialog.showMessageBox(mainWin, {
        type: 'error', title: 'URNode 已停止',
        message: 'URNode 后端退出了。',
        detail: `退出代码 ${code}。日志在 ${path.join(logDir(), 'urnode.log')}\n可以在菜单「URNode → 重启 URNode」里重新启动。`,
      }).catch(() => {});
    }
  });
  await waitBackendReady(config.consolePort, backend);
}

function stopChild(child) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null) return resolve();
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} resolve(); }, 4000);
    child.once('exit', () => { clearTimeout(timer); resolve(); });
    try { child.kill(); } catch { clearTimeout(timer); resolve(); }
  });
}

async function autoLogin() {
  // 用本机保存的随机口令登录一次，把 session cookie 种进 Electron 会话，窗口打开即进控制台
  const base = `http://127.0.0.1:${config.consolePort}`;
  const r = await httpRequest('POST', `${base}/api/auth/login`, { username: 'admin', password: config.adminPassword });
  if (r.status !== 200) return false;
  const setCookie = r.headers['set-cookie'] || [];
  for (const line of setCookie) {
    const [pair] = line.split(';');
    const eq = pair.indexOf('=');
    if (eq < 0) continue;
    await session.defaultSession.cookies.set({
      url: base,
      name: pair.slice(0, eq).trim(),
      value: pair.slice(eq + 1).trim(),
      httpOnly: true,
      sameSite: 'lax',
      expirationDate: Math.floor(Date.now() / 1000) + 30 * 86400,
    });
  }
  return true;
}

function startRelay() {
  stopRelayTimer();
  if (!config.relay.enabled || !config.relay.configUrl) return;
  const log = openLog('relay.log');
  log.write(`\n[${new Date().toISOString()}] starting relay-entry port=${config.relay.port}\n`);
  relay = spawn(process.execPath, [resPath('relay-entry', 'index.js')], {
    env: {
      ...process.env,
      ELECTRON_RUN_AS_NODE: '1',
      // ws 放在 vendor/ 而不是 node_modules/：electron-builder 会过滤 extraResources 里的 node_modules
      NODE_PATH: resPath('relay-entry', 'vendor'),
      PORT: String(config.relay.port || 3000),
      CONFIG_URL: config.relay.configUrl,
      CONFIG_TOKEN: config.relay.configToken || '',
    },
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
  });
  relay.stdout.pipe(log, { end: false });
  relay.stderr.pipe(log, { end: false });
  relay.on('exit', (code) => {
    logLine('relay.log', `relay-entry exited code=${code}`);
    relay = null;
    // relay-entry 自愈机制靠退出让平台重启；本地版由这里拉起来
    if (!quitting && config.relay.enabled && config.relay.configUrl) {
      relayRestartTimer = setTimeout(startRelay, 3000);
    }
  });
}
function stopRelayTimer() {
  if (relayRestartTimer) { clearTimeout(relayRestartTimer); relayRestartTimer = null; }
}
async function restartRelay() {
  stopRelayTimer();
  const old = relay; relay = null;
  if (old) { old.removeAllListeners('exit'); await stopChild(old); }
  startRelay();
}

async function restartBackend() {
  const old = backend; backend = null;
  if (old) { old.removeAllListeners('exit'); await stopChild(old); }
  await startBackend();
  const ok = await autoLogin().catch(() => false);
  if (mainWin && !mainWin.isDestroyed()) {
    await mainWin.loadURL(`http://127.0.0.1:${config.consolePort}/`);
    if (!ok) showLoginHint();
  }
}

function showLoginHint() {
  dialog.showMessageBox(mainWin, {
    type: 'warning', title: '自动登录没成功',
    message: '控制台口令可能在 URNode 里被改过，所以没能自动登录。',
    detail: '如果记得新口令，直接在页面里登录即可；不记得就到菜单「文件 → 本地设置」点「重置本地登录口令」，配置和节点都不会丢。',
  }).catch(() => {});
}

function splashHtml(text) {
  return 'data:text/html;charset=utf-8,' + encodeURIComponent(`<!doctype html><html><head><meta charset="utf-8"><title>家宽自由</title>
<style>body{font-family:"Microsoft YaHei",system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{text-align:center}.spin{width:42px;height:42px;border:4px solid #334155;border-top-color:#38bdf8;border-radius:50%;margin:0 auto 18px;animation:s 1s linear infinite}
@keyframes s{to{transform:rotate(360deg)}}p{color:#94a3b8}</style></head>
<body><div class="box"><div class="spin"></div><h2>家宽自由</h2><p>${text}</p></div></body></html>`);
}

function createWindow() {
  mainWin = new BrowserWindow({
    width: 1280, height: 860, minWidth: 900, minHeight: 600,
    title: '家宽自由 · URNode',
    icon: path.join(__dirname, '..', 'assets', 'icon.png'),
    autoHideMenuBar: false,
    webPreferences: { contextIsolation: true, nodeIntegration: false },
  });
  mainWin.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\/(127\.0\.0\.1|localhost)(:|\/)/.test(url)) return { action: 'allow' };
    shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWin.webContents.on('will-navigate', (e, url) => {
    if (/^https?:\/\/(127\.0\.0\.1|localhost)(:|\/)/.test(url) || url.startsWith('data:')) return;
    e.preventDefault();
    shell.openExternal(url);
  });
  mainWin.on('closed', () => { mainWin = null; });
  return mainWin;
}

function openSettings() {
  if (settingsWin && !settingsWin.isDestroyed()) { settingsWin.focus(); return; }
  settingsWin = new BrowserWindow({
    width: 680, height: 760, title: '本地设置', parent: mainWin || undefined,
    icon: path.join(__dirname, '..', 'assets', 'icon.png'),
    webPreferences: {
      contextIsolation: true, nodeIntegration: false,
      preload: path.join(__dirname, 'preload.js'),
    },
  });
  settingsWin.setMenuBarVisibility(false);
  settingsWin.loadFile(path.join(__dirname, 'settings.html'));
  settingsWin.on('closed', () => { settingsWin = null; });
}

function proxyAddress() {
  return `http://us:${config.proxyPass}@127.0.0.1:${config.proxyPort}`;
}

function buildMenu() {
  const template = [
    {
      label: '文件',
      submenu: [
        { label: '本地设置…', accelerator: 'CmdOrCtrl+,', click: openSettings },
        { label: '打开数据目录（配置都在这里）', click: () => shell.openPath(userData()) },
        { label: '打开日志目录', click: () => shell.openPath(logDir()) },
        { type: 'separator' },
        { label: '退出', accelerator: 'CmdOrCtrl+Q', click: () => app.quit() },
      ],
    },
    {
      label: 'URNode',
      submenu: [
        { label: '刷新控制台', accelerator: 'CmdOrCtrl+R', click: () => mainWin && mainWin.webContents.reload() },
        {
          label: '重启 URNode',
          click: async () => {
            try { await restartBackend(); } catch (e) { dialog.showErrorBox('重启失败', String(e.message || e)); }
          },
        },
        { type: 'separator' },
        {
          label: '复制本地代理地址（us 出口）',
          click: () => { clipboard.writeText(proxyAddress()); },
        },
        {
          label: '复制控制台地址',
          click: () => { clipboard.writeText(`http://127.0.0.1:${config.consolePort}/`); },
        },
      ],
    },
    {
      label: '帮助',
      submenu: [
        {
          label: '使用说明',
          click: () => dialog.showMessageBox(mainWin, {
            type: 'info', title: '使用说明',
            message: '打开即进 URNode 控制台，不用登录。',
            detail: [
              '第一次用：在控制台按提示到 ur.io 拿 API Key，粘贴接入，选地区开始抽家宽。Key 只存在本机。',
              `本地代理：${proxyAddress()}（用户名写想去的地区，如 us、jp、any）`,
              `配置和数据：${userData()}，关掉程序不会丢，升级换新 exe 也不会丢。`,
              '手机要用：控制台「导入手机或电脑」里有订阅写法；电脑关机或程序关闭时节点就停。',
              '中转入口（relay-entry）：菜单「文件 → 本地设置」里填 CONFIG_URL 后启用，配置会记住。',
            ].join('\n\n'),
          }),
        },
        { label: 'URNode 官网', click: () => shell.openExternal('https://masterli0312.github.io/urnode/') },
        { label: 'free-home-line 仓库', click: () => shell.openExternal('https://github.com/Jonnyhlkw/free-home-line') },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// ---- 设置页 IPC ----
ipcMain.handle('settings:get', () => ({
  relay: config.relay,
  consolePort: config.consolePort,
  proxyPort: config.proxyPort,
  proxyAddress: proxyAddress(),
  userData: userData(),
  dataDir: dataDir(),
}));
ipcMain.handle('settings:save-relay', async (_e, relayCfg) => {
  config.relay = {
    enabled: !!relayCfg.enabled,
    port: Math.min(65535, Math.max(1, parseInt(relayCfg.port, 10) || 3000)),
    configUrl: String(relayCfg.configUrl || '').trim(),
    configToken: String(relayCfg.configToken || '').trim(),
  };
  saveConfig();
  await restartRelay();
  return { ok: true, running: !!relay };
});
ipcMain.handle('settings:open-data-dir', () => shell.openPath(userData()));
ipcMain.handle('settings:copy-proxy', () => { clipboard.writeText(proxyAddress()); return true; });
ipcMain.handle('settings:restart-backend', async () => { await restartBackend(); return true; });
ipcMain.handle('settings:reset-password', async () => {
  // 停后端 -> 用内置 Python 删掉旧口令哈希和会话 -> 用本机保存的随机口令重新启动并自动登录
  const old = backend; backend = null;
  if (old) { old.removeAllListeners('exit'); await stopChild(old); }
  const db = path.join(dataDir(), 'urnode.db');
  const script = "import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);"
    + "c.execute(\"delete from settings where k='admin_pass_hash'\");"
    + "c.execute('delete from sessions');c.commit();c.close()";
  await new Promise((resolve, reject) => {
    const p = spawn(pythonExe(), ['-c', script, db], { windowsHide: true, env: { ...process.env, PYTHONUTF8: '1' } });
    p.on('error', reject);
    p.on('exit', (code) => (code === 0 ? resolve() : reject(new Error(`重置失败，代码 ${code}`))));
  });
  await startBackend();
  const ok = await autoLogin().catch(() => false);
  if (mainWin && !mainWin.isDestroyed()) await mainWin.loadURL(`http://127.0.0.1:${config.consolePort}/`);
  return { ok };
});

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWin) { if (mainWin.isMinimized()) mainWin.restore(); mainWin.focus(); }
  });

  app.whenReady().then(async () => {
    loadConfig();
    buildMenu();
    const win = createWindow();
    await win.loadURL(splashHtml('正在启动本机 URNode…'));
    try {
      await startBackend();
      startRelay();
      const ok = await autoLogin().catch(() => false);
      await win.loadURL(`http://127.0.0.1:${config.consolePort}/`);
      if (!ok) showLoginHint();
    } catch (e) {
      await win.loadURL(splashHtml('启动失败'));
      dialog.showErrorBox('启动失败', `${e.message || e}\n\n数据目录：${userData()}`);
    }
  });

  app.on('window-all-closed', () => app.quit());
  app.on('before-quit', (e) => {
    if (quitting) return;
    quitting = true;
    e.preventDefault();
    stopRelayTimer();
    Promise.all([stopChild(backend), stopChild(relay)]).finally(() => app.exit(0));
  });
}
