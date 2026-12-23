# 从源码构建 FreeHomeLine.exe

源码包不含 `node_modules/`、`dist/` 和内置 Python 二进制（体积大、可重新下载），
其余都在：Electron 主程序 `src/`、URNode 后端 `resources/urnode/`、
relay-entry 中转入口 `resources/relay-entry/`（含 `vendor/ws` 依赖源码）。

## 环境
- Node.js 20+（含 npm）
- Windows 10/11 x64（在 Linux/macOS 上也能交叉打包 Windows 版）

## 步骤
1. 下载内置 Python 运行时（Windows embeddable 版）到 `resources/python/`：
   - Windows PowerShell：`powershell -ExecutionPolicy Bypass -File scripts/fetch-python.ps1`
   - Linux/macOS：`bash scripts/fetch-python.sh`
   - 或手动：下载 https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip
     解压到 `resources/python/`（里面应有 `python.exe`）
2. 安装依赖：`npm install`
3. 本地调试运行：`npm start`（非 Windows 上用系统 `python3` 跑 URNode 后端）
4. 打包 Windows 版：`npm run dist:win`
   产物在 `dist/`：`FreeHomeLine.exe`（便携单文件）+ zip 版

## 目录说明
```
src/main.js        Electron 主进程：起 URNode 后端、自动登录、配置持久化、中转入口子进程
src/preload.js     设置页 IPC 桥
src/settings.html  本地设置页（relay-entry 配置、重置登录口令等）
assets/            图标
resources/urnode/       URNode 后端 app.py + 控制台 index.html（上游原样，未改）
resources/relay-entry/  free-home-line 中转入口 index.js（上游原样，未改）+ vendor/ws
resources/python/       构建时下载的 Python embeddable 运行时（源码包不含）
```

配置与数据运行时在 `%APPDATA%\FreeHomeLine`，不在源码目录里，源码包不含任何账号、Key 或口令。

上游与许可：URNode（PolyForm Noncommercial，个人免费禁止商用，见 resources/urnode/LICENSE）、
free-home-line（MIT，见 resources/relay-entry/LICENSE-free-home-line）、ws（MIT）。
