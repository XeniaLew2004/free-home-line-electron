# 家宽自由本地版（Electron）

把 [free-home-line](https://github.com/Jonnyhlkw/free-home-line) 的 relay-entry 中转入口与
[URNode](https://github.com/masterli0312/urnode) 打包成本地 Windows 程序。

- 双击 exe 直接打开本机 URNode 控制台，自动登录，不用输口令
- URNode 后端（内置 Python 运行时 + `app.py`）只监听 `127.0.0.1:18300`，
  本地代理 `127.0.0.1:18301`（用户名写地区，如 `us`）
- 配置与数据在 `%APPDATA%\FreeHomeLine`（`config.json` + `urnode-data/` + `logs/`），
  关掉程序、换新版 exe 都不丢
- relay-entry 作为子进程运行，在「文件 → 本地设置」填 `CONFIG_URL` 后启用，配置持久保存
- 第一次用需在控制台粘贴一次 ur.io API Key，之后记住

构建：`npm install && npm run dist:win`（portable 单文件 exe + zip）。
用户说明见 `使用说明.txt`。
