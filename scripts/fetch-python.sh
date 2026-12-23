#!/usr/bin/env bash
# 下载 Windows embeddable Python 到 resources/python（构建 exe 前跑一次）
set -euo pipefail
version=3.12.8
root="$(cd "$(dirname "$0")/.." && pwd)"
dest="$root/resources/python"
tmp="$(mktemp -d)"
curl -fsSL -o "$tmp/python-embed.zip" "https://www.python.org/ftp/python/$version/python-$version-embed-amd64.zip"
mkdir -p "$dest"
unzip -q -o "$tmp/python-embed.zip" -d "$dest"
echo "Python $version embeddable 已解压到 $dest"
