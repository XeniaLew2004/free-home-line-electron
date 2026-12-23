# 下载 Windows embeddable Python 到 resources/python（构建 exe 前跑一次）
$ErrorActionPreference = 'Stop'
$version = '3.12.8'
$url = "https://www.python.org/ftp/python/$version/python-$version-embed-amd64.zip"
$root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $root 'resources\python'
$zip = Join-Path $env:TEMP "python-$version-embed-amd64.zip"
Invoke-WebRequest -Uri $url -OutFile $zip
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Expand-Archive -Path $zip -DestinationPath $dest -Force
Write-Host "Python $version embeddable 已解压到 $dest"
