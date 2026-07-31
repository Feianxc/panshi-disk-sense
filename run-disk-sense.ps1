[CmdletBinding()]
param(
    [ValidateRange(1024, 65535)]
    [int]$Port = 8765,

    [switch]$NoBrowser,

    [switch]$ValidateOnly
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:PYTHONUTF8 = '1'
if (-not $env:DISK_SENSE_HOME) {
    $env:DISK_SENSE_HOME = Join-Path $env:LOCALAPPDATA '盘识'
}

$projectRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
if (-not (Test-Path -LiteralPath (Join-Path $projectRoot 'backend/server.py') -PathType Leaf)) {
    throw '找不到盘识后端文件，请保持工具目录结构完整。'
}

$pythonMode = $null
$prefixArgs = @()
if (Get-Command 'py.exe' -ErrorAction SilentlyContinue) {
    & py.exe -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 2)"
    if ($LASTEXITCODE -eq 0) {
        $pythonMode = 'launcher'
        $prefixArgs = @('-3')
    }
}
if (-not $pythonMode -and (Get-Command 'python.exe' -ErrorAction SilentlyContinue)) {
    & python.exe -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 2)"
    if ($LASTEXITCODE -eq 0) {
        $pythonMode = 'python'
    }
}
if (-not $pythonMode) {
    throw '需要 Python 3.10 或更高版本。请先安装 Python，并勾选 Add Python to PATH。'
}

if ($ValidateOnly) {
    Write-Host '盘识启动器自检通过：PowerShell、Python 和项目文件均可用。' -ForegroundColor Green
    return
}

$arguments = @($prefixArgs) + @('-m', 'backend.server', '--port', [string]$Port)
if ($NoBrowser) {
    $arguments += '--no-browser'
}

Write-Host ''
Write-Host '盘识 Disk Sense' -ForegroundColor Cyan
Write-Host '看懂空间，再决定清理。' -ForegroundColor DarkCyan
Write-Host ('项目目录：{0}' -f $projectRoot)
Write-Host '服务只监听 127.0.0.1；按 Ctrl+C 停止。'
Write-Host ''

Push-Location $projectRoot
try {
    if ($pythonMode -eq 'launcher') {
        & py.exe @arguments
    }
    else {
        & python.exe @arguments
    }
    $nativeExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}

if ($nativeExitCode -ne 0) {
    throw ('盘识服务退出，代码：{0}' -f $nativeExitCode)
}
