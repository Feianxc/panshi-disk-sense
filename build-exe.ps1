[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:PYTHONUTF8 = '1'

$projectRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
$entryPoint = Join-Path $projectRoot 'panshi.py'
$versionTemplate = Join-Path $projectRoot 'packaging/version_info.txt'
$distRoot = Join-Path $projectRoot 'dist'
$buildRoot = Join-Path $projectRoot 'build'
$releaseRoot = Join-Path $projectRoot 'release'

foreach ($required in @(
        $entryPoint,
        $versionTemplate,
        (Join-Path $projectRoot 'backend/version.py'),
        (Join-Path $projectRoot 'frontend/index.html'),
        (Join-Path $projectRoot 'data/knowledge_base.json'),
        (Join-Path $projectRoot 'data/settings.json'),
        (Join-Path $projectRoot 'data/user_labels.json')
    )) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw ('缺少构建输入：{0}' -f $required)
    }
}

$python = Get-Command 'python.exe' -ErrorAction SilentlyContinue
if (-not $python) {
    throw '未找到 python.exe。请安装 Python 3.10 或更高版本。'
}

& python.exe -c "import struct, sys; raise SystemExit(0 if sys.version_info >= (3, 10) and sys.platform == 'win32' and struct.calcsize('P') == 8 else 2)"
$pythonExitCode = $LASTEXITCODE
if ($pythonExitCode -ne 0) {
    throw ('构建需要 Windows x64 上的 Python 3.10 或更高版本，退出码：{0}' -f $pythonExitCode)
}

Push-Location $projectRoot
try {
    $versionOutput = & python.exe -c "from backend.version import VERSION; print(VERSION)"
    $versionExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}
if ($versionExitCode -ne 0) {
    throw ('读取应用版本失败，退出码：{0}' -f $versionExitCode)
}
$Version = ([string](@($versionOutput)[-1])).Trim()
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw ('backend/version.py 中的版本格式无效：{0}' -f $Version)
}
$parts = @($Version.Split('.') | ForEach-Object { [int]$_ })
$versionTuple = '({0}, {1}, {2}, 0)' -f $parts[0], $parts[1], $parts[2]
$releaseName = '盘识-v{0}-windows-x64.exe' -f $Version
$releaseExe = Join-Path $releaseRoot $releaseName
$checksumFile = '{0}.sha256.txt' -f $releaseExe

& python.exe -c "import PyInstaller, sys; print(PyInstaller.__version__)"
$pyInstallerExitCode = $LASTEXITCODE
if ($pyInstallerExitCode -ne 0) {
    throw '未安装 PyInstaller。请先运行：python -m pip install -r requirements-build.txt'
}

[System.IO.Directory]::CreateDirectory($releaseRoot) | Out-Null
[System.IO.Directory]::CreateDirectory($buildRoot) | Out-Null
$versionFile = Join-Path $buildRoot 'version_info.generated.txt'
$versionPayload = [System.IO.File]::ReadAllText($versionTemplate, [System.Text.Encoding]::UTF8)
$versionPayload = $versionPayload.Replace('__VERSION_TUPLE__', $versionTuple).Replace('__VERSION__', $Version)
if ($versionPayload.Contains('__VERSION')) {
    throw 'Windows 版本资源模板仍有未替换占位符。'
}
[System.IO.File]::WriteAllText($versionFile, $versionPayload, [System.Text.UTF8Encoding]::new($false))

$arguments = @(
    '-m', 'PyInstaller',
    '--noconfirm',
    '--clean',
    '--noupx',
    '--onefile',
    '--console',
    '--name', '盘识',
    '--distpath', $distRoot,
    '--workpath', $buildRoot,
    '--specpath', $buildRoot,
    '--version-file', $versionFile,
    '--add-data', ('{0}{1}frontend' -f (Join-Path $projectRoot 'frontend'), [System.IO.Path]::PathSeparator),
    '--add-data', ('{0}{1}data' -f (Join-Path $projectRoot 'data/knowledge_base.json'), [System.IO.Path]::PathSeparator),
    '--add-data', ('{0}{1}data' -f (Join-Path $projectRoot 'data/settings.json'), [System.IO.Path]::PathSeparator),
    '--add-data', ('{0}{1}data' -f (Join-Path $projectRoot 'data/user_labels.json'), [System.IO.Path]::PathSeparator),
    $entryPoint
)

Write-Host ''
Write-Host '正在构建盘识 Windows 单文件版……' -ForegroundColor Cyan
Push-Location $projectRoot
try {
    & python.exe @arguments
    $buildExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}
if ($buildExitCode -ne 0) {
    throw ('PyInstaller 构建失败，退出码：{0}' -f $buildExitCode)
}

$builtExe = Join-Path $distRoot '盘识.exe'
if (-not (Test-Path -LiteralPath $builtExe -PathType Leaf)) {
    throw ('构建完成但找不到 EXE：{0}' -f $builtExe)
}

Copy-Item -LiteralPath $builtExe -Destination $releaseExe -Force
$hash = Get-FileHash -LiteralPath $releaseExe -Algorithm SHA256
$checksumLine = '{0}  {1}' -f $hash.Hash.ToLowerInvariant(), $releaseName
[System.IO.File]::WriteAllText(
    $checksumFile,
    $checksumLine + [Environment]::NewLine,
    [System.Text.UTF8Encoding]::new($false)
)

$releaseItem = Get-Item -LiteralPath $releaseExe
$checksumReadback = [System.IO.File]::ReadAllText($checksumFile, [System.Text.Encoding]::UTF8).Trim()
if ($checksumReadback -ne $checksumLine) {
    throw 'SHA256 文件回读不一致。'
}

Write-Host ''
Write-Host '构建完成。' -ForegroundColor Green
Write-Host ('EXE：{0}' -f $releaseExe)
Write-Host ('大小：{0:N2} MB' -f ($releaseItem.Length / 1MB))
Write-Host ('SHA256：{0}' -f $hash.Hash.ToLowerInvariant())
