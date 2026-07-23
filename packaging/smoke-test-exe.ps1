[CmdletBinding()]
param(
    [string]$ExePath = '',

    [ValidateRange(1024, 65535)]
    [int]$Port = 8876
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$previousLocation = Get-Location
try {
    Set-Location -LiteralPath $projectRoot
    $versionOutput = & python.exe -c "from backend.version import VERSION; print(VERSION)"
}
finally {
    Set-Location -LiteralPath $previousLocation
}
if ($LASTEXITCODE -ne 0) {
    throw '无法读取应用版本。'
}
$version = ([string](@($versionOutput)[-1])).Trim()
if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $ExePath = Join-Path $projectRoot ('release/盘识-v{0}-windows-x64.exe' -f $version)
}
$resolvedExe = [System.IO.Path]::GetFullPath($ExePath)
$releaseRoot = [System.IO.Path]::GetFullPath((Join-Path $projectRoot 'release'))
if (-not $resolvedExe.StartsWith($releaseRoot + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'EXE 必须位于当前项目 release 目录内。'
}
if (-not (Test-Path -LiteralPath $resolvedExe -PathType Leaf)) {
    throw ('找不到待测试 EXE：{0}' -f $resolvedExe)
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$evidenceRoot = Join-Path $projectRoot ('test-results/exe-smoke/{0}' -f $stamp)
$dataRoot = Join-Path $evidenceRoot '本地数据'
[System.IO.Directory]::CreateDirectory($evidenceRoot) | Out-Null
$stdoutPath = Join-Path $evidenceRoot 'stdout.log'
$stderrPath = Join-Path $evidenceRoot 'stderr.log'
$resultPath = Join-Path $evidenceRoot 'smoke-result.json'

$previousDataHome = $env:DISK_SENSE_HOME
$env:DISK_SENSE_HOME = $dataRoot
$ownedProcess = $null
$failure = $null

function Test-LocalPortOpen {
    param([Parameter(Mandatory = $true)][int]$TargetPort)

    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $connect = $client.ConnectAsync('127.0.0.1', $TargetPort)
        return $connect.Wait(250) -and $client.Connected
    }
    catch {
        return $false
    }
    finally {
        $client.Dispose()
    }
}

function Get-OwnedExeProcessIds {
    param(
        [Parameter(Mandatory = $true)][int]$RootProcessId,
        [Parameter(Mandatory = $true)][string]$ExpectedExe
    )

    $rows = @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, ExecutablePath)
    $ids = [System.Collections.Generic.HashSet[int]]::new()
    $ids.Add($RootProcessId) | Out-Null
    do {
        $added = $false
        foreach ($row in $rows) {
            $candidateId = [int]$row.ProcessId
            if ($ids.Contains($candidateId) -or -not $ids.Contains([int]$row.ParentProcessId)) {
                continue
            }
            if (-not $row.ExecutablePath) {
                continue
            }
            $candidateExe = [System.IO.Path]::GetFullPath([string]$row.ExecutablePath)
            if ($candidateExe.Equals($ExpectedExe, [System.StringComparison]::OrdinalIgnoreCase)) {
                $ids.Add($candidateId) | Out-Null
                $added = $true
            }
        }
    } while ($added)
    return @($ids)
}

function Write-CapturedProcessLog {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Path,
        [int]$MaxCharacters = 12000
    )

    Write-Host ('--- {0} ---' -f $Label)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-Host '(日志文件不存在)'
        return
    }
    $content = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($content)) {
        Write-Host '(日志为空)'
        return
    }
    if ($content.Length -gt $MaxCharacters) {
        $content = $content.Substring($content.Length - $MaxCharacters)
        Write-Host '(仅显示末尾内容)'
    }
    Write-Host $content
}

$result = [ordered]@{
    schema_version = 1
    passed = $false
    version = $version
    port = $Port
    exe_path = $resolvedExe
    data_root = $dataRoot
    health_ok = $false
    config_ok = $false
    cleanup_read_only = $false
    index_ok = $false
    css_ok = $false
    javascript_ok = $false
    secrets_redacted = $false
    process_stopped = $false
    port_closed = $false
}

try {
    if (Test-LocalPortOpen -TargetPort $Port) {
        throw ('冒烟端口已被占用，拒绝连接到非本轮进程：{0}' -f $Port)
    }
    $ownedProcess = Start-Process `
        -FilePath $resolvedExe `
        -ArgumentList @('--no-browser', '--port', [string]$Port) `
        -PassThru `
        -WindowStyle Hidden `
        -RedirectStandardOutput $stdoutPath `
        -RedirectStandardError $stderrPath

    $baseUrl = 'http://127.0.0.1:{0}' -f $Port
    $deadline = [DateTime]::UtcNow.AddSeconds(35)
    $health = $null
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($ownedProcess.HasExited) {
            throw ('EXE 在服务就绪前退出，代码：{0}' -f $ownedProcess.ExitCode)
        }
        try {
            $health = Invoke-RestMethod -Uri ($baseUrl + '/api/health') -TimeoutSec 2
            if ($health.ok -eq $true) {
                break
            }
        }
        catch {
            Start-Sleep -Milliseconds 250
        }
    }
    if ($null -eq $health -or $health.ok -ne $true) {
        throw 'EXE 服务在 35 秒内未就绪。'
    }
    if ([string]$health.version -ne $version) {
        throw ('健康检查版本不一致：{0} != {1}' -f $health.version, $version)
    }
    $result.health_ok = $true

    $config = Invoke-RestMethod -Uri ($baseUrl + '/api/config') -TimeoutSec 5
    if ([string]::IsNullOrWhiteSpace([string]$config.csrf_token)) {
        throw '公开配置缺少 CSRF Token。'
    }
    $result.config_ok = $true
    $cleanupProperty = $config.PSObject.Properties['cleanup']
    if ($null -eq $cleanupProperty) {
        throw '公开配置缺少 cleanup 设置。'
    }
    $executionProperty = $cleanupProperty.Value.PSObject.Properties['execution_enabled']
    if ($null -eq $executionProperty -or $executionProperty.Value -isnot [bool] -or $executionProperty.Value -ne $false) {
        throw '发布包必须保持真实文件变更关闭。'
    }
    $result.cleanup_read_only = $true
    $configJson = $config | ConvertTo-Json -Depth 20 -Compress
    $forbidden = @(
        '"credential_file":',
        '"api_key":',
        '"api-key":',
        '"x-api-key":',
        '"authorization":',
        'deepseek.txt',
        'sk-'
    )
    $leaks = @($forbidden | Where-Object { $configJson.IndexOf($_, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 })
    if ($leaks.Count -gt 0) {
        throw ('公开配置出现敏感字段或值：{0}' -f ($leaks -join ', '))
    }
    $result.secrets_redacted = $true

    $index = Invoke-WebRequest -Uri ($baseUrl + '/') -TimeoutSec 5
    $styles = Invoke-WebRequest -Uri ($baseUrl + '/styles.css') -TimeoutSec 5
    $javascript = Invoke-WebRequest -Uri ($baseUrl + '/app.js') -TimeoutSec 5
    $result.index_ok = $index.StatusCode -eq 200 -and $index.Content.Contains('盘识')
    $result.css_ok = $styles.StatusCode -eq 200 -and $styles.Content.Length -gt 100
    $result.javascript_ok = $javascript.StatusCode -eq 200 -and $javascript.Content.Length -gt 100
    if (-not ($result.index_ok -and $result.css_ok -and $result.javascript_ok)) {
        throw '前端首页、CSS 或 JavaScript 冒烟检查失败。'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $dataRoot 'data/knowledge_base.json') -PathType Leaf)) {
        throw 'EXE 未在指定数据目录初始化知识库。'
    }
    $result.passed = $true
}
catch {
    $failure = $_
}
finally {
    if ($null -ne $ownedProcess) {
        $ownedIds = @(Get-OwnedExeProcessIds -RootProcessId $ownedProcess.Id -ExpectedExe $resolvedExe)
        foreach ($ownedId in @($ownedIds | Sort-Object -Descending)) {
            if (Get-Process -Id $ownedId -ErrorAction SilentlyContinue) {
                Stop-Process -Id $ownedId -Force -ErrorAction SilentlyContinue
            }
        }
        $ownedProcess.WaitForExit(5000) | Out-Null
        $result.process_stopped = -not @(
            $ownedIds | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }
        )
    }

    $result.port_closed = $false
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        if (-not (Test-LocalPortOpen -TargetPort $Port)) {
            $result.port_closed = $true
            break
        }
        Start-Sleep -Milliseconds 150
    }
    if ($null -eq $previousDataHome) {
        [System.Environment]::SetEnvironmentVariable('DISK_SENSE_HOME', $null, 'Process')
    }
    else {
        $env:DISK_SENSE_HOME = $previousDataHome
    }
    $json = $result | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($resultPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}

if ($null -ne $failure) {
    Write-CapturedProcessLog -Label 'EXE 标准输出' -Path $stdoutPath
    Write-CapturedProcessLog -Label 'EXE 错误输出' -Path $stderrPath
    throw $failure
}

if (-not ($result.passed -and $result.cleanup_read_only -and $result.process_stopped -and $result.port_closed)) {
    throw ('EXE 冒烟测试失败，证据：{0}' -f $resultPath)
}

Write-Host 'EXE 冒烟测试通过。' -ForegroundColor Green
Write-Host ('证据：{0}' -f $resultPath)
