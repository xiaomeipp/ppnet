#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$Repo = if ($env:PPNET_REPO) { $env:PPNET_REPO } else { "xiaomeipp/ppnet" }
$Mirror = if ($env:PPNET_MIRROR) { $env:PPNET_MIRROR.TrimEnd("/") } else { "" }
$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }

function Build-Url($RawUrl) {
    if ([string]::IsNullOrWhiteSpace($Mirror)) {
        return $RawUrl
    }
    if ($Mirror.Contains("{url}")) {
        return $Mirror.Replace("{url}", $RawUrl)
    }
    return "$Mirror/$RawUrl"
}

Write-Host "[ppnet] 目标平台: $Arch"
$ChecksumsRaw = "https://github.com/$Repo/releases/latest/download/checksums.txt"
$ChecksumsUrl = Build-Url $ChecksumsRaw

Write-Host "[ppnet] 获取最新版本清单: $ChecksumsUrl"
$Checksums = (Invoke-WebRequest -UseBasicParsing -Uri $ChecksumsUrl -TimeoutSec 20).Content

$ArchiveName = $null
$ExpectedHash = $null
foreach ($line in ($Checksums -split "`r?`n")) {
    $parts = $line.Trim() -split "\s+"
    if ($parts.Length -ge 2) {
        $name = $parts[1].TrimStart("*").TrimStart("./")
        if ($name -like "ppnet-*-$Arch.zip") {
            $ExpectedHash = $parts[0].ToLowerInvariant()
            $ArchiveName = $name
            break
        }
    }
}

if (-not $ArchiveName) {
    throw "在 checksums.txt 中未找到适用于 $Arch 的 Windows 发布包"
}

$Tag = $ArchiveName.Substring(6, $ArchiveName.Length - 6 - ("-$Arch.zip".Length))
$DownloadRaw = "https://github.com/$Repo/releases/download/$Tag/$ArchiveName"
$DownloadUrl = Build-Url $DownloadRaw

$TmpDir = Join-Path $env:TEMP ("ppnet-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $ArchiveName
    Write-Host "[ppnet] 正在下载 $ArchiveName ..."
    Invoke-WebRequest -UseBasicParsing -Uri $DownloadUrl -OutFile $ZipPath -TimeoutSec 120

    $ActualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ZipPath).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA256 校验失败! 期望: $ExpectedHash, 实际: $ActualHash"
    }
    Write-Host "[ppnet] SHA256 校验通过"

    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $ExtractDir -Force

    $ExePath = Join-Path $ExtractDir "ppnet.exe"
    if (-not (Test-Path $ExePath)) {
        throw "压缩包中未找到 ppnet.exe"
    }

    Write-Host "[ppnet] 正在安装 Windows 常驻服务..."
    & $ExePath install
    if ($LASTEXITCODE -ne 0) {
        throw "ppnet install 执行失败 (exit $LASTEXITCODE)"
    }
} finally {
    Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
