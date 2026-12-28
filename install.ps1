# =====================================================================
# API Router - quick installer / updater for Windows (PowerShell)
#
#   irm https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.ps1 | iex
#
# Options:
#   -InstallDir <path>   install directory (default: .\api-router)
#   -Repo <owner/repo>   GitHub repo (default: Mohammad-amin-sabouhi/API-Router)
#   -Branch <name>       branch (default: main)
#   -Run                 start the server after installing
#
# After installing, run `api-router` in any terminal (CMD / PowerShell / Git Bash)
# to start the server and open the admin panel.
# =====================================================================
param(
  [string]$InstallDir = "",
  [string]$Repo = "Mohammad-amin-sabouhi/API-Router",
  [string]$Branch = "main",
  [switch]$Run
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Say([string]$msg) { Write-Host "  $msg" }
function Fail([string]$msg) { Write-Host ""; Write-Host "  [ERROR] $msg" -ForegroundColor Red; Write-Host ""; exit 1 }

function Get-File([string]$Url, [string]$OutFile) {
  $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
  if ($curl) {
    & $curl.Source -fsSL --retry 2 --connect-timeout 15 $Url -o $OutFile
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $Url" }
  } else {
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
  }
}
function Get-Text([string]$Url) {
  try {
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
      $out = & $curl.Source -fsSL --retry 2 --connect-timeout 15 $Url
      if ($LASTEXITCODE -ne 0) { return "" }
      return ($out -join "`n")
    }
    return (Invoke-WebRequest -Uri $Url -UseBasicParsing).Content
  } catch { return "" }
}

# ---------- requirements ----------
$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) { Fail "Node.js not found. Install Node.js 22.5+ from https://nodejs.org and run this again." }
& node -e "const [a,b]=process.versions.node.split('.').map(Number); process.exit(a>22||(a===22&&b>=5)?0:1)"
if ($LASTEXITCODE -ne 0) {
  $nv = (& node -v)
  Fail "Node.js $nv is too old - API Router needs Node.js 22.5 or newer."
}

if (-not $InstallDir) { $InstallDir = Join-Path (Get-Location) "api-router" }
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("api-router-" + [Guid]::NewGuid().ToString("N"))

try {
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null

  Say "Querying GitHub for $Repo ($Branch)..."
  $sha = ""
  $infoText = Get-Text "https://api.github.com/repos/$Repo/commits/$Branch"
  if ($infoText) {
    try {
      $info = $infoText | ConvertFrom-Json
      if ($info.sha) { $sha = [string]$info.sha }
    } catch { }
  }
  if ($sha) { Say ("Latest commit: " + $sha.Substring(0, 7)) } else { Say "GitHub API unavailable - downloading latest archive directly." }

  Say "Downloading source archive..."
  $zip = Join-Path $tmp "repo.zip"
  $downloaded = $false
  $urls = @()
  if ($sha) { $urls += "https://codeload.github.com/$Repo/zip/$sha" }
  $urls += "https://codeload.github.com/$Repo/zip/refs/heads/$Branch"
  $urls += "https://github.com/$Repo/archive/refs/heads/$Branch.zip"
  foreach ($u in $urls) {
    try { Get-File $u $zip; $downloaded = $true; break } catch { }
  }
  if (-not $downloaded) { Fail "Download failed. Check your internet connection or proxy." }

  $srcRoot = Join-Path $tmp "src"
  Expand-Archive -Path $zip -DestinationPath $srcRoot -Force
  $src = $null
  foreach ($d in (Get-ChildItem $srcRoot -Directory)) {
    $cand = Join-Path $d.FullName "node"
    if (Test-Path (Join-Path $cand "server.js")) { $src = $cand; break }
  }
  if (-not $src) { Fail "Archive does not contain the node/ server files." }

  $updating = Test-Path (Join-Path $InstallDir "server.js")
  Say ("{0} API Router in {1} ..." -f $(if ($updating) { "Updating" } else { "Installing" }), $InstallDir)
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  # the archive has no data/ folder, so existing data/ is preserved
  Copy-Item -Path (Join-Path $src "*") -Destination $InstallDir -Recurse -Force

  $ver = "unknown"
  try { $ver = [string]((Get-Content (Join-Path $InstallDir "package.json") -Raw | ConvertFrom-Json).version) } catch { }
  $meta = @{ version = $ver; commit = $sha; updatedAt = (Get-Date).ToUniversalTime().ToString("o") } | ConvertTo-Json
  [System.IO.File]::WriteAllText((Join-Path $InstallDir ".version.json"), $meta, (New-Object System.Text.UTF8Encoding($false)))

  # ---------- global `api-router` command ----------
  $binDir = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "api-router\bin" } else { Join-Path $env:USERPROFILE ".api-router\bin" }
  New-Item -ItemType Directory -Force -Path $binDir | Out-Null
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  $cmdBody = "@echo off`r`nchcp 65001 >nul`r`ncd /d `"$InstallDir`"`r`nnode server.js --open %*`r`n"
  [System.IO.File]::WriteAllText((Join-Path $binDir "api-router.cmd"), $cmdBody, $utf8NoBom)
  $shDir = $InstallDir -replace '\\', '/'
  $shBody = "#!/usr/bin/env bash`n# API Router launcher - starts the local server and opens the admin panel.`ncd `"$shDir`" && exec node server.js --open `"`$@`"`n"
  [System.IO.File]::WriteAllText((Join-Path $binDir "api-router"), $shBody, $utf8NoBom)

  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if (-not $userPath) { $userPath = "" }
  $parts = @($userPath -split ';' | Where-Object { $_ -and $_.Trim() })
  $hasBin = $false
  foreach ($p in $parts) { if ($p.TrimEnd('\') -ieq $binDir.TrimEnd('\')) { $hasBin = $true } }
  if (-not $hasBin) {
    [Environment]::SetEnvironmentVariable("Path", (($parts + $binDir) -join ';'), "User")
  }
  if (($env:Path -split ';') -notcontains $binDir) { $env:Path = "$binDir;$env:Path" }

  Say ""
  Say ("API Router v{0} {1} successfully." -f $ver, $(if ($updating) { "updated" } else { "installed" }))
  Say "Folder:   $InstallDir"
  Say "Command:  api-router   (starts the server and opens the panel)"
  Say "          open a new terminal first if the command is not recognized yet"
  Say "Run:      cd `"$InstallDir`"; node server.js"
  Say "Or:       double-click start-windows.bat (or start-windows-tunnel.bat for a Cloudflare tunnel)"
  Say "Panel:    http://localhost:8787/#Admin"
  Say "Updates:  checked automatically on every start (disable with --no-update)"
  Say ""

  if ($Run) {
    Set-Location $InstallDir
    & node server.js --open
  }
} finally {
  try { Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue } catch { }
}
