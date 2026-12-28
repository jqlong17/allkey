# One-line installer for allkey (Windows x86_64).
# Usage:
#   irm https://raw.githubusercontent.com/jqlong17/allkey/main/install.ps1 | iex
#
# Optional environment variables:
#   $env:ALLKEY_VERSION      Release version to install (e.g. v0.7.0 or 0.7.0; default: latest)
#   $env:ALLKEY_INSTALL_DIR  Target directory (default: $env:LOCALAPPDATA\allkey\bin)

& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'

  $repo = 'jqlong17/allkey'
  $asset = 'allkey-windows-x86_64'
  $archive = "$asset.zip"

  # Ensure TLS 1.2 on Windows PowerShell 5.1.
  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  } catch {
  }

  $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
  if ($arch -notin @('AMD64', 'x86_64')) {
    throw "allkey install error: unsupported Windows architecture '$arch' (only x86_64/AMD64 prebuilt binary is published)."
  }

  $version = if ($env:ALLKEY_VERSION) { $env:ALLKEY_VERSION.Trim() } else { 'latest' }
  $versionPattern = '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?'
  if ($version -eq 'latest') {
    $baseUrl = "https://github.com/$repo/releases/latest/download"
  } else {
    $version = $version -creplace '^v', ''
    if ($version -notmatch "^$versionPattern$") {
      throw "allkey install error: invalid ALLKEY_VERSION '$version' (expected e.g. v0.7.0 or latest)."
    }
    $baseUrl = "https://github.com/$repo/releases/download/v$version"
  }

  $installDir = if ($env:ALLKEY_INSTALL_DIR) { $env:ALLKEY_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'allkey\bin' }
  if ([string]::IsNullOrWhiteSpace($installDir)) {
    throw 'allkey install error: ALLKEY_INSTALL_DIR cannot be empty.'
  }

  $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("allkey-install-" + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
  $staged = $null

  try {
    $archivePath = Join-Path $tmpDir $archive
    $sumsPath = Join-Path $tmpDir 'SHA256SUMS.txt'

    Write-Host "Downloading $archive..."
    Invoke-WebRequest -Uri "$baseUrl/$archive" -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -UseBasicParsing

    $expected = $null
    foreach ($line in Get-Content -Path $sumsPath) {
      if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
        $hash = $Matches[1].ToLowerInvariant()
        $file = $Matches[2].Trim()
        if ($file -eq $archive) {
          $expected = $hash
          break
        }
      }
    }
    if (-not $expected) {
      throw "allkey install error: missing or invalid SHA-256 entry for $archive in SHA256SUMS.txt."
    }

    $sha256 = [Security.Cryptography.SHA256]::Create()
    $stream = $null
    try {
      $stream = [IO.File]::OpenRead($archivePath)
      $actual = [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
    } finally {
      if ($stream) { $stream.Dispose() }
      $sha256.Dispose()
    }
    if ($expected -ne $actual) {
      throw "allkey install error: SHA-256 mismatch for $archive (expected $expected, got $actual)."
    }

    $installDir = (New-Item -ItemType Directory -Path $installDir -Force).FullName
    $dest = Join-Path $installDir 'allkey.exe'
    if (Test-Path -LiteralPath $dest) {
      $target = Get-Item -LiteralPath $dest -Force
      if ($target.PSIsContainer -or ($target.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "allkey install error: refusing directory or reparse point '$dest'."
      }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($archivePath)
    try {
      $entry = $zip.GetEntry("$asset.exe")
      if ($null -eq $entry) {
        throw "allkey install error: expected binary '$asset.exe' not found in archive."
      }
      $staged = Join-Path $installDir ('.allkey.tmp.' + [Guid]::NewGuid().ToString('N') + '.exe')
      [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $staged)
    } finally {
      $zip.Dispose()
    }
    $item = Get-Item -LiteralPath $staged -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
      throw "allkey install error: refusing symlink/reparse point '$asset.exe'."
    }

    $ver = & $staged --version
    if ($LASTEXITCODE -ne 0 -or $ver -isnot [string] -or $ver -cnotmatch "^allkey $versionPattern$") {
      throw 'allkey install error: candidate failed --version or returned invalid output.'
    }
    if ($version -ne 'latest' -and $ver -cne "allkey $version") {
      throw "allkey install error: expected allkey $version, got $ver."
    }

    if ([IO.File]::Exists($dest)) {
      [IO.File]::Replace($staged, $dest, [NullString]::Value)
    } else {
      [IO.File]::Move($staged, $dest)
    }
    $staged = $null
    Write-Host "Installed $dest ($ver)"

    $pathParts = ($env:PATH -split ';') | ForEach-Object { $_.TrimEnd('\') }
    $normDir = $installDir.TrimEnd('\')
    if ($installDir.Contains(';')) {
      Write-Host "Cannot add a directory containing ';' to PATH."
    } elseif ($pathParts -notcontains $normDir) {
      Write-Host ''
      Write-Host "Note: $installDir is not in your PATH. To add it for your user account, run:"
      $quotedDir = $installDir.Replace("'", "''")
      Write-Host "  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path','User') + ';$quotedDir', 'User')"
    }
  } finally {
    if ($staged -and (Test-Path -LiteralPath $staged)) {
      Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -Path $tmpDir) {
      Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}
