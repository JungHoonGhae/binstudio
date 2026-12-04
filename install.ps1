# Install BinStudio (binstudio.exe and binstudio-app.exe) from the prebuilt GitHub release.
#
#   irm https://raw.githubusercontent.com/JungHoonGhae/binstudio/main/install.ps1 | iex
#
# The script downloads the Windows x86_64 archive, checks it against the release's
# SHA256SUMS.txt, and copies both programs into %LOCALAPPDATA%\Programs\BinStudio. It never
# asks for administrator rights.
#
# Environment variables (set them first, for example $env:BINSTUDIO_VERSION = 'v0.1.0'):
#   BINSTUDIO_VERSION      release to install, such as v0.1.0 (default: the latest release)
#   BINSTUDIO_INSTALL_DIR  folder for the programs (default: %LOCALAPPDATA%\Programs\BinStudio)
#
# Everything runs inside Install-BinStudio, which is called on the last line, so a partial
# download cannot run part of the script. Errors are thrown rather than exiting, so a failed
# install never closes the PowerShell window it was pasted into.

function Install-BinStudio {
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    function Get-ReleaseFile([string] $Url, [string] $Path) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path
        } catch {
            throw "Could not download ${Url}: $($_.Exception.Message)"
        }
    }

    $repo = 'JungHoonGhae/binstudio'
    $buildFromSource = "Build BinStudio from source instead: https://github.com/$repo#getting-started"

    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        throw "This script installs BinStudio on Windows. On macOS or Linux, run: curl -fsSL https://raw.githubusercontent.com/$repo/main/install.sh | sh"
    }
    $arch = $env:PROCESSOR_ARCHITEW6432
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    switch ($arch) {
        'AMD64' { $target = 'x86_64-pc-windows-msvc'; $platform = 'Windows on x86_64' }
        'ARM64' { $target = 'aarch64-pc-windows-msvc'; $platform = 'Windows on ARM64' }
        default { throw "BinStudio has no prebuilt binaries for Windows on $arch. $buildFromSource" }
    }
    if (-not (Get-Command Get-FileHash -ErrorAction SilentlyContinue)) {
        throw 'This script needs Get-FileHash (PowerShell 4 or newer) to verify the download.'
    }

    $version = $env:BINSTUDIO_VERSION
    if (-not $version -or $version -eq 'latest') {
        $baseUrl = "https://github.com/$repo/releases/latest/download"
        $release = 'the latest BinStudio release'
    } else {
        $version = 'v' + $version.TrimStart('v')
        $baseUrl = "https://github.com/$repo/releases/download/$version"
        $release = "BinStudio $version"
    }

    $installDir = $env:BINSTUDIO_INSTALL_DIR
    if (-not $installDir) {
        if (-not $env:LOCALAPPDATA) {
            throw 'LOCALAPPDATA is not set. Set BINSTUDIO_INSTALL_DIR to the folder to install into.'
        }
        $installDir = Join-Path $env:LOCALAPPDATA 'Programs\BinStudio'
    }

    if ($PSVersionTable.PSEdition -ne 'Core') {
        # Windows PowerShell 5.1 may default to TLS 1.0, which GitHub refuses.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    Write-Host "Installing $release for $platform into $installDir."
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('binstudio-install-' + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $sumsPath = Join-Path $tmp 'SHA256SUMS.txt'
        Get-ReleaseFile "$baseUrl/SHA256SUMS.txt" $sumsPath
        $archive = "binstudio-$target.zip"
        $expected = $null
        foreach ($line in Get-Content -LiteralPath $sumsPath) {
            $fields = $line.Trim() -split '\s+', 2
            if ($fields.Count -eq 2 -and $fields[1].TrimStart('*') -eq $archive) {
                $expected = $fields[0].ToLowerInvariant()
                break
            }
        }
        if (-not $expected) {
            throw "There are no prebuilt binaries of $release for $platform ($target). $buildFromSource"
        }

        Write-Host "Downloading $archive..."
        $zipPath = Join-Path $tmp $archive
        Get-ReleaseFile "$baseUrl/$archive" $zipPath
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zipPath).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Checksum mismatch for ${archive}: SHA256SUMS.txt lists $expected, but the download is $actual. Nothing was installed."
        }
        Write-Host "Verified $archive against SHA256SUMS.txt."

        Expand-Archive -LiteralPath $zipPath -DestinationPath $tmp -Force
        $unpacked = Join-Path $tmp "binstudio-$target"
        New-Item -ItemType Directory -Force -Path $installDir | Out-Null
        $installDir = (Resolve-Path -LiteralPath $installDir).ProviderPath
        foreach ($exe in 'binstudio.exe', 'binstudio-app.exe') {
            $destination = Join-Path $installDir $exe
            try {
                Copy-Item -LiteralPath (Join-Path $unpacked $exe) -Destination $destination -Force
            } catch {
                throw "Could not write ${destination}: $($_.Exception.Message) Close any running BinStudio program and run the installer again."
            }
        }

        $binstudio = Join-Path $installDir 'binstudio.exe'
        $installedVersion = & $binstudio --version
        if ($LASTEXITCODE -ne 0) {
            throw "The installed $binstudio did not run (exit code $LASTEXITCODE)."
        }
        Write-Host "Installed binstudio.exe and binstudio-app.exe into $installDir."
        Write-Host $installedVersion
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    $pathDirs = @($env:Path -split ';' | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') })
    if ($pathDirs -notcontains $installDir.TrimEnd('\')) {
        $quoted = $installDir -replace "'", "''"
        Write-Host ''
        Write-Host "$installDir is not on your PATH. Run this once to add it for your user account, then open a new terminal:"
        Write-Host "    [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';$quoted', 'User')"
    }
    Write-Host ''
    Write-Host 'Next steps:'
    Write-Host ('    {0,-50}  # {1}' -f 'binstudio install-skill --agent all', 'add the BinStudio skill to Claude Code, Codex, and Cursor')
    Write-Host ('    {0,-50}  # {1}' -f "binstudio inspect $env:SystemRoot\System32\cmd.exe", 'any Mach-O, ELF, or PE file')
}

Install-BinStudio
