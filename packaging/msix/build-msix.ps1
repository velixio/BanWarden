<#
.SYNOPSIS
  Builds the BanWarden MSIX package with MakeAppx (Windows SDK), and
  optionally signs it with SignTool.

.EXAMPLE
  # unsigned package for a Store submission (Partner Center signs it)
  .\packaging\msix\build-msix.ps1 -Version 1.0.0.0

.EXAMPLE
  # ARM64 package, signed with your own certificate for sideloading
  .\packaging\msix\build-msix.ps1 -Arch arm64 -Version 1.0.0.0 `
      -CertificatePath C:\keys\banwarden.pfx -CertificatePassword (Read-Host -AsSecureString)

.NOTES
  Run from any folder; paths default to the repository layout.
  The exe must be built first (see README.md, "Build").
#>
[CmdletBinding()]
param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",

    # four part version, the last part must be 0 for the Store
    [ValidatePattern('^\d+\.\d+\.\d+\.\d+$')]
    [string]$Version = "1.0.0.0",

    # the exe to package; default bin\banwarden.exe or bin\banwarden-arm64.exe
    [string]$Exe,

    # output .msix; default dist\BanWarden_<Version>_<Arch>.msix
    [string]$Out,

    # optional: .pfx to sign with. Its subject must equal Identity/@Publisher.
    [string]$CertificatePath,
    [SecureString]$CertificatePassword,
    [string]$TimestampUrl = "http://timestamp.digicert.com",

    # build even if the manifest still contains PLACEHOLDER values (local tests only)
    [switch]$AllowPlaceholders
)

$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$root = Resolve-Path (Join-Path $here "..\..")
$dist = Join-Path $root "dist"

if (-not $Exe) {
    $Exe = if ($Arch -eq "arm64") { Join-Path $root "bin\banwarden-arm64.exe" } else { Join-Path $root "bin\banwarden.exe" }
}
if (-not (Test-Path $Exe)) { throw "exe not found: $Exe (build it first)" }
if (-not $Out) { $Out = Join-Path $dist "BanWarden_${Version}_${Arch}.msix" }

function Find-SdkTool([string]$name) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kits = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    $hostArch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
    $found = Get-ChildItem -Path $kits -Filter $name -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.Directory.Name -eq $hostArch -and $_.Directory.Parent.Name -match '^\d+(\.\d+){1,3}$' } |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending |
        Select-Object -First 1
    if (-not $found) { throw "$name not found. Install the Windows SDK (it contains MakeAppx.exe and SignTool.exe)." }
    return $found.FullName
}

$makeappx = Find-SdkTool "makeappx.exe"
Write-Host "MakeAppx: $makeappx"

# stage the package content
$stage = Join-Path ([IO.Path]::GetTempPath()) ("banwarden-msix-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    Copy-Item (Join-Path $here "Assets") (Join-Path $stage "Assets") -Recurse
    Copy-Item $Exe (Join-Path $stage "banwarden.exe")
    Copy-Item (Join-Path $root "LICENSE-EvlWatcher") $stage -ErrorAction SilentlyContinue

    [xml]$manifest = Get-Content -Raw (Join-Path $here "AppxManifest.xml")
    $manifest.Package.Identity.Version = $Version
    $manifest.Package.Identity.ProcessorArchitecture = $Arch
    $manifestPath = Join-Path $stage "AppxManifest.xml"
    $manifest.Save($manifestPath)

    if ((Get-Content -Raw $manifestPath) -match "PLACEHOLDER") {
        if (-not $AllowPlaceholders) {
            throw "AppxManifest.xml still contains PLACEHOLDER values. Replace Identity Name, Publisher and PublisherDisplayName with the values from Partner Center, or pass -AllowPlaceholders for a local test build."
        }
        Write-Warning "building with PLACEHOLDER identity values: for local tests only"
    }

    New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
    & $makeappx pack /d $stage /p $Out /o
    if ($LASTEXITCODE -ne 0) { throw "MakeAppx failed with exit code $LASTEXITCODE" }
}
finally {
    Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
}

if ($CertificatePath) {
    $signtool = Find-SdkTool "signtool.exe"
    $signArgs = @("sign", "/fd", "SHA256", "/f", $CertificatePath)
    if ($CertificatePassword) {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($CertificatePassword))
        $signArgs += @("/p", $plain)
    }
    if ($TimestampUrl) { $signArgs += @("/tr", $TimestampUrl, "/td", "SHA256") }
    & $signtool @signArgs $Out
    if ($LASTEXITCODE -ne 0) { throw "SignTool failed with exit code $LASTEXITCODE" }
    Write-Host "Signed: $Out"
} else {
    Write-Host "Not signed. A Store submission is signed by Microsoft; for sideloading pass -CertificatePath."
}
Write-Host "Package: $Out"
