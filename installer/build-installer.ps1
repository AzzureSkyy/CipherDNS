<#
  Builds the CipherDNS installer: publishes the self-contained app, then compiles installer\CipherDNS.iss with Inno Setup 6.
  Output: bin\installer\CipherDNS-Setup-<version>.exe
  Needs the .NET 10 SDK and Inno Setup 6 (https://jrsoftware.org/isdl.php).
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$iscc = @(
	(Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source,
	"${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
	"$env:ProgramFiles\Inno Setup 6\ISCC.exe",
	"$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 was not found. Install it from https://jrsoftware.org/isdl.php and run this again.' }

Write-Host 'Publishing the app...'
dotnet publish "$root\CipherDNS.csproj" -p:PublishProfile=win-x64
if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed.' }
if (-not (Test-Path "$root\bin\publish\win-x64\engine\dnscrypt-proxy.exe")) { throw 'The publish output is missing engine\dnscrypt-proxy.exe.' }

Write-Host 'Building the installer...'
& $iscc "$PSScriptRoot\CipherDNS.iss"
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed.' }
Get-ChildItem "$root\bin\installer\*.exe" | ForEach-Object { Write-Host "Created $($_.FullName) ($([math]::Round($_.Length / 1MB, 1)) MB)" }
