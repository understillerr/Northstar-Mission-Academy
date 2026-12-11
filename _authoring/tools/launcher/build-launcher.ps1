# Builds "Northstar Mission Academy.exe" from NorthstarLauncher.cs with the C# compiler that ships with Windows
# (.NET Framework 4, no download). Usage, from any folder:
#   powershell -ExecutionPolicy Bypass -File _authoring\tools\launcher\build-launcher.ps1 [-Out <path>]
# Default output is the course folder's "Northstar Mission Academy.exe". Run build.py afterwards (the exe is hashed).
param([string]$Out)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$course = Resolve-Path (Join-Path $here '..\..\..')
if (-not $Out) { $Out = Join-Path $course 'Northstar Mission Academy.exe' }
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
$icon = Join-Path $course '_authoring\brand\northstar-exe.ico'
& $csc -nologo -optimize+ -target:winexe "-out:$Out" "-win32icon:$icon" `
  -r:System.Windows.Forms.dll -r:System.Management.dll -r:System.Web.Extensions.dll -r:System.Core.dll `
  (Join-Path $here 'NorthstarLauncher.cs')
if ($LASTEXITCODE -ne 0) { throw "csc failed ($LASTEXITCODE)" }
Write-Output "Built $Out"
