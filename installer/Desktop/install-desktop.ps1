#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installe l'interface UPLINE SECURITY et crée un raccourci dans le menu Démarrer (tous les utilisateurs).
.EXAMPLE
    .\install-desktop.ps1 -SourceDir ..\..\artifacts\Desktop
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $SourceDir,
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'UPLINE DIGITAL\UPLINE SECURITY\Desktop')
)

$ErrorActionPreference = 'Stop'
$SourceDir = (Resolve-Path $SourceDir).Path
if (-not (Test-Path (Join-Path $SourceDir 'Upline.Security.Desktop.exe'))) {
    throw "Upline.Security.Desktop.exe introuvable dans $SourceDir."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path (Join-Path $SourceDir '*') -Destination $InstallDir -Recurse -Force

$shortcutPath = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\UPLINE SECURITY.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = Join-Path $InstallDir 'Upline.Security.Desktop.exe'
$shortcut.WorkingDirectory = $InstallDir
$shortcut.Description = 'UPLINE SECURITY'
$shortcut.Save()

Write-Host "Interface installée dans $InstallDir ; raccourci : $shortcutPath" -ForegroundColor Green
