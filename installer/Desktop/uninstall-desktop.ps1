#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Désinstalle l'interface UPLINE SECURITY (fichiers et raccourci). Le service n'est pas modifié.
#>
[CmdletBinding()]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'UPLINE DIGITAL\UPLINE SECURITY\Desktop')
)

$ErrorActionPreference = 'Stop'
Get-Process -Name 'Upline.Security.Desktop' -ErrorAction SilentlyContinue | Stop-Process -Force
$shortcutPath = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\UPLINE SECURITY.lnk'
if (Test-Path $shortcutPath) { Remove-Item $shortcutPath -Force }
if (Test-Path $InstallDir) { Remove-Item -Path $InstallDir -Recurse -Force }
Write-Host "Interface désinstallée." -ForegroundColor Green
