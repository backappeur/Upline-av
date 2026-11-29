#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Désinstalle le service UPLINE SECURITY Agent.
.DESCRIPTION
    Arrête et supprime le service, puis supprime les fichiers de Program Files.
    Les données de ProgramData (base, journaux, quarantaine) sont CONSERVÉES par défaut :
    utilisez -RemoveData pour les supprimer définitivement (la quarantaine est alors perdue).
.EXAMPLE
    .\uninstall-service.ps1
    .\uninstall-service.ps1 -RemoveData
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'UPLINE DIGITAL\UPLINE SECURITY\Agent'),
    [switch] $RemoveData,
    [switch] $RemoveEventSource
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'UplineSecurityAgent'
$DataRoot = Join-Path $env:ProgramData 'UPLINE DIGITAL\UPLINE SECURITY'

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') {
        Write-Host "Arrêt du service"
        Stop-Service -Name $ServiceName -Force
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    }
    & sc.exe delete $ServiceName | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "sc.exe delete a échoué ($LASTEXITCODE)." }
} else {
    Write-Host "Service $ServiceName absent."
}

if (Test-Path $InstallDir) {
    if ($PSCmdlet.ShouldProcess($InstallDir, 'Supprimer les fichiers du programme')) {
        Remove-Item -Path $InstallDir -Recurse -Force
    }
}

if ($RemoveData -and (Test-Path $DataRoot)) {
    if ($PSCmdlet.ShouldProcess($DataRoot, 'Supprimer définitivement les données (base, journaux, quarantaine)')) {
        Remove-Item -Path $DataRoot -Recurse -Force
    }
} elseif (Test-Path $DataRoot) {
    Write-Host "Données conservées dans $DataRoot (utilisez -RemoveData pour les supprimer)."
}

if ($RemoveEventSource -and [System.Diagnostics.EventLog]::SourceExists('UPLINE SECURITY')) {
    [System.Diagnostics.EventLog]::DeleteEventSource('UPLINE SECURITY')
}

Write-Host "Désinstallation terminée." -ForegroundColor Green
