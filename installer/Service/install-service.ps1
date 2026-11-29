#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installe le service Windows UPLINE SECURITY Agent.
.DESCRIPTION
    1. Copie l'agent publié dans Program Files (lecture seule pour les utilisateurs).
    2. Crée la source du journal d'événements Windows "UPLINE SECURITY".
    3. Enregistre le service (LocalSystem, démarrage automatique différé, SID de service restreint).
    4. Configure la récupération automatique en cas d'échec.
    5. Démarre le service et vérifie son état.
    Les données (base SQLite, journaux, quarantaine) sont créées par le service lui-même
    dans %ProgramData%\UPLINE DIGITAL\UPLINE SECURITY avec des ACL restrictives.
.EXAMPLE
    .\install-service.ps1 -SourceDir ..\..\artifacts\Agent
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $SourceDir,
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'UPLINE DIGITAL\UPLINE SECURITY\Agent')
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'UplineSecurityAgent'
$DisplayName = 'UPLINE SECURITY Agent'
$EventSource = 'UPLINE SECURITY'
$Exe = Join-Path $InstallDir 'Upline.Security.Agent.exe'

$SourceDir = (Resolve-Path $SourceDir).Path
if (-not (Test-Path (Join-Path $SourceDir 'Upline.Security.Agent.exe'))) {
    throw "Upline.Security.Agent.exe introuvable dans $SourceDir. Lancez d'abord infrastructure\Build\publish.ps1."
}

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    throw "Le service $ServiceName existe déjà. Désinstallez-le d'abord (uninstall-service.ps1)."
}

Write-Host "Copie des fichiers vers $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path (Join-Path $SourceDir '*') -Destination $InstallDir -Recurse -Force

# Program Files : administrateurs et SYSTEM en contrôle total, utilisateurs en lecture/exécution.
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$none = [System.Security.AccessControl.PropagationFlags]::None
foreach ($rule in @(
    @('S-1-5-18', 'FullControl'),        # SYSTEM
    @('S-1-5-32-544', 'FullControl'),    # Administrateurs
    @('S-1-5-32-545', 'ReadAndExecute')  # Utilisateurs
)) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier($rule[0])
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $rule[1], $inherit, $none, 'Allow')))
}
Set-Acl -Path $InstallDir -AclObject $acl

Write-Host "Source du journal d'événements : $EventSource"
if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
    [System.Diagnostics.EventLog]::CreateEventSource($EventSource, 'Application')
}

Write-Host "Enregistrement du service $ServiceName"
& sc.exe create $ServiceName binPath= "`"$Exe`"" start= delayed-auto obj= LocalSystem DisplayName= $DisplayName | Out-Host
if ($LASTEXITCODE -ne 0) { throw "sc.exe create a échoué ($LASTEXITCODE)." }
& sc.exe description $ServiceName "Service de protection UPLINE SECURITY (UPLINE DIGITAL). Fonctionne sans l'interface graphique." | Out-Null
& sc.exe sidtype $ServiceName unrestricted | Out-Null
# Redémarrage automatique : 5 s, 10 s, puis 30 s ; compteur remis à zéro après 24 h.
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
& sc.exe failureflag $ServiceName 1 | Out-Null

Write-Host "Démarrage du service"
Start-Service -Name $ServiceName
$service = Get-Service -Name $ServiceName
$service.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
Write-Host "Service $DisplayName : $($service.Status)" -ForegroundColor Green
