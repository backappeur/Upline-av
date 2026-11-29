<#
.SYNOPSIS
    Compile et publie l'agent (service Windows) et l'interface WPF pour Windows x64.
.EXAMPLE
    pwsh ./infrastructure/Build/publish.ps1 -Configuration Release -Output ./artifacts
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Release',
    [string] $Output = (Join-Path $PSScriptRoot '..\..\artifacts')
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$Output = [System.IO.Path]::GetFullPath($Output)

$common = @('-c', $Configuration, '-r', 'win-x64', '--self-contained', 'true', '-p:PublishSingleFile=false', '-p:DebugType=embedded')

Write-Host "Publication de l'agent..." -ForegroundColor Cyan
dotnet publish (Join-Path $root 'src\Agent\Upline.Security.Agent.Service\Upline.Security.Agent.Service.csproj') @common -o (Join-Path $Output 'Agent')
if ($LASTEXITCODE -ne 0) { throw "Échec de la publication de l'agent." }

Write-Host "Publication de l'interface..." -ForegroundColor Cyan
dotnet publish (Join-Path $root 'src\Desktop\Upline.Security.Desktop\Upline.Security.Desktop.csproj') @common -o (Join-Path $Output 'Desktop')
if ($LASTEXITCODE -ne 0) { throw "Échec de la publication de l'interface." }

Write-Host "Artefacts disponibles dans $Output" -ForegroundColor Green
