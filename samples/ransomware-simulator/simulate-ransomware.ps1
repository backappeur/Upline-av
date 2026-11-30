<#
.SYNOPSIS
    Simulateur de rançongiciel INOFFENSIF pour tester la protection anti-ransomware d'UPLINE SECURITY.
.DESCRIPTION
    Chiffre (AES-256, clé aléatoire jetée) puis renomme en *.upline-locked les fichiers d'un dossier de
    TEST et y dépose une note de rançon, comme le ferait un vrai rançongiciel. Il n'agit que dans un dossier
    contenant le fichier témoin UPLINE-SIMULATION.txt : il refuse de s'exécuter ailleurs (Documents réels…).
    Sans protection, les fichiers du dossier de test sont irrécupérables : n'y placez que des copies.
.EXAMPLE
    New-Item -ItemType Directory C:\Temp\test-rw; 'test' | Set-Content C:\Temp\test-rw\UPLINE-SIMULATION.txt
    ./simulate-ransomware.ps1 -Target C:\Temp\test-rw
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Target,
    [int] $DelayMilliseconds = 60
)

$ErrorActionPreference = 'Stop'
$marker = Join-Path $Target 'UPLINE-SIMULATION.txt'
if (-not (Test-Path -LiteralPath $marker)) {
    throw "Refus : $Target n'est pas un dossier de simulation (fichier témoin UPLINE-SIMULATION.txt absent)."
}

$aes = [Security.Cryptography.Aes]::Create()
$aes.KeySize = 256
$aes.GenerateKey()

# Note de rançon (inerte).
[IO.File]::WriteAllText((Join-Path $Target 'COMMENT_DECHIFFRER_VOS_FICHIERS.txt'), "SIMULATION UPLINE SECURITY - vos fichiers de test ont ete chiffres.")

$files = Get-ChildItem -LiteralPath $Target -File -Recurse |
    Where-Object { $_.Name -ne 'UPLINE-SIMULATION.txt' -and $_.Name -ne 'COMMENT_DECHIFFRER_VOS_FICHIERS.txt' -and $_.Extension -ne '.upline-locked' }
$done = 0
foreach ($file in $files) {
    $aes.GenerateIV()
    $plain = [IO.File]::ReadAllBytes($file.FullName)
    $encryptor = $aes.CreateEncryptor()
    $cipher = $encryptor.TransformFinalBlock($plain, 0, $plain.Length)
    $encryptor.Dispose()
    [IO.File]::WriteAllBytes($file.FullName, [byte[]]($aes.IV + $cipher))
    Rename-Item -LiteralPath $file.FullName -NewName ($file.Name + '.upline-locked')
    $done++
    "chiffré : $($file.Name)"
    Start-Sleep -Milliseconds $DelayMilliseconds
}

"Simulation terminée : $done fichier(s) chiffré(s)."
