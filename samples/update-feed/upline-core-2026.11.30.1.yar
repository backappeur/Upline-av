// upline-rules-version: 2026.11.30.1
// Règles YARA intégrées à UPLINE SECURITY. Métadonnées reconnues :
//   threat_name, category (ThreatCategory), severity (ThreatSeverity),
//   verdict ("detected" = détection confirmée, sinon simple indicateur), confidence (0-100).
// Ce fichier est signé : toute modification invalide la signature et il est alors refusé.

rule UPL_Test_EICAR
{
    meta:
        threat_name = "EICAR-Test-File"
        category = "TestFile"
        severity = "Low"
        verdict = "detected"
        confidence = 100
        description = "Fichier de test antivirus EICAR (inoffensif)."
    strings:
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar at 0 and filesize <= 128
}

rule UPL_Susp_PowerShell_EncodedDownloadCradle
{
    meta:
        threat_name = "Suspicious.PowerShell.DownloadCradle"
        category = "Trojan"
        severity = "Medium"
        verdict = "suspicious"
        confidence = 55
        description = "Script PowerShell qui télécharge puis exécute du code en mémoire. Indicateur, pas une preuve."
    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadData" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $ex1 = "Invoke-Expression" ascii wide nocase
        $ex2 = /\bIEX\s*[\(\$]/ ascii wide nocase
        $ex3 = "FromBase64String" ascii wide nocase
    condition:
        filesize < 2MB and any of ($dl*) and 2 of ($ex*)
}

rule UPL_Susp_Ransomware_ShadowCopyDeletion
{
    meta:
        threat_name = "Suspicious.Ransomware.ShadowCopyDeletion"
        category = "Ransomware"
        severity = "High"
        verdict = "suspicious"
        confidence = 60
        description = "Commandes de suppression des clichés instantanés et de désactivation de la récupération, typiques des rançongiciels. Indicateur, pas une preuve."
    strings:
        $a = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase
        $b = /wmic(\.exe)?\s+shadowcopy\s+delete/ ascii wide nocase
        $c = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ ascii wide nocase
        $d = /wbadmin(\.exe)?\s+delete\s+catalog/ ascii wide nocase
    condition:
        2 of them
}

rule UPL_Susp_Script_AmsiBypassStrings
{
    meta:
        threat_name = "Suspicious.Script.AmsiBypass"
        category = "Trojan"
        severity = "Medium"
        verdict = "suspicious"
        confidence = 50
        description = "Chaînes caractéristiques d'une tentative de désactivation d'AMSI dans un script. Indicateur, pas une preuve."
    strings:
        $a = "AmsiUtils" ascii wide nocase
        $b = "amsiInitFailed" ascii wide nocase
        $c = "AmsiScanBuffer" ascii wide nocase
    condition:
        filesize < 2MB and 2 of them
}
