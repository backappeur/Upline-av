# Installation et désinstallation (V1.0)

## Prérequis

- Windows 10 x64 (1809+), Windows 11 x64 ou Windows Server 2016+ x64.
- Droits administrateur pour l'installation.
- Pour compiler : SDK .NET 10 (10.0.100+). Les paquets publiés sont autonomes (runtime .NET inclus).

## 1. Compiler et publier

```powershell
git clone https://github.com/backappeur/upline-av.git
cd upline-av
dotnet test --solution Upline.Security.sln -c Release
pwsh ./infrastructure/Build/publish.ps1 -Configuration Release -Output ./artifacts
```

Résultat : `artifacts/Agent` (service) et `artifacts/Desktop` (interface), Windows x64, autonomes.

## 2. Installer le service (PowerShell administrateur)

```powershell
./installer/Service/install-service.ps1 -SourceDir ./artifacts/Agent
Get-Service UplineSecurityAgent          # Status : Running
```

Le script copie l'agent dans `C:\Program Files\UPLINE DIGITAL\UPLINE SECURITY\Agent`, crée la source d'événements
« UPLINE SECURITY », enregistre le service (LocalSystem, démarrage automatique différé, redémarrage en cas d'échec) puis le démarre.
Au premier démarrage, le service crée `C:\ProgramData\UPLINE DIGITAL\UPLINE SECURITY` et la base SQLite.

## 3. Installer l'interface

```powershell
./installer/Desktop/install-desktop.ps1 -SourceDir ./artifacts/Desktop
```

Un raccourci « UPLINE SECURITY » est ajouté au menu Démarrer. L'interface se lance sans élévation ;
lancez-la « en tant qu'administrateur » uniquement pour les actions sensibles (versions ultérieures).

## 4. Vérifier

- Interface : la pastille « Service connecté » est verte, le tableau de bord affiche l'état réel.
- Journaux : `C:\ProgramData\UPLINE DIGITAL\UPLINE SECURITY\Logs\agent-AAAAMMJJ.log`.
- Observateur d'événements → Journaux Windows → Application, source « UPLINE SECURITY » (avertissements et erreurs).
- Redémarrage : `Restart-Service UplineSecurityAgent`.

## 5. Désinstaller

```powershell
./installer/Desktop/uninstall-desktop.ps1
./installer/Service/uninstall-service.ps1                 # conserve les données
./installer/Service/uninstall-service.ps1 -RemoveData     # supprime aussi base, journaux et quarantaine
```

## Mode développement (sans installation)

```powershell
dotnet run --project src/Agent/Upline.Security.Agent.Service          # agent en console
$env:UPLINE_ALLOW_CONSOLE_AGENT = "1"
dotnet run --project src/Desktop/Upline.Security.Desktop
```

`UPLINE_ALLOW_CONSOLE_AGENT=1` désactive la vérification « serveur en session 0 » : **à n'utiliser qu'en développement**.
Pour isoler les données de développement : `$env:Upline__Agent__DataRoot = "C:\Temp\upline-dev"`.

## Validation automatique

Le workflow `.github/workflows/ci.yml` exécute sur un runner Windows : compilation, 7 projets de tests,
publication, installation réelle du service, vérification de la base et des ACL, captures de l'interface connectée
au service, redémarrage, désinstallation complète.
