# Protection anti-ransomware

## Fonctionnement

1. **Dossiers protégés** — une session ETW temps réel (`UplineSecurity-RansomwareShield-<pipe>`) écoute le fournisseur noyau
   `Microsoft-Windows-Kernel-File` (`{edd08927-9cc4-4e65-b970-c2560fb5c289}`, mots-clés CREATE, WRITE, DELETE_PATH,
   RENAME_SETLINK_PATH, CREATE_NEW_FILE). Chaque opération porte l'identifiant du processus émetteur, ce qu'aucune API de
   surveillance de dossier ne fournit. Seuls les événements situés dans les dossiers protégés sont traités ; les données
   d'UPLINE SECURITY ne peuvent pas être protégées (ni surveillées). Deux **fichiers leurres** masqués sont déposés à la
   racine de chaque dossier protégé.
2. **Détection des chiffrements massifs** — pour chaque processus, sur une fenêtre glissante de 60 secondes :

   | Indicateur | Poids | Exemple |
   |---|---|---|
   | Contenu chiffré | 3 | `facture.pdf` dont l'en-tête `%PDF` a disparu (entropie ≥ 7), texte devenu binaire, extension inconnue à ≥ 7,9 bits/octet |
   | Extension remplacée | 2 | `rapport.docx` → `rapport.docx.locked` (les fichiers temporaires des suites bureautiques sont ignorés) |
   | Document supprimé | 1 | copie chiffrée puis suppression de l'original |
   | Note de rançon | 4 | `COMMENT_DECHIFFRER.txt`, `HOW_TO_RECOVER.html` (3 au maximum) |
   | Leurre altéré | immédiat | toute modification, tout renommage ou suppression d'un leurre |

   | Sensibilité | Fichiers distincts | Score |
   |---|---|---|
   | Tolérante | 15 | 40 |
   | Équilibrée (défaut) | 8 | 20 |
   | Stricte | 4 | 10 |

   Un indicateur fort (contenu chiffré ou extension remplacée) est toujours exigé : vider un dossier ou enregistrer des
   documents ne déclenche jamais de blocage.
3. **Blocage** — le processus est gelé (`NtSuspendProcess`) puis arrêté avec ses descendants. Son exécutable est mis en
   quarantaine chiffrée, sauf s'il s'agit d'un interpréteur (PowerShell, cmd, wscript…) ou d'un binaire de Windows, qui
   sont seulement arrêtés. Les processus critiques (System, csrss, lsass, svchost, explorer…) ne sont jamais arrêtés :
   l'incident est signalé en alerte. Le mode « alerte seule » et la liste d'applications de confiance (chemins `.exe`)
   permettent d'adapter la réponse.

Chaque incident crée une menace (`ThreatEvents`, source `Ransomware`), un événement de sécurité détaillé
(`SecurityEvents`), une entrée du journal d'activité et la notification `RansomwareBlocked`.

## Limites (honnêtes)

- La surveillance est comportementale : les premiers fichiers touchés avant le seuil peuvent être chiffrés. Conservez des
  sauvegardes hors ligne. Le blocage préventif de toute écriture nécessitera un minifiltre noyau signé.
- Les écritures différées par le gestionnaire de cache ou les fichiers mappés en mémoire sont attribuées au processus
  System et ne sont pas corrélées.
- Hors Windows (développement, CI Linux), le module se déclare `Unavailable`.

## Tester sans risque

`samples/ransomware-simulator/simulate-ransomware.ps1` chiffre (AES-256, clé jetée) puis renomme les fichiers d'un dossier
de **test** et y dépose une note de rançon. Il refuse d'agir si le dossier ne contient pas le fichier témoin
`UPLINE-SIMULATION.txt`.

```powershell
New-Item -ItemType Directory C:\Temp\test-rw
'test' | Set-Content C:\Temp\test-rw\UPLINE-SIMULATION.txt
# copiez quelques documents factices dans C:\Temp\test-rw, ajoutez ce dossier aux dossiers protégés, puis :
powershell -ExecutionPolicy Bypass -File samples\ransomware-simulator\simulate-ransomware.ps1 -Target C:\Temp\test-rw
```

Le test `RansomwareEndToEndTests.Real_mass_encryption_is_stopped_by_kernel_monitoring_on_windows` et l'étape de captures
de la CI exécutent exactement ce scénario.
