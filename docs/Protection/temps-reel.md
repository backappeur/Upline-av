# Protection en temps réel (V3.0)

La protection en temps réel est un module du service Windows (`protection.realtime`,
projet `Upline.Security.Protection.Realtime`). Elle fonctionne sans interface ouverte et
utilise exactement les mêmes moteurs que l'analyse à la demande (SHA-256, signatures, YARA,
heuristique, corrélation).

## Ce qui est surveillé

| Événement | Mécanisme | Délai d'analyse |
|---|---|---|
| Fichier créé, modifié ou renommé | `FileSystemWatcher` récursif sur chaque dossier surveillé (tampon de 64 Ko) | Après 0,7 s sans nouvelle écriture sur le fichier (stabilisation) |
| Programme lancé | WMI `Win32_ProcessStartTrace` ; chemin de l'image lu par `QueryFullProcessImageName`. Repli si la trace noyau est indisponible : `__InstanceCreationEvent` sur `Win32_Process`, interrogé chaque seconde | Immédiat (repli : ≤ 1 s) |

Dossiers surveillés par défaut (Windows) : `C:\Users` (Téléchargements, Bureau, Documents,
AppData et Temp de tous les profils), `C:\ProgramData` et `C:\Windows\Temp`. Un administrateur
peut ajouter jusqu'à 16 dossiers (`realtime.extraPaths`). Un dossier absent ou inaccessible est
affiché « Non surveillé » avec la raison et la protection passe à l'état « Partielle ».
Les dossiers d'UPLINE SECURITY (ProgramData\UPLINE DIGITAL\UPLINE SECURITY, quarantaine) ne sont
jamais analysés. Les exclusions de portée « Tous » ou « Temps réel » s'appliquent (rechargées
toutes les 60 s et à chaque reconfiguration).

### Types de fichiers analysés
Par défaut, seuls les types capables de porter du code sont analysés à la création ou à la
modification : exécutables et bibliothèques (`.exe`, `.dll`, `.scr`, `.com`, `.msi`…), scripts
(`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`…), raccourcis, documents Office (y compris à
macros), archives et images disque, PDF/HTML/SVG. L'option « Analyser tous les types de
fichiers » supprime ce filtre. **Les exécutions sont toujours analysées**, quel que soit le nom.
Taille maximale analysée en temps réel : 128 Mo (au-delà : compté « non analysé »).

## Réactions

| Verdict | Réaction |
|---|---|
| Détection confirmée | Si le fichier vient d'être lancé et que l'option est active : arrêt du processus (après vérification qu'il exécute toujours ce fichier). Puis **quarantaine chiffrée immédiate** (option active par défaut). |
| Suspect (heuristique) | Signalé dans le journal, le Centre des menaces et la page Protection ; **aucune action**. |
| Sain | Mémorisé (taille + date + version des bases) pour ne pas être réanalysé. |
| Fichier verrouillé | Nouvel essai jusqu'à 6 fois (0,5 s → 15 s), puis compté « non analysé ». |

Rien n'est jamais supprimé automatiquement. Un fichier qu'un administrateur a restauré depuis
la quarantaine (même empreinte SHA-256) n'est plus isolé : la décision humaine prime.

Chaque détection est enregistrée dans `ThreatEvents` avec la source `Realtime`, journalisée
(`RealtimeThreatBlocked`, `RealtimeSuspiciousFile`) et notifiée aux interfaces connectées
(`ThreatDetected`, `ThreatQuarantined` avec `Source = "Realtime"` et l'événement déclencheur).

## États

| État | Signification | Statut du module |
|---|---|---|
| Active | Tous les dossiers et les exécutions sont surveillés | `Healthy` |
| Partielle | Un dossier est inaccessible, les exécutions ne sont pas surveillées, ou des événements ont été perdus dans les 5 dernières minutes | `Degraded` (protection comptée active, avec la raison) |
| Désactivée | Coupée par un administrateur | `Disabled` |
| En échec | Aucun dossier ni aucune exécution n'a pu être surveillé | `Faulted` |

## Limites (affichées dans l'interface)
- Protection en **mode utilisateur** : sans pilote minifiltre noyau, l'analyse a lieu juste après
  l'écriture ou le démarrage ; l'opération ne peut pas être bloquée à l'avance. Un programme
  malveillant peut donc s'exécuter quelques instants avant d'être arrêté.
- Lors d'un afflux massif d'événements, Windows peut en perdre (débordement du tampon) : ils sont
  comptés, la protection passe en « Partielle » pendant 5 minutes et une analyse rapide est conseillée.
- La surveillance des exécutions nécessite le service en LocalSystem (WMI). En mode repli (interrogation chaque seconde), un programme qui se termine en moins d'une seconde peut échapper à l'analyse de son exécution ; la raison du repli est affichée et journalisée.
- **Microsoft Defender doit rester activé.** UPLINE SECURITY ne le modifie jamais.

## Réglages (administrateur)

| Clé `AppSettings` | Défaut | Rôle |
|---|---|---|
| `realtime.enabled` | `true` | Active la protection |
| `realtime.autoQuarantine` | `true` | Quarantaine immédiate des détections confirmées |
| `realtime.terminateProcesses` | `true` | Arrêt du processus détecté au démarrage |
| `realtime.scanAllFiles` | `false` | Analyse de tous les types de fichiers |
| `realtime.extraPaths` | vide | Dossiers supplémentaires (`|` comme séparateur) |

Opérations IPC : `realtime.get` (lecture) et `realtime.configure` (administration, audité) ;
`protection.update` active ou désactive le composant `RealtimeFileMonitoring`.
