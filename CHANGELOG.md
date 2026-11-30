# Journal des modifications

## [Non publié] — Planification et exclusions

### Ajouté
- Plusieurs analyses planifiées (10 au plus) : rapide ou complète, tous les jours, du lundi au vendredi ou un jour de la semaine, à heure fixe (heure locale du poste). Ajout, modification, activation/désactivation et suppression ; doublons refusés ; l'analyse manquée poste éteint est lancée au démarrage suivant (jusqu'à 7 jours).
- Exclusions par dossier, fichier, extension ou empreinte SHA-256, de portée « toutes les protections » ou « analyses uniquement », avec motif. Validées par le service (racines de lecteur, dossiers système et extensions exécutables refusés), journalisées (catégorie Sécurité) et respectées par toutes les analyses, y compris planifiées.
- `IExclusionProvider` / `ExclusionSet` / `ExclusionRules` dans `Upline.Security.Contracts.Scanning` : source unique des exclusions, prête pour la protection en temps réel (portée `Realtime`).
- Opérations IPC `schedule.create`, `schedule.delete`, `exclusions.list`, `exclusions.add`, `exclusions.update`, `exclusions.remove`.
- Pages « Planification » et « Exclusions » (FR/EN) ; la carte de planification quitte la page Paramètres.

## [2.1.0-signed-updates] — 2026-11-29

### Ajouté
- Pipeline de mise à jour indépendant de l'interface (`Upline.Security.Updates.Core` / `.Verification`) : disponibilité, manifeste signé ECDSA P-256 avec date d'expiration, téléchargement borné, signature détachée et SHA-256 de chaque paquet, compatibilité (versions minimales de l'agent et du moteur, refus des retours en arrière), installation contrôlée (analyse ou compilation du candidat avant activation, sauvegarde de la version précédente), vérification de santé (autocontrôle EICAR et échantillon sain analysés en mémoire), validation, retour arrière automatique en mémoire et sur disque.
- Sources : dossier local ou partage réseau (mise à jour hors ligne) et serveur HTTPS (HTTP en clair, identifiants dans l'URL et redirections refusés).
- Mises à jour automatiques (désactivées par défaut) avec intervalle de 1 h à 7 jours.
- Opérations IPC `updates.get` et `updates.configure` ; `updates.check` et `updates.apply` opérationnelles ; notifications `UpdateAvailable` et `UpdateCompleted` ; code d'erreur `BUSY` pour une opération déjà en cours.
- Historique dans `UpdatePackages`, `UpdateVerification` et `UpdateHistory` ; versions actives enregistrées dans `SignatureVersions` et `YaraRuleSets` après chaque mise à jour.
- Page « Mises à jour » : versions installées, recherche, installation avec le détail de chaque étape, source et mode automatique (administrateur), historique.
- Source de démonstration signée avec la clé de développement : `samples/update-feed` (signatures et règles YARA 2026.11.30.1).

### Limitations connues
- Les mises à jour de l'agent et des moteurs sont listées mais jamais installées (installateur signé prévu ultérieurement).
- UPLINE DIGITAL ne publie pas encore de serveur de mise à jour public : la source doit être configurée (dossier ou HTTPS).
- La source de démonstration est signée avec la clé de développement, à remplacer par une clé de production avant toute diffusion.

## [2.0.0-antivirus-engine] — 2026-11-29

### Ajouté
- Contenus de détection signés ECDSA P-256 (clé d'éditeur `upline-dev-2026`), vérification au chargement, réinstallation de la copie intégrée si la copie installée est altérée ; outil `Upline.Security.PackageSigner`.
- Moteurs : SHA-256 et motifs d'octets avec jokers (requis), YARA via libyara 4.1.1 (empreinte vérifiée), heuristique (PE : sections exécutables et inscriptibles, entropie, packers, point d'entrée ; scripts : commandes encodées, téléchargement et exécution, désactivation de Defender ; rançongiciels : suppression des clichés, notes de rançon ; noms trompeurs RTLO et double extension).
- Corrélation des verdicts (Clean / Suspicious / Detected / Inconclusive / Error) avec explication par moteur.
- Scanner à la demande : rapide (démarrage, Run, processus, Téléchargements, Bureau, Temp), complète (disques fixes), personnalisée, fichier, support amovible ; exclusions de chemins, extensions et empreintes ; limite de taille ; priorité basse et nombre de threads selon la limite CPU ; annulation ; cache des fichiers sains.
- Quarantaine chiffrée AES-256-GCM par blocs, restauration contrôlée et suppression définitive, historique dans `QuarantineActions`.
- Planification des analyses (quotidienne/hebdomadaire), historique et rapports d'analyse, export HTML.
- Opérations IPC `scans.list`, `scans.report`, `schedule.get`, `schedule.update` ; notifications d'analyse et de menace.
- Interface : pages Analyse, Centre des menaces, Quarantaine (confirmations), Rapports, planification dans Paramètres ; bouton « Analyse rapide » du tableau de bord actif.
- Migration `V2AntivirusEngine`, paramètre `scan.autoQuarantine`.

### Modifié
- Mises à jour authentifiées replanifiées en V2.1 ; l'analyse automatique des supports amovibles est un module distinct prévu en V4.0.

### Limitations connues
- Pas de protection permanente en temps réel (V3.0).
- YARA n'est disponible que sous Windows x64 ; ailleurs le moteur se déclare indisponible.
- La base de signatures livrée est volontairement réduite (fichiers de test EICAR et règles génériques) : elle n'a pas encore la couverture d'un antivirus commercial et ne remplace pas Microsoft Defender.

## [1.0.0-foundation] — 2026-11-29

### Ajouté
- Solution `Upline.Security.sln` : 30 projets source et 7 projets de tests, .NET 10 / C# 14, versions NuGet centralisées.
- Contrats C# : santé des modules (`ISecurityModule`, `ModuleHealth`), détection (`IDetectionEngine`, `DetectionResult`, `ScanContext`), scanner (`IScanService`), quarantaine (`IQuarantineService`), mises à jour (`IUpdateService`), configuration (`IConfigurationService`).
- Base SQLite (EF Core 10) : 24 tables, migration `InitialFoundation`, contraintes et index, dates UTC, SHA-256 normalisé.
- Service Windows `UPLINE SECURITY Agent` : création des répertoires ProgramData avec ACL, migration automatique, supervision des modules, journal d'activité, arrêt propre.
- Named Pipe sécurisé : trames bornées, ACL, refus réseau, première instance exclusive, identité Windows, autorisation par niveau, audit, notifications.
- Interface WPF : tableau de bord, protection, centre des menaces, quarantaine, historique (recherche, filtre, pagination), paramètres (FR/EN), à propos, pages « prévu » pour les fonctions des versions suivantes.
- Scripts d'installation et de désinstallation du service et de l'interface ; pipeline CI Windows (installation réelle du service + captures) et Linux.

### Limitations connues
- Aucune analyse antivirus ni protection : moteurs prévus en V2.0+ (affiché comme tel).
- Les messages techniques renvoyés par le service sont en français uniquement.
- Une notification émise pendant les premières millisecondes d'une connexion peut ne pas être reçue (le client recharge l'état à la connexion).
