# Journal des modifications

## [Non publié] — Anti-ransomware

### Ajouté
- Bouclier anti-ransomware (`Upline.Security.Protection.Ransomware`), module `protection.ransomware` réellement opérationnel : il ne se déclare sain que si la session de surveillance noyau fonctionne.
- Dossiers protégés (par défaut : Documents, Bureau, Images, Vidéos, Musique et dossiers OneDrive de chaque profil) surveillés par une session ETW temps réel sur Microsoft-Windows-Kernel-File : écritures, renommages, suppressions et créations attribués au processus émetteur.
- Fichiers leurres masqués dans chaque dossier protégé : les modifier, renommer ou supprimer déclenche la réponse immédiatement.
- Détection des chiffrements massifs corrélée par processus sur 60 s : signature de format détruite ou entropie quasi maximale après écriture, extension remplacée, notes de rançon, suppressions ; seuils Tolérant / Équilibré / Strict ; un indicateur fort est toujours exigé (des suppressions seules ne déclenchent rien).
- Réponse : gel (`NtSuspendProcess`) puis arrêt de l'arbre de processus, quarantaine chiffrée de l'exécutable (sauf interpréteurs et binaires Windows), menace dans le centre des menaces, événement de sécurité détaillé, journal d'activité, notification `RansomwareBlocked`. Mode « alerte seule » et applications de confiance.
- Opérations IPC `ransomware.get` et `ransomware.configure` (administrateur, audité) ; paramètres `ransomware.*` dans AppSettings (aucune migration).
- Page « Anti-ransomware » : état réel, compteurs, incidents, politique, dossiers protégés, applications de confiance.
- Simulateur inoffensif `samples/ransomware-simulator` (refuse d'agir hors d'un dossier témoin) ; test de bout en bout Windows et démonstration réelle en CI.

### Limitations connues
- Détection comportementale en mode utilisateur : les premiers fichiers touchés avant le seuil peuvent être chiffrés. Le blocage préventif de toute écriture nécessitera un minifiltre noyau.
- Les écritures par fichiers mappés en mémoire, attribuées au processus System, ne sont pas corrélées.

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
