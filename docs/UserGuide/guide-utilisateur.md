# Guide utilisateur — V1.0 Foundation

| Page | Contenu | Données |
|---|---|---|
| Tableau de bord | État de la protection, état du service, moteurs, signatures, dernière analyse, menaces, santé des 20 composants, activité récente, système | Réelles (`health.get`) |
| Protection | Protection en temps réel : état, interrupteur (administrateur), exécutions surveillées, compteurs, dossiers surveillés (ajout/retrait), réactions automatiques, détections récentes ; autres composants (anti-ransomware, AMSI, supports amovibles) avec leur état | Réelles (`realtime.get`, `protection.get`) |
| Analyse antivirus | Types d'analyse prévus | Prévu V2.0 — aucun bouton actif |
| Centre des menaces | Historique des menaces | Réelles (`threats.list`), vide tant qu'aucun moteur n'existe |
| Quarantaine | Éléments isolés | Réelles (`quarantine.list`), vide |
| Anti-ransomware | Fonctions prévues | Prévu V4.0 |
| Historique d'activité | Journal de l'agent : recherche, filtre par catégorie, pagination | Réelles (`logs.query`) |
| Rapports / Mises à jour | Fonctions prévues | Prévu V2.0 |
| Licence | Fonctions prévues | Prévu V7.0 |
| Paramètres | Langue (français / anglais), informations de connexion et privilèges | Préférence locale + `health.get` |
| À propos | Produit, éditeur, versions de l'interface et de l'agent | Réelles |

La pastille en bas à gauche indique l'état de la connexion au service (vert : connecté ; bleu : connexion ;
rouge : service injoignable, nouvelle tentative automatique).
