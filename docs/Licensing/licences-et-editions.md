# Licences et éditions

UPLINE SECURITY se décline en cinq éditions. La licence est une **clé signée vérifiée hors ligne** par le
service : aucune donnée n'est envoyée, aucun serveur d'activation n'est nécessaire.

## Éditions

| Fonction | FREE | HOME | BUSINESS | SERVER | ENTERPRISE |
|---|:-:|:-:|:-:|:-:|:-:|
| Analyse à la demande | ✅ | ✅ | ✅ | ✅ | ✅ |
| Quarantaine chiffrée | ✅ | ✅ | ✅ | ✅ | ✅ |
| Mises à jour signées (signatures, YARA) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Analyses planifiées | — | ✅ | ✅ | ✅ | ✅ |
| Protection en temps réel | — | V3.0 | V3.0 | V3.0 | V3.0 |
| Anti-ransomware | — | V3.0 | V3.0 | V3.0 | V3.0 |
| Analyse automatique des supports amovibles | — | V4.0 | V4.0 | V4.0 | V4.0 |
| Windows Server | ✅ (FREE) | — | — | ✅ | ✅ |
| Gestion centralisée | — | — | V5.0 | V5.0 | V5.0 |
| Console sur site | — | — | — | — | V6.0 |

Une fonction marquée d'une version est **incluse** dans l'édition mais n'existe pas encore : elle n'est jamais
présentée comme active avant sa livraison (règle produit). Le catalogue unique est `EditionCatalog`
(`Upline.Security.Contracts.Licensing`) : le service s'en sert pour contrôler, l'interface pour le comparatif.

**Ce qui n'est jamais coupé** : l'analyse à la demande, la quarantaine et les mises à jour de sécurité restent
disponibles dans toutes les éditions, même après l'expiration d'une licence. Un poste n'est jamais laissé sans
signatures à jour pour une question de licence.

## Cycle de vie

| État | Condition | Édition appliquée |
|---|---|---|
| Sans licence | aucune clé, aucun essai | FREE |
| Essai | essai démarré, moins de 30 jours | BUSINESS (SERVER sur Windows Server) |
| Essai terminé | 30 jours écoulés | FREE |
| Active | clé valide | celle de la clé |
| Expire bientôt | 30 jours ou moins avant l'échéance | celle de la clé (avertissement) |
| Période de grâce | échéance dépassée de 14 jours au plus | celle de la clé (avertissement) |
| Expirée | grâce terminée | FREE |
| Non valide | autre poste, édition HOME/BUSINESS sur Windows Server, date de début future, clé altérée | FREE (ou l'essai en cours) |

- L'essai se démarre **une seule fois par poste** (page Licence, administrateur).
- Le service réévalue la licence à chaque supervision (30 s) : les modules soumis à licence sont **démarrés ou
  arrêtés à chaud** (sans redémarrer le service) et chaque changement est journalisé et notifié à l'interface.
- **Retour d'horloge** : la date retenue n'est jamais antérieure de plus de 48 h à la plus grande date déjà
  observée ; reculer l'horloge système ne prolonge ni un essai ni une licence.

## Contrôle dans le service

| Point de contrôle | Effet |
|---|---|
| Superviseur des modules | un module de `EditionCatalog.ModuleFeatures` (`scanner.scheduler`, `protection.realtime`, `protection.ransomware`, `protection.removable`) n'est pas démarré hors édition et se déclare `NotLicensed` avec l'édition requise. Un module pas encore implémenté reste `Unavailable` (jamais `NotLicensed`). |
| Répartiteur IPC | une opération de `EditionCatalog.OperationFeatures` (`schedule.update`, `realtime.configure`, `ransomware.configure`) est refusée avec `LICENSE_REQUIRED`. Les opérations de lecture restent ouvertes. |
| `health.get` | renvoie l'édition effective et l'état complet de la licence. |

Opérations : `license.get` (lecture, tout utilisateur), `license.activate`, `license.trial`, `license.deactivate`
(administrateur, auditées). Notification : `LicenseChanged`.

> Les modules des V3.0 (temps réel, anti-ransomware) n'ont rien à faire pour être soumis à licence : leur
> identifiant est déjà dans le catalogue. Ils doivent simplement accepter `InitializeAsync` après `ShutdownAsync`
> (redémarrage après renouvellement), comme le planificateur.

## Format de la clé

```
UPL1.<contenu base64url>.<signature base64url>
```

- Contenu JSON : `v` (format), `lid` (n° de licence), `ed` (édition), `cus` (titulaire), `seats`, `iat`, `nbf`,
  `exp` (UTC), `mid` (identifiant de poste, facultatif), `kid` (clé d'émission).
- Signature **ECDSA P-256 / SHA-256** du texte `UPL1.<contenu>`. Toute modification d'un caractère invalide la clé.
- Clé d'émission distincte de celle des contenus de détection : `upline-lic-dev-2026` (développement).
  La clé privée n'est **jamais** dans le dépôt (dossier sécurisé du projet uniquement). Avant commercialisation :
  générer une clé de production hors ligne / HSM et retirer la clé de développement de `TrustedLicenseKeys`.
- Un fichier `.lic` contient la clé précédée de lignes de commentaire `#` ; l'interface accepte les deux.

### Liaison à un poste

L'identifiant de poste (`XXXX-XXXX-XXXX-XXXX-XXXX`) est un SHA-256 tronqué du `MachineGuid` de Windows : il est
stable, affiché dans la page Licence (bouton Copier) et ne révèle pas la valeur d'origine. Une clé émise avec
`--machine` n'est acceptée que sur ce poste.

### Nombre de postes

Le nombre de postes est inscrit dans la licence et affiché. Il n'est **pas décompté** localement : le décompte
centralisé arrivera avec la gestion centralisée (V5.0).

## Émettre une licence (UPLINE DIGITAL)

```powershell
dotnet run --project src/Tools/Upline.Security.LicenseIssuer -- issue `
  --edition Business --customer "ACME SARL" --seats 25 --days 365 `
  [--machine XXXX-XXXX-XXXX-XXXX-XXXX] --key <cle-emission.pem> --out acme.lic

dotnet run --project src/Tools/Upline.Security.LicenseIssuer -- inspect acme.lic
```

`samples/licenses/demo-enterprise.lic` est une licence ENTERPRISE de démonstration (non liée à un poste, valable
jusqu'au 2027-11-29) utilisée par la CI pour les captures (ENTERPRISE car le runner GitHub est un Windows Server). **À réémettre avant cette date.**

## Stockage sur le poste

`%ProgramData%\UPLINE DIGITAL\UPLINE SECURITY\Config\` (accès SYSTEM et administrateurs) :
`license.key` (clé installée) et `license-state.json` (essai, plus grande date observée).

## Limites connues

- Supprimer `license-state.json` (droits administrateur requis) permet de relancer un essai : un ancrage plus
  robuste (registre protégé, liaison au compte) viendra avec la gestion centralisée.
- Pas de révocation en ligne : une clé compromise reste valable jusqu'à son échéance (liste de révocation signée
  prévue avec les mises à jour V5.0).
