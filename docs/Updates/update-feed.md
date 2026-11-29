# Source de mise à jour UPLINE SECURITY (V2.1)

Une source est un **dossier** (local ou partage réseau) ou une **adresse HTTPS** qui expose des fichiers à plat :

```
manifest.json            manifeste du canal
manifest.json.sig        signature détachée du manifeste
<paquet>                 contenu (base de signatures *.sigdb.json, règles YARA *.yar)
<paquet>.sig             signature détachée du paquet
```

La source ne fournit que des octets : **toute la confiance vient des signatures** ECDSA P-256 / SHA-256 d'une clé
d'éditeur intégrée au produit (`TrustedPublisherKeys`). Un serveur compromis ne peut ni modifier un paquet, ni
proposer une version plus ancienne, ni rejouer indéfiniment un ancien manifeste (`expiresAt`).

## Manifeste

```json
{
  "format": 1,
  "publisher": "UPLINE DIGITAL",
  "channel": "stable",
  "publishedAt": "2026-11-30T06:00:00Z",
  "expiresAt": "2027-11-29T00:00:00Z",
  "packages": [
    {
      "id": "upline-core-signatures",
      "type": "Signatures",
      "version": "2026.11.30.1",
      "file": "upline-core-2026.11.30.1.sigdb.json",
      "sha256": "…64 caractères hexadécimaux…",
      "size": 1450,
      "publishedAt": "2026-11-30T06:00:00Z",
      "minAgentVersion": "2.1.0",
      "minEngineVersion": "2.0.0",
      "notes": "…"
    }
  ]
}
```

`type` : `Signatures`, `YaraRules` (installés en V2.1), `Agent`, `Engine` (listés, jamais installés en V2.1).
`file` est un simple nom de fichier (ni chemin, ni `..`) ; 64 Mio maximum par paquet, 32 paquets par manifeste.

## Pipeline appliqué par le service

1. **Disponibilité** : lecture du manifeste et de sa signature depuis la source.
2. **Manifeste** : signature d'une clé de confiance, format, expiration, cohérence de chaque entrée.
3. **Téléchargement** : taille bornée par le manifeste, copie de travail dans `Updates\staging`.
4. **Signature** du paquet (fichier `.sig`).
5. **SHA-256** et taille identiques au manifeste.
6. **Compatibilité** : versions minimales de l'agent et du moteur ; la version doit être strictement plus récente.
7. **Installation contrôlée** : le candidat est analysé (signatures) ou compilé (YARA) avant toute activation ; la
   version précédente est sauvegardée dans `Updates\backup` ; activation atomique (les analyses en cours terminent
   avec l'ancienne version).
8. **Santé** : moteurs opérationnels, le fichier de test EICAR (reconstruit en mémoire depuis la base intégrée)
   doit être détecté et un échantillon sain ne doit pas l'être.
9. **Validation** : la version active est celle du paquet ; elle est persistée et rechargée au démarrage.
10. **Retour arrière** en cas d'échec après installation : version précédente réactivée en mémoire et restaurée sur disque.

Chaque étape est enregistrée dans `UpdateVerification`, chaque tentative dans `UpdateHistory`, et le journal
d'activité reçoit `UpdateCompleted`, `UpdateRejected` ou `UpdateRolledBack`.

## Publier une source

```powershell
# Sur le poste de l'éditeur uniquement : la clé privée n'est jamais dans le dépôt ni chez le client.
dotnet run --project src/Tools/Upline.Security.PackageSigner -- sign upline-core-2026.12.01.1.sigdb.json cle.pem
# … mettre à jour manifest.json (sha256, size), puis :
dotnet run --project src/Tools/Upline.Security.PackageSigner -- sign manifest.json cle.pem
```

`samples/update-feed` est une source de démonstration signée avec la clé de **développement** `upline-dev-2026`
(valable jusqu'au 29/11/2027). Elle sert aux tests et aux captures ; elle ne doit pas être diffusée.
