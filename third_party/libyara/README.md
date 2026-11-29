# libyara (bibliothèque native YARA)

| Élément | Valeur |
|---|---|
| Version | YARA 4.1.1, tous modules |
| Plateforme | Windows x64 (`win-x64/libyara.dll`) |
| Provenance | Paquet NuGet `dnYara.NativePack` 2.1.0.3 (Airbus CERT), fichier `lib/netstandard1.1/libyara.dll` |
| SHA-256 du paquet | `2f7ef542a82d8e5c61c9bf5827a3b6834e5673d7b3e3b8d19d0234785ca50a56` |
| SHA-256 de la DLL | `4105b190bb25387440764f110c113c3488c38e805b90537a883cf2448ffa405f` |
| Licences | YARA : BSD-3-Clause (VirusTotal) ; empaquetage : Apache-2.0 (Airbus CERT) |

Le moteur `Upline.Security.Detection.Yara` appelle directement l'API C de libyara 4.1
(P/Invoke écrit dans ce dépôt, sans dépendance .NET tierce). La disposition mémoire des
structures `YR_RULE` et `YR_META` utilisée correspond à la série 4.0–4.2 : **ne pas remplacer
cette DLL par une version 4.3 ou ultérieure sans adapter `YaraNative.cs`.**

Le hachage de la DLL est vérifié au chargement par le moteur ; une DLL différente est refusée
et le moteur YARA se déclare indisponible.

Action prévue avant la commercialisation (V8) : compiler libyara depuis les sources officielles
dans la chaîne de build signée, et mettre à jour ce fichier.

Sous Linux (développement et CI), aucune libyara n'est fournie : le moteur YARA se déclare
« Indisponible » et les tests YARA ne s'exécutent que sur la CI Windows.
