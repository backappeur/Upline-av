# Compatibilité

Aucune compatibilité n'est annoncée sans test réel. État au 2026-11-29 :

| Système | Statut | Source |
|---|---|---|
| Windows Server 2022/2025 x64 (runner GitHub `windows-latest`) | Testé automatiquement : build, tests, installation du service, interface | CI |
| Windows 11 x64 | Ciblé — **non testé** | — |
| Windows 10 x64 (22H2) | Ciblé — **non testé** | — |
| Windows Server 2016 / 2019 | Ciblés — **non testés** | — |
| Windows Server 2012 / 2012 R2 | Non supporté (.NET 10 ne les prend pas en charge) | — |
| Linux (Ubuntu) | Développement uniquement : bibliothèques, agent en console et tests | CI |

Points à vérifier pour chaque version : runtime .NET 10, installation/désinstallation du service,
création des ACL, Named Pipe, rendu WPF (polices *Segoe Fluent Icons* absentes de Windows 10/Server → repli
automatique sur *Segoe MDL2 Assets*), consommation CPU/RAM au repos.
