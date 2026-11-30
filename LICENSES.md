# Licences tierces

UPLINE SECURITY est un logiciel propriétaire d'UPLINE DIGITAL. Il utilise les composants suivants (V1.0) :

| Composant | Version | Licence | Usage |
|---|---|---|---|
| .NET 10 (runtime, WPF, Windows Desktop) | 10.0 | MIT | Plateforme |
| Microsoft.EntityFrameworkCore.Sqlite / Design | 10.0.15 | MIT | Accès base de données, migrations |
| SQLite (via SQLitePCLRaw) | 3.x | Domaine public / Apache-2.0 (bundle) | Base locale |
| Microsoft.Extensions.Hosting / WindowsServices | 10.0.15 | MIT | Hôte et service Windows |
| Serilog.Extensions.Hosting | 10.0.0 | Apache-2.0 | Journalisation |
| Serilog.Settings.Configuration | 10.0.1 | Apache-2.0 | Journalisation |
| Serilog.Sinks.File / Console / EventLog | 7.0.0 / 6.1.1 / 4.0.0 | Apache-2.0 | Journalisation |
| CommunityToolkit.Mvvm | 8.4.2 | MIT | MVVM |
| Microsoft.Diagnostics.Tracing.TraceEvent | 3.1.28 | MIT | Session ETW temps réel (anti-ransomware) |
| xunit.v3 (tests uniquement, non redistribué) | 4.0.3 | Apache-2.0 | Tests |

## Composants envisagés (non intégrés)

- **YARA** (BSD-3-Clause) : compatible avec une distribution commerciale, mention de licence requise.
- **ClamAV / libclamav** (GPL-2.0) : **la liaison avec un produit propriétaire impose des obligations GPL**.
  Avant toute intégration, une analyse juridique est requise (exécution séparée, conditions de
  redistribution, bases de signatures soumises à leurs propres conditions).
