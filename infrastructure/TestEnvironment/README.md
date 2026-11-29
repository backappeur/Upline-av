# Environnement de test

- Tests automatisés : `dotnet test --solution Upline.Security.sln` (xUnit v3, Microsoft Testing Platform).
- Windows réel : workflow CI `windows-latest` (installation du service, captures d'écran).
- Fichiers de test antivirus : uniquement EICAR et ressources AMTSO, reconstitués en mémoire ; jamais de vrais malwares.
- Corpus bénin pour mesurer les faux positifs : à constituer en V2.0.
- Microsoft Defender reste activé sur toutes les machines de test.
