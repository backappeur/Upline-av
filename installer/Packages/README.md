# Paquets d'installation

En V1.0 Foundation, l'installation se fait par les scripts PowerShell de `installer/Service`
et `installer/Desktop` (voir `docs/Installation/installation.md`).

Prévu pour une version ultérieure (V8.0 Production) :

- paquet MSI signé (WiX Toolset) regroupant agent et interface ;
- signature Authenticode de tous les binaires (`infrastructure/Signing`) ;
- mise à niveau et désinstallation propres via « Applications installées ».
