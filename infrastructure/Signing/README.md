# Signature

Non réalisée en V1.0. Prévu : certificat Authenticode EV d'UPLINE DIGITAL, signature de tous les binaires et du MSI,
horodatage RFC 3161, clé privée conservée dans un HSM ou un service de signature (jamais dans le dépôt).
Les paquets de mise à jour seront signés ECDSA P-256 (`Upline.Security.Cryptography.EcdsaSignatureVerifier`).
