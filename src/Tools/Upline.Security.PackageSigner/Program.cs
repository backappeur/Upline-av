using System.Security.Cryptography;
using Upline.Security.Cryptography;

// Outil d'édition des contenus signés (bases de signatures, règles YARA).
// Il s'exécute sur le poste de l'éditeur, jamais chez le client : la clé privée n'est
// pas dans le dépôt et n'est jamais distribuée.
//
//   sign   <fichier> <clé-privée.pem> [identifiant-de-clé]   → écrit <fichier>.sig
//   verify <fichier>                                          → vérifie <fichier>.sig
if (args.Length >= 3 && args[0] == "sign")
{
    var content = File.ReadAllBytes(args[1]);
    using var key = ECDsa.Create();
    key.ImportFromPem(File.ReadAllText(args[2]));
    if (key.KeySize != 256)
    {
        Console.Error.WriteLine("Clé ECDSA P-256 attendue.");
        return 2;
    }

    var keyId = args.Length >= 4 ? args[3] : TrustedPublisherKeys.DevelopmentKeyId;
    if (!TrustedPublisherKeys.TryGet(keyId, out var expected) || !expected.AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
    {
        Console.Error.WriteLine($"La clé fournie ne correspond pas à la clé de confiance « {keyId} ».");
        return 3;
    }

    var signature = SignedPackageVerifier.Sign(content, key, keyId);
    File.WriteAllBytes(args[1] + ".sig", signature.ToJson());
    Console.WriteLine($"Signé avec {keyId} : {args[1]}.sig");
    return 0;
}

if (args.Length >= 2 && args[0] == "verify")
{
    var status = SignedPackageVerifier.Verify(File.ReadAllBytes(args[1]), File.ReadAllBytes(args[1] + ".sig"), out var keyId);
    Console.WriteLine($"{status} (clé : {keyId ?? "?"})");
    return status == PackageVerificationStatus.Valid ? 0 : 1;
}

Console.Error.WriteLine("Usage : sign <fichier> <clé.pem> [keyId] | verify <fichier>");
return 1;
