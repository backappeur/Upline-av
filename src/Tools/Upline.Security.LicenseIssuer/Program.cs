using System.Globalization;
using System.Security.Cryptography;
using Upline.Security.Contracts.Licensing;
using Upline.Security.Licensing;

// Outil d'émission des licences UPLINE SECURITY. Il s'exécute chez UPLINE DIGITAL, jamais chez le
// client : la clé privée d'émission n'est ni dans le dépôt ni dans le produit.
//
//   issue --edition HOME|BUSINESS|SERVER|ENTERPRISE --customer "Nom" --key <clé.pem>
//         [--seats N] [--days N | --expires AAAA-MM-JJ] [--starts AAAA-MM-JJ]
//         [--machine XXXX-XXXX-XXXX-XXXX-XXXX] [--id UPL-...] [--key-id id] [--out fichier.lic]
//   inspect <fichier.lic | clé>
var options = ParseOptions(args.Skip(1).ToArray());
try
{
    return args.FirstOrDefault() switch
    {
        "issue" => Issue(options),
        "inspect" when args.Length >= 2 => Inspect(args[1]),
        _ => Usage(),
    };
}
catch (Exception ex) when (ex is ArgumentException or FormatException or IOException or CryptographicException or KeyNotFoundException)
{
    Console.Error.WriteLine("Erreur : " + ex.Message);
    return 2;
}

static int Issue(Dictionary<string, string> o)
{
    var edition = Enum.Parse<LicenseEdition>(o["edition"], ignoreCase: true);
    var starts = o.TryGetValue("starts", out var s) ? ParseDate(s) : DateTime.UtcNow.Date;
    var expires = o.TryGetValue("expires", out var e) ? ParseDate(e).AddDays(1).AddSeconds(-1)
        : starts.AddDays(int.Parse(o.GetValueOrDefault("days", "365"), CultureInfo.InvariantCulture)).AddSeconds(-1);
    var keyId = o.GetValueOrDefault("key-id", TrustedLicenseKeys.DevelopmentKeyId);

    using var key = ECDsa.Create();
    key.ImportFromPem(File.ReadAllText(o["key"]));
    if (!TrustedLicenseKeys.Ring.Keys.TryGet(keyId, out var expected) || !expected.AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
    {
        Console.Error.WriteLine($"La clé fournie ne correspond pas à la clé d'émission de confiance « {keyId} ».");
        return 3;
    }

    var claims = new LicenseClaims(
        LicenseClaims.CurrentFormatVersion,
        o.GetValueOrDefault("id") ?? $"UPL-{DateTime.UtcNow:yyyyMMdd}-{RandomNumberGenerator.GetHexString(6)}",
        edition,
        o["customer"],
        int.Parse(o.GetValueOrDefault("seats", "1"), CultureInfo.InvariantCulture),
        DateTime.UtcNow,
        starts,
        expires,
        o.GetValueOrDefault("machine")?.ToUpperInvariant(),
        keyId);

    var token = LicenseToken.Issue(claims, key);
    var text = Describe(claims) + token + Environment.NewLine;
    if (o.TryGetValue("out", out var output))
    {
        File.WriteAllText(output, text);
        Console.WriteLine($"Licence {claims.LicenseId} écrite dans {output}");
    }
    else
    {
        Console.Write(text);
    }

    return 0;
}

static int Inspect(string source)
{
    var text = File.Exists(source) ? File.ReadAllText(source) : source;
    var problem = LicenseToken.TryRead(text, TrustedLicenseKeys.Ring, out var claims);
    if (problem != LicenseProblem.None)
    {
        Console.WriteLine($"Clé refusée : {problem} — {LicenseEvaluator.Describe(problem, null)}");
        return 1;
    }

    Console.Write(Describe(claims!));
    Console.WriteLine("# Signature valide.");
    return 0;
}

static string Describe(LicenseClaims c) =>
    $"""
    # UPLINE SECURITY — licence {EditionCatalog.NameOf(c.Edition)} ({c.LicenseId})
    # Titulaire : {c.Customer} · postes : {c.Seats}
    # Valable du {c.NotBefore:yyyy-MM-dd} au {c.ExpiresAt:yyyy-MM-dd} (UTC){(c.MachineId is null ? string.Empty : " · poste " + c.MachineId)}
    # Copiez la ligne ci-dessous dans UPLINE SECURITY > Licence, ou importez ce fichier.

    """;

static DateTime ParseDate(string value) =>
    DateTime.SpecifyKind(DateTime.ParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture), DateTimeKind.Utc);

static Dictionary<string, string> ParseOptions(string[] args)
{
    var result = new Dictionary<string, string>(StringComparer.Ordinal);
    for (var i = 0; i < args.Length - 1; i++)
    {
        if (args[i].StartsWith("--", StringComparison.Ordinal))
        {
            result[args[i][2..]] = args[++i];
        }
    }

    return result;
}

static int Usage()
{
    Console.Error.WriteLine("Usage : issue --edition <édition> --customer <nom> --key <clé.pem> [--seats N] [--days N|--expires AAAA-MM-JJ] [--starts AAAA-MM-JJ] [--machine ID] [--id ID] [--out fichier.lic]");
    Console.Error.WriteLine("        inspect <fichier.lic|clé>");
    return 1;
}
