namespace Upline.Security.Contracts.Configuration;

/// <summary>
/// Configuration de l'agent. Seules les clés déclarées sont acceptées et chaque valeur
/// est validée avant écriture ; chaque modification est auditée.
/// </summary>
public interface IConfigurationService
{
    Task<string> GetAsync(string key, CancellationToken cancellationToken);

    Task SetAsync(string key, string value, string changedBy, CancellationToken cancellationToken);

    Task ReloadAsync(CancellationToken cancellationToken);
}

public sealed record SettingDefinition(
    string Key,
    string DefaultValue,
    string Description,
    Func<string, string?> Validate);
