using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Configuration;
using Upline.Security.Contracts.Logging;
using Upline.Security.Data.Models;
using Upline.Security.Data.Repositories;

namespace Upline.Security.Agent.Configuration;

/// <summary>
/// Configuration persistée dans SQLite. Clés inconnues refusées, valeurs validées,
/// écriture + audit dans une transaction unique.
/// </summary>
public sealed partial class ConfigurationService(
    ISettingsRepository repository,
    IClock clock,
    ILogger<ConfigurationService> logger) : IConfigurationService
{
    private readonly ConcurrentDictionary<string, string> _cache = new(StringComparer.Ordinal);
    private volatile bool _loaded;

    public async Task<string> GetAsync(string key, CancellationToken cancellationToken)
    {
        var definition = GetDefinition(key);
        if (!_loaded)
        {
            await ReloadAsync(cancellationToken).ConfigureAwait(false);
        }

        return _cache.TryGetValue(key, out var value) ? value : definition.DefaultValue;
    }

    public async Task<int> GetIntAsync(string key, CancellationToken cancellationToken) =>
        int.Parse(await GetAsync(key, cancellationToken).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture);

    public async Task<bool> GetBoolAsync(string key, CancellationToken cancellationToken) =>
        string.Equals(await GetAsync(key, cancellationToken).ConfigureAwait(false), "true", StringComparison.Ordinal);

    public async Task SetAsync(string key, string value, string changedBy, CancellationToken cancellationToken)
    {
        var definition = GetDefinition(key);
        ArgumentNullException.ThrowIfNull(value);
        Guard.NotNullOrWhiteSpace(changedBy);

        var error = definition.Validate(value);
        if (error is not null)
        {
            throw new UplineValidationException($"Valeur refusée pour '{key}' : {error}");
        }

        var audit = new AuditLog
        {
            Timestamp = clock.UtcNow,
            Actor = changedBy,
            Operation = "configuration.set",
            Target = key,
            Outcome = AuditOutcome.Succeeded,
            Details = $"Nouvelle valeur : {value}",
        };

        await repository.UpsertAsync(key, value, changedBy, audit, cancellationToken).ConfigureAwait(false);
        _cache[key] = value;
        LogSettingChanged(logger, key, changedBy);
    }

    public async Task ReloadAsync(CancellationToken cancellationToken)
    {
        var all = await repository.GetAllAsync(cancellationToken).ConfigureAwait(false);
        _cache.Clear();
        foreach (var (key, value) in all)
        {
            // Une valeur corrompue en base est ignorée au profit de la valeur par défaut.
            if (SettingKeys.Definitions.TryGetValue(key, out var definition) && definition.Validate(value) is null)
            {
                _cache[key] = value;
            }
            else
            {
                LogInvalidStoredSetting(logger, key);
            }
        }

        _loaded = true;
    }

    private static SettingDefinition GetDefinition(string key) =>
        SettingKeys.Definitions.TryGetValue(key, out var definition)
            ? definition
            : throw new UplineValidationException($"Paramètre inconnu : '{key}'.");

    [LoggerMessage(Level = LogLevel.Information, Message = "Paramètre {Key} modifié par {Actor}")]
    private static partial void LogSettingChanged(ILogger logger, string key, string actor);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Paramètre stocké invalide ou inconnu ignoré : {Key}")]
    private static partial void LogInvalidStoredSetting(ILogger logger, string key);
}
