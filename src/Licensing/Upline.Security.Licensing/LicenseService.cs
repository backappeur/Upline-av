using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Licensing;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Platform;

namespace Upline.Security.Licensing;

/// <summary>Emplacements de la licence installée et de l'état local (essai, horloge).</summary>
public sealed record LicenseEnvironment(string LicenseFile, string StateFile)
{
    public static LicenseEnvironment In(string configDirectory) =>
        new(Path.Combine(configDirectory, "license.key"), Path.Combine(configDirectory, "license-state.json"));
}

/// <summary>État local persistant : essai et plus grande date observée (anti-retour d'horloge).</summary>
public sealed record LicenseLocalState(
    [property: JsonPropertyName("trialStartedAt")] DateTime? TrialStartedAt,
    [property: JsonPropertyName("trialEndsAt")] DateTime? TrialEndsAt,
    [property: JsonPropertyName("highWaterMark")] DateTime? HighWaterMark);

[JsonSerializable(typeof(LicenseLocalState))]
[JsonSourceGenerationOptions(WriteIndented = true)]
internal sealed partial class LicenseStateJsonContext : JsonSerializerContext;

/// <summary>
/// Licence du poste. La clé est vérifiée hors ligne (signature ECDSA d'UPLINE DIGITAL), conservée dans
/// le dossier Config (accès réservé aux administrateurs et au service), puis réévaluée à chaque
/// interrogation : échéance, période de grâce, poste et Windows Server. Un recul de l'horloge système
/// de plus de 48 heures est neutralisé : la date retenue n'est jamais antérieure à la plus grande date
/// déjà observée, moins cette tolérance.
/// </summary>
public sealed partial class LicenseService : ILicenseService, ISecurityModule
{
    public const string Id = "licensing.core";
    private static readonly TimeSpan ClockTolerance = TimeSpan.FromHours(48);
    private static readonly TimeSpan HighWaterStep = TimeSpan.FromHours(1);

    private readonly LicenseEnvironment _environment;
    private readonly LicenseKeyRing _keys;
    private readonly IMachineIdentityProvider _machine;
    private readonly IPlatformInfoProvider _platform;
    private readonly IClock _clock;
    private readonly ILogger<LicenseService> _logger;
    private readonly Lock _gate = new();

    private bool _loaded;
    private LicenseClaims? _claims;
    private LicenseProblem _storedProblem;
    private LicenseLocalState _local = new(null, null, null);
    private string _featureKey = string.Empty;
    private long _generation;
    private bool? _isServer;

    public LicenseService(
        LicenseEnvironment environment,
        LicenseKeyRing keys,
        IMachineIdentityProvider machine,
        IPlatformInfoProvider platform,
        IClock clock,
        ILogger<LicenseService> logger)
    {
        _environment = environment;
        _keys = keys;
        _machine = machine;
        _platform = platform;
        _clock = clock;
        _logger = logger;
    }

    public string ModuleId => Id;

    public string Version => "1.0.0";

    public ModuleCategory Category => ModuleCategory.Core;

    public long Generation
    {
        get
        {
            GetStatus();
            return Interlocked.Read(ref _generation);
        }
    }

    public Task InitializeAsync(CancellationToken cancellationToken)
    {
        var status = GetStatus();
        LogLicenseState(_logger, status.State, status.EffectiveEdition, status.Message);
        return Task.CompletedTask;
    }

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var status = GetStatus();
        var health = status.State is LicenseState.Invalid or LicenseState.GracePeriod or LicenseState.Expired or LicenseState.ExpiringSoon
            ? ModuleStatus.Degraded
            : ModuleStatus.Healthy;
        return Task.FromResult(new ModuleHealth(Id, Version, health, _clock.UtcNow, $"Édition {EditionCatalog.NameOf(status.EffectiveEdition)}. {status.Message}"));
    }

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public bool IsEnabled(LicenseFeature feature) => GetStatus().Allows(feature);

    public LicenseStatusDto GetStatus()
    {
        lock (_gate)
        {
            EnsureLoaded();
            return StatusUnlocked();
        }
    }

    public Task<LicenseActionResult> ActivateAsync(string key, string actor, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            EnsureLoaded();
            var problem = LicenseToken.TryRead(key, _keys, out var claims);
            if (problem == LicenseProblem.None)
            {
                problem = LicenseEvaluator.CheckApplicability(claims!, EffectiveNow(), _machine.GetMachineId(), IsServer());
            }

            if (problem != LicenseProblem.None)
            {
                LogActivationRefused(_logger, problem, actor);
                return Task.FromResult(new LicenseActionResult(false, problem, LicenseEvaluator.Describe(problem, claims) + " La licence actuelle est conservée.", StatusUnlocked()));
            }

            WriteAtomic(_environment.LicenseFile, LicenseToken.Normalize(key) + Environment.NewLine);
            _claims = claims;
            _storedProblem = LicenseProblem.None;
            LogActivated(_logger, claims!.LicenseId, claims.Edition, actor);
            var status = StatusUnlocked();
            return Task.FromResult(new LicenseActionResult(true, LicenseProblem.None,
                $"Licence {claims.LicenseId} activée : édition {EditionCatalog.NameOf(claims.Edition)} pour {claims.Customer}, jusqu'au {claims.ExpiresAt:yyyy-MM-dd}.", status));
        }
    }

    public Task<LicenseActionResult> DeactivateAsync(string actor, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            EnsureLoaded();
            if (_claims is null && _storedProblem == LicenseProblem.None)
            {
                return Task.FromResult(new LicenseActionResult(false, LicenseProblem.None, "Aucune licence n'est installée sur ce poste.", StatusUnlocked()));
            }

            var previous = _claims?.LicenseId ?? "?";
            if (File.Exists(_environment.LicenseFile))
            {
                File.Delete(_environment.LicenseFile);
            }

            _claims = null;
            _storedProblem = LicenseProblem.None;
            LogDeactivated(_logger, previous, actor);
            return Task.FromResult(new LicenseActionResult(true, LicenseProblem.None, $"Licence {previous} retirée de ce poste.", StatusUnlocked()));
        }
    }

    public Task<LicenseActionResult> StartTrialAsync(string actor, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            EnsureLoaded();
            var current = Evaluate();
            if (!current.TrialAvailable)
            {
                var reason = _local.TrialStartedAt is not null
                    ? "L'essai gratuit a déjà été utilisé sur ce poste."
                    : "Une licence est déjà installée : l'essai n'est pas nécessaire.";
                return Task.FromResult(new LicenseActionResult(false, LicenseProblem.None, reason, StatusUnlocked()));
            }

            var now = EffectiveNow();
            _local = _local with { TrialStartedAt = now, TrialEndsAt = now.AddDays(EditionCatalog.TrialDays) };
            SaveLocalState();
            LogTrialStarted(_logger, actor, _local.TrialEndsAt!.Value);
            var status = StatusUnlocked();
            return Task.FromResult(new LicenseActionResult(true, LicenseProblem.None,
                $"Essai {EditionCatalog.NameOf(status.EffectiveEdition)} de {EditionCatalog.TrialDays} jours démarré, jusqu'au {_local.TrialEndsAt:yyyy-MM-dd}.", status));
        }
    }

    private LicenseStatusDto StatusUnlocked()
    {
        var status = Evaluate();
        var key = string.Join(',', status.Features);
        if (!string.Equals(key, _featureKey, StringComparison.Ordinal))
        {
            _featureKey = key;
            Interlocked.Increment(ref _generation);
        }

        return status;
    }

    private LicenseStatusDto Evaluate() =>
        LicenseEvaluator.Evaluate(new LicenseInputs(_claims, _storedProblem, _local.TrialStartedAt, _local.TrialEndsAt, EffectiveNow(), _machine.GetMachineId(), IsServer()));

    private bool IsServer() => _isServer ??= _platform.GetPlatformInfo().ProductType == WindowsProductType.Server;

    /// <summary>Date retenue : jamais plus de 48 h avant la plus grande date déjà observée.</summary>
    private DateTime EffectiveNow()
    {
        var now = _clock.UtcNow;
        var mark = _local.HighWaterMark;
        if (mark is null || now > mark.Value + HighWaterStep)
        {
            _local = _local with { HighWaterMark = now };
            SaveLocalState();
            return now;
        }

        var floor = mark.Value - ClockTolerance;
        return now < floor ? floor : now;
    }

    private void EnsureLoaded()
    {
        if (_loaded)
        {
            return;
        }

        _loaded = true;
        try
        {
            if (File.Exists(_environment.StateFile))
            {
                _local = JsonSerializer.Deserialize(File.ReadAllBytes(_environment.StateFile), LicenseStateJsonContext.Default.LicenseLocalState) ?? _local;
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            LogStateUnreadable(_logger, ex);
        }

        try
        {
            if (File.Exists(_environment.LicenseFile))
            {
                _storedProblem = LicenseToken.TryRead(File.ReadAllText(_environment.LicenseFile), _keys, out _claims);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _storedProblem = LicenseProblem.Malformed;
            LogStateUnreadable(_logger, ex);
        }
    }

    private void SaveLocalState()
    {
        try
        {
            WriteAtomic(_environment.StateFile, JsonSerializer.Serialize(_local, LicenseStateJsonContext.Default.LicenseLocalState));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogStateUnreadable(_logger, ex);
        }
    }

    private static void WriteAtomic(string path, string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".tmp";
        File.WriteAllText(temp, content);
        File.Move(temp, path, overwrite: true);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Licence : {State}, édition effective {Edition}. {Message}")]
    private static partial void LogLicenseState(ILogger logger, LicenseState state, LicenseEdition edition, string message);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Activation de licence refusée ({Problem}) pour {Actor}")]
    private static partial void LogActivationRefused(ILogger logger, LicenseProblem problem, string actor);

    [LoggerMessage(Level = LogLevel.Information, Message = "Licence {LicenseId} ({Edition}) activée par {Actor}")]
    private static partial void LogActivated(ILogger logger, string licenseId, LicenseEdition edition, string actor);

    [LoggerMessage(Level = LogLevel.Information, Message = "Licence {LicenseId} retirée par {Actor}")]
    private static partial void LogDeactivated(ILogger logger, string licenseId, string actor);

    [LoggerMessage(Level = LogLevel.Information, Message = "Essai démarré par {Actor}, fin le {EndsAt:O}")]
    private static partial void LogTrialStarted(ILogger logger, string actor, DateTime endsAt);

    [LoggerMessage(Level = LogLevel.Warning, Message = "État de licence illisible ou impossible à enregistrer")]
    private static partial void LogStateUnreadable(ILogger logger, Exception exception);
}
