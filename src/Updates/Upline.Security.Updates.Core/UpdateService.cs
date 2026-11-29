using System.Globalization;
using Microsoft.Extensions.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Updates;
using Upline.Security.Cryptography;
using Upline.Security.Detection.Contracts;
using Upline.Security.Updates.Verification;

namespace Upline.Security.Updates.Core;

/// <summary>
/// Gestionnaire de mises à jour, indépendant de l'interface graphique. Chaque paquet suit le
/// pipeline obligatoire : disponibilité, manifeste signé, téléchargement, signature du paquet,
/// SHA-256, compatibilité, installation contrôlée, vérification de santé (autocontrôle EICAR),
/// validation, et retour arrière automatique en cas d'échec après installation.
/// V2.1 installe la base de signatures et les règles YARA ; les paquets « agent » et « moteur »
/// sont listés mais jamais installés.
/// </summary>
public sealed partial class UpdateService(
    IEnumerable<IUpdatableContent> contents,
    IUpdateStore store,
    IUpdateSettingsStore settings,
    IUpdateEventSink events,
    IUpdateFeedFactory feeds,
    UpdateEnvironment environment,
    IClock clock,
    ILogger<UpdateService> logger,
    TrustedKeyRing? keys = null) : IUpdateService, ISecurityModule, IDisposable
{
    public const string Id = "updates.core";
    public const string AutomaticActor = "Mises à jour automatiques";
    public const long MaxSignatureBytes = 16 * 1024;
    private static readonly TimeSpan Tick = TimeSpan.FromMinutes(5);

    private readonly Dictionary<UpdateType, IUpdatableContent> _contents = contents.ToDictionary(c => c.Type);
    private readonly TrustedKeyRing _keys = keys ?? TrustedPublisherKeys.Ring;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly CancellationTokenSource _stop = new();
    private Task? _loop;
    private string? _lastMessage;

    public string ModuleId => Id;

    public string Version => "2.1.0";

    public ModuleCategory Category => ModuleCategory.Updates;

    public bool IsBusy => _gate.CurrentCount == 0;

    public Task InitializeAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(environment.StagingDirectory);
        Directory.CreateDirectory(environment.BackupDirectory);
        _loop = Task.Run(() => LoopAsync(_stop.Token), CancellationToken.None);
        return Task.CompletedTask;
    }

    public async Task ShutdownAsync(CancellationToken cancellationToken)
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        if (_loop is not null)
        {
            try
            {
                await _loop.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
        }
    }

    public async Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken)
    {
        var current = await settings.GetAsync(cancellationToken).ConfigureAwait(false);
        if (_loop is { IsFaulted: true })
        {
            return new ModuleHealth(Id, Version, ModuleStatus.Faulted, clock.UtcNow, "Boucle de mises à jour automatiques arrêtée.");
        }

        var message = current.Source.Length == 0
            ? "Pipeline opérationnel ; aucune source de mise à jour configurée."
            : $"Source : {current.Source} ; mises à jour automatiques {(current.Automatic ? "activées" : "désactivées")}.";
        return new ModuleHealth(Id, Version, ModuleStatus.Healthy, clock.UtcNow, message);
    }

    public async Task<UpdateState> GetStateAsync(CancellationToken cancellationToken) =>
        new(
            environment.AgentVersion.ToString(3),
            Current(UpdateType.Signatures),
            Current(UpdateType.YaraRules),
            await settings.GetLastCheckAsync(cancellationToken).ConfigureAwait(false),
            await store.GetLastSuccessAsync(cancellationToken).ConfigureAwait(false));

    public async Task<UpdateOverviewDto> GetOverviewAsync(CancellationToken cancellationToken)
    {
        var state = await GetStateAsync(cancellationToken).ConfigureAwait(false);
        var current = await settings.GetAsync(cancellationToken).ConfigureAwait(false);
        var offered = await store.ListOfferedAsync(cancellationToken).ConfigureAwait(false);
        var history = await store.ListHistoryAsync(20, cancellationToken).ConfigureAwait(false);
        DateTime? next = current.Automatic && current.Source.Length > 0
            ? (state.LastCheckAt ?? clock.UtcNow) + TimeSpan.FromHours(current.CheckIntervalHours)
            : null;
        return new UpdateOverviewDto(state, current, Pending(offered), history, IsBusy, _lastMessage, next);
    }

    public async Task<UpdateSettingsDto> ConfigureAsync(UpdateSettingsDto requested, string requestedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(requested);
        var normalized = requested with { Source = (requested.Source ?? string.Empty).Trim() };
        var errors = normalized.Validate();
        if (errors.Count > 0)
        {
            throw new UplineValidationException(string.Join(" ", errors));
        }

        await settings.SaveAsync(normalized, requestedBy, cancellationToken).ConfigureAwait(false);
        return normalized;
    }

    public async Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken)
    {
        if (!await _gate.WaitAsync(0, cancellationToken).ConfigureAwait(false))
        {
            throw new UplineBusyException("Une recherche ou une installation de mise à jour est déjà en cours.");
        }

        try
        {
            return await CheckCoreAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<UpdateResult> ApplyAsync(Guid updateId, string requestedBy, CancellationToken cancellationToken)
    {
        if (!await _gate.WaitAsync(0, cancellationToken).ConfigureAwait(false))
        {
            throw new UplineBusyException("Une recherche ou une installation de mise à jour est déjà en cours.");
        }

        try
        {
            return await ApplyCoreAsync(updateId, requestedBy, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Cycle automatique : ne fait rien si l'option est désactivée, si aucune source n'est
    /// configurée ou si l'intervalle n'est pas écoulé (sauf <paramref name="force"/>).
    /// </summary>
    public async Task<IReadOnlyList<UpdateResult>> RunAutomaticCycleAsync(bool force, CancellationToken cancellationToken)
    {
        var current = await settings.GetAsync(cancellationToken).ConfigureAwait(false);
        if (!current.Automatic || current.Source.Length == 0)
        {
            return [];
        }

        var last = await settings.GetLastCheckAsync(cancellationToken).ConfigureAwait(false);
        if (!force && last is not null && clock.UtcNow - last.Value < TimeSpan.FromHours(current.CheckIntervalHours))
        {
            return [];
        }

        if (!await _gate.WaitAsync(0, cancellationToken).ConfigureAwait(false))
        {
            return [];
        }

        try
        {
            var check = await CheckCoreAsync(cancellationToken).ConfigureAwait(false);
            var results = new List<UpdateResult>();
            foreach (var update in check.Available.Where(u => u.IsSupported))
            {
                results.Add(await ApplyCoreAsync(update.Id, AutomaticActor, cancellationToken).ConfigureAwait(false));
            }

            return results;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        _gate.Dispose();
        _stop.Dispose();
    }

    private async Task<UpdateCheckResult> CheckCoreAsync(CancellationToken cancellationToken)
    {
        var current = await settings.GetAsync(cancellationToken).ConfigureAwait(false);
        var now = clock.UtcNow;
        if (current.Source.Length == 0)
        {
            return Remember(new UpdateCheckResult(now, string.Empty, [], "Aucune source de mise à jour configurée.", Succeeded: false));
        }

        var (manifest, step) = await ReadManifestAsync(current.Source, cancellationToken).ConfigureAwait(false);
        await settings.SetLastCheckAsync(now, cancellationToken).ConfigureAwait(false);
        if (manifest is null)
        {
            LogCheckFailed(logger, current.Source, step.Details);
            return Remember(new UpdateCheckResult(now, current.Source, [], step.Details, Succeeded: false));
        }

        // Pour chaque type, seule la version la plus récente est proposée.
        var newest = manifest.Packages
            .GroupBy(p => p.Type)
            .Select(g => g.OrderByDescending(p => p.Version, Comparer<string>.Create(PackageVerifier.CompareVersions)).First())
            .Where(IsNewer)
            .ToList();
        var stored = await store.SaveOfferedAsync(newest, now, cancellationToken).ConfigureAwait(false);
        var available = Pending(stored);
        var message = available.Count == 0
            ? "Aucune mise à jour disponible : les contenus installés sont à jour."
            : $"{available.Count} mise(s) à jour disponible(s).";
        if (available.Any(a => a.IsSupported))
        {
            await events.UpdatesAvailableAsync(available, cancellationToken).ConfigureAwait(false);
        }

        LogChecked(logger, current.Source, available.Count);
        return Remember(new UpdateCheckResult(now, current.Source, available, message));
    }

    private async Task<UpdateResult> ApplyCoreAsync(Guid updateId, string requestedBy, CancellationToken cancellationToken)
    {
        var package = await store.GetAsync(updateId, cancellationToken).ConfigureAwait(false)
            ?? throw new UplineValidationException("Mise à jour inconnue : lancez d'abord une recherche.");
        if (package.Status == UpdateStatus.Completed)
        {
            throw new UplineValidationException($"La mise à jour {package.Version} est déjà installée.");
        }

        var steps = new List<UpdateStepResult>();
        var from = Current(package.Type);
        var historyId = await store.StartHistoryAsync(package.Id, from, package.Version, clock.UtcNow, cancellationToken).ConfigureAwait(false);
        await store.SetStatusAsync(package.Id, UpdateStatus.Downloading, cancellationToken).ConfigureAwait(false);
        LogApplyStarted(logger, package.Type, package.Version, requestedBy);

        var status = await RunPipelineAsync(package, steps, cancellationToken).ConfigureAwait(false);
        var message = status switch
        {
            UpdateStatus.Completed => $"{Label(package.Type)} mise à jour : {from ?? "aucune"} → {package.Version}.",
            UpdateStatus.RolledBack => $"Échec après installation ({steps.Last(s => !s.Succeeded).Details}) : version {from ?? "précédente"} rétablie.",
            _ => $"Mise à jour refusée à l'étape « {StepLabel(steps.Last(s => !s.Succeeded).Step)} » : {steps.Last(s => !s.Succeeded).Details}",
        };

        var completedAt = clock.UtcNow;
        await store.RecordStepsAsync(package.Id, steps, completedAt, cancellationToken).ConfigureAwait(false);
        await store.SetStatusAsync(package.Id, status, cancellationToken).ConfigureAwait(false);
        await store.CompleteHistoryAsync(historyId, status, message, completedAt, cancellationToken).ConfigureAwait(false);
        await events.UpdateCompletedAsync(new UpdateCompletedEvent(package.Id, package.Type, from, package.Version, status, message), requestedBy, cancellationToken).ConfigureAwait(false);
        _lastMessage = message;
        LogApplyFinished(logger, package.Type, package.Version, status, message);
        return new UpdateResult(package.Id, status, message, steps);
    }

    private async Task<UpdateStatus> RunPipelineAsync(StoredUpdatePackage package, List<UpdateStepResult> steps, CancellationToken cancellationToken)
    {
        bool Fail(UpdatePipelineStep step, string details)
        {
            steps.Add(new UpdateStepResult(step, false, details));
            return false;
        }

        if (!_contents.TryGetValue(package.Type, out var content))
        {
            Fail(UpdatePipelineStep.Compatibility, $"{Label(package.Type)} : installation non prise en charge par {ProductInfo.ReleaseName}.");
            return UpdateStatus.Failed;
        }

        if (content.Unavailability is { } unavailable)
        {
            Fail(UpdatePipelineStep.Compatibility, unavailable);
            return UpdateStatus.Failed;
        }

        // 1-2. Disponibilité et manifeste : relus et revérifiés au moment de l'installation.
        var source = (await settings.GetAsync(cancellationToken).ConfigureAwait(false)).Source;
        var (manifest, manifestStep) = await ReadManifestAsync(source, cancellationToken).ConfigureAwait(false);
        if (manifest is null)
        {
            steps.Add(manifestStep);
            return UpdateStatus.Failed;
        }

        var entry = manifest.Packages.FirstOrDefault(p => p.Id == package.PackageId && p.Version == package.Version && p.Type == package.Type);
        if (entry is null || !Sha256FileHasher.HashesEqual(entry.Sha256, package.Sha256))
        {
            Fail(UpdatePipelineStep.Availability, "Paquet retiré de la source ou modifié depuis la recherche : relancez une recherche.");
            return UpdateStatus.Failed;
        }

        steps.Add(new UpdateStepResult(UpdatePipelineStep.Availability, true, $"Paquet {entry.Id} ({entry.Version}) proposé par {source}."));
        steps.Add(manifestStep);

        // 3. Téléchargement (taille bornée par le manifeste).
        byte[] data;
        byte[] signature;
        var feed = feeds.Create(source);
        try
        {
            data = await feed.ReadAsync(entry.File, entry.Size, cancellationToken).ConfigureAwait(false);
            signature = await feed.ReadAsync(entry.SignatureFile, MaxSignatureBytes, cancellationToken).ConfigureAwait(false);
        }
        catch (UpdateFeedException ex)
        {
            Fail(UpdatePipelineStep.Download, ex.Message);
            return UpdateStatus.Failed;
        }

        var staging = Path.Combine(environment.StagingDirectory, package.Id.ToString("N"));
        Directory.CreateDirectory(staging);
        try
        {
            await File.WriteAllBytesAsync(Path.Combine(staging, entry.File), data, cancellationToken).ConfigureAwait(false);
            steps.Add(new UpdateStepResult(UpdatePipelineStep.Download, true, $"{entry.File} : {data.Length.ToString("N0", CultureInfo.GetCultureInfo("fr-FR"))} octets reçus."));

            // 4-6. Signature, SHA-256, compatibilité.
            await store.SetStatusAsync(package.Id, UpdateStatus.Verifying, cancellationToken).ConfigureAwait(false);
            var sig = PackageVerifier.VerifySignature(entry, data, signature, _keys);
            steps.Add(sig);
            if (!sig.Succeeded)
            {
                return UpdateStatus.Failed;
            }

            var hash = PackageVerifier.VerifyHash(entry, data);
            steps.Add(hash);
            if (!hash.Succeeded)
            {
                return UpdateStatus.Failed;
            }

            var compatibility = PackageVerifier.CheckCompatibility(entry, environment.AgentVersion, content.EngineVersion, content.CurrentVersion);
            steps.Add(compatibility);
            if (!compatibility.Succeeded)
            {
                return UpdateStatus.Failed;
            }

            await store.SetStatusAsync(package.Id, UpdateStatus.Installing, cancellationToken).ConfigureAwait(false);
            return await InstallAsync(content, entry, data, signature, steps, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            TryDelete(staging);
        }
    }

    private async Task<UpdateStatus> InstallAsync(IUpdatableContent content, UpdateManifestEntry entry, byte[] data, byte[] signature, List<UpdateStepResult> steps, CancellationToken cancellationToken)
    {
        // 7. Installation contrôlée : analyse/compilation du candidat AVANT toute modification.
        PreparedContent prepared;
        try
        {
            prepared = content.Prepare(data);
        }
        catch (Exception ex) when (ex is FormatException or InvalidDataException or System.Text.Json.JsonException or InvalidOperationException)
        {
            steps.Add(new UpdateStepResult(UpdatePipelineStep.Installation, false, $"Contenu refusé avant activation : {ex.Message}"));
            return UpdateStatus.Failed;
        }

        if (!string.Equals(prepared.Version, entry.Version, StringComparison.Ordinal))
        {
            prepared.Discard();
            steps.Add(new UpdateStepResult(UpdatePipelineStep.Installation, false, $"Le contenu annonce la version {prepared.Version} au lieu de {entry.Version}."));
            return UpdateStatus.Failed;
        }

        var backup = Path.Combine(environment.BackupDirectory, content.Type.ToString());
        bool hadPrevious;
        prepared.Activate();
        try
        {
            hadPrevious = SignedContentLoader.Install(content.ContentDirectory, content.FileName, data, signature, backup);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            prepared.Revert();
            steps.Add(new UpdateStepResult(UpdatePipelineStep.Installation, false, $"Écriture impossible : {ex.Message}"));
            steps.Add(new UpdateStepResult(UpdatePipelineStep.Rollback, true, "Version précédente réactivée ; fichiers installés inchangés."));
            return UpdateStatus.RolledBack;
        }

        steps.Add(new UpdateStepResult(UpdatePipelineStep.Installation, true, $"Version {entry.Version} activée ; version précédente sauvegardée."));

        // 8. Vérification de santé : moteurs opérationnels et autocontrôle EICAR / échantillon sain.
        string? problem;
        try
        {
            problem = await prepared.VerifyHealthAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException)
        {
            problem = ex.Message;
        }

        // 9. Validation : la version active est bien celle du paquet.
        if (problem is null && !string.Equals(content.CurrentVersion, entry.Version, StringComparison.Ordinal))
        {
            problem = $"Version active {content.CurrentVersion ?? "?"} au lieu de {entry.Version}.";
            steps.Add(new UpdateStepResult(UpdatePipelineStep.Health, true, "Moteurs opérationnels."));
            steps.Add(new UpdateStepResult(UpdatePipelineStep.Validation, false, problem));
        }
        else if (problem is not null)
        {
            steps.Add(new UpdateStepResult(UpdatePipelineStep.Health, false, problem));
        }

        if (problem is not null)
        {
            // 10. Retour arrière : état actif ET fichiers installés rétablis.
            prepared.Revert();
            try
            {
                SignedContentLoader.RestoreBackup(content.ContentDirectory, content.FileName, backup, hadPrevious);
                steps.Add(new UpdateStepResult(UpdatePipelineStep.Rollback, true, $"Version {content.CurrentVersion ?? "précédente"} rétablie (mémoire et fichiers)."));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                steps.Add(new UpdateStepResult(UpdatePipelineStep.Rollback, false, $"Version précédente réactivée en mémoire, restauration des fichiers impossible : {ex.Message}. La copie intégrée sera vérifiée au prochain démarrage."));
            }

            return UpdateStatus.RolledBack;
        }

        steps.Add(new UpdateStepResult(UpdatePipelineStep.Health, true, "Moteurs opérationnels ; autocontrôle réussi (EICAR détecté, échantillon sain non détecté)."));
        steps.Add(new UpdateStepResult(UpdatePipelineStep.Validation, true, $"Version {entry.Version} active et persistée."));
        return UpdateStatus.Completed;
    }

    private async Task<(UpdateManifest? Manifest, UpdateStepResult Step)> ReadManifestAsync(string source, CancellationToken cancellationToken)
    {
        byte[] manifest;
        byte[] signature;
        try
        {
            var feed = feeds.Create(source);
            manifest = await feed.ReadAsync(UpdateManifest.FileName, UpdateManifest.MaxManifestBytes, cancellationToken).ConfigureAwait(false);
            signature = await feed.ReadAsync(UpdateManifest.SignatureFileName, MaxSignatureBytes, cancellationToken).ConfigureAwait(false);
        }
        catch (UpdateFeedException ex)
        {
            return (null, new UpdateStepResult(UpdatePipelineStep.Availability, false, ex.Message));
        }

        var verification = ManifestVerifier.Verify(manifest, signature, _keys, clock.UtcNow);
        return (verification.IsValid ? verification.Manifest : null, verification.Step);
    }

    private bool IsNewer(UpdateManifestEntry entry)
    {
        if (entry.Type == UpdateType.Agent)
        {
            return PackageVerifier.CompareVersions(entry.Version, environment.AgentVersion.ToString(3)) > 0;
        }

        var current = Current(entry.Type);
        return current is null || PackageVerifier.CompareVersions(entry.Version, current) > 0;
    }

    private List<UpdateInfo> Pending(IReadOnlyList<StoredUpdatePackage> offered) =>
        offered
            .Where(p => p.Status is not (UpdateStatus.Completed))
            .Where(p => IsNewer(new UpdateManifestEntry { Id = p.PackageId, Type = p.Type, Version = p.Version, File = p.FileName, Sha256 = p.Sha256 }))
            .GroupBy(p => p.Type)
            .Select(g => g.OrderByDescending(p => p.Version, Comparer<string>.Create(PackageVerifier.CompareVersions)).First())
            .OrderBy(p => p.Type)
            .Select(ToInfo)
            .ToList();

    private UpdateInfo ToInfo(StoredUpdatePackage p)
    {
        var supported = _contents.TryGetValue(p.Type, out var content);
        var note = !supported
            ? $"Installation non prise en charge par {ProductInfo.ReleaseName} (prévue avec l'installateur signé)."
            : content!.Unavailability ?? (p.Status is UpdateStatus.Failed or UpdateStatus.RolledBack ? "Dernière tentative en échec : voir l'historique." : null);
        return new UpdateInfo(p.Id, p.Type, p.Version, p.PublishedAt, p.SizeBytes, Current(p.Type), supported && content!.Unavailability is null, note);
    }

    private string? Current(UpdateType type) =>
        type == UpdateType.Agent ? environment.AgentVersion.ToString(3) : _contents.TryGetValue(type, out var c) ? c.CurrentVersion : null;

    private UpdateCheckResult Remember(UpdateCheckResult result)
    {
        _lastMessage = result.Message;
        return result;
    }

    private async Task LoopAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(Tick);
        try
        {
            do
            {
                try
                {
                    await RunAutomaticCycleAsync(force: false, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
#pragma warning disable CA1031 // Une erreur ponctuelle ne doit pas arrêter les mises à jour automatiques.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    _lastMessage = "Échec du cycle automatique : " + ex.Message;
                    LogAutomaticFailed(logger, ex);
                }
            }
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private static void TryDelete(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    public static string Label(UpdateType type) => type switch
    {
        UpdateType.Signatures => "Base de signatures",
        UpdateType.YaraRules => "Règles YARA",
        UpdateType.Engine => "Moteurs de détection",
        UpdateType.Agent => "Agent UPLINE SECURITY",
        _ => type.ToString(),
    };

    public static string StepLabel(UpdatePipelineStep step) => step switch
    {
        UpdatePipelineStep.Availability => "disponibilité",
        UpdatePipelineStep.Download => "téléchargement",
        UpdatePipelineStep.Manifest => "manifeste",
        UpdatePipelineStep.Signature => "signature",
        UpdatePipelineStep.Hash => "SHA-256",
        UpdatePipelineStep.Compatibility => "compatibilité",
        UpdatePipelineStep.Installation => "installation",
        UpdatePipelineStep.Health => "santé",
        UpdatePipelineStep.Validation => "validation",
        UpdatePipelineStep.Rollback => "retour arrière",
        _ => step.ToString(),
    };

    [LoggerMessage(Level = LogLevel.Information, Message = "Recherche de mises à jour sur {Source} : {Count} disponible(s)")]
    private static partial void LogChecked(ILogger logger, string source, int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Recherche de mises à jour impossible sur {Source} : {Reason}")]
    private static partial void LogCheckFailed(ILogger logger, string source, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "Installation de la mise à jour {Type} {Version} demandée par {RequestedBy}")]
    private static partial void LogApplyStarted(ILogger logger, UpdateType type, string version, string requestedBy);

    [LoggerMessage(Level = LogLevel.Information, Message = "Mise à jour {Type} {Version} : {Status} ({Message})")]
    private static partial void LogApplyFinished(ILogger logger, UpdateType type, string version, UpdateStatus status, string message);

    [LoggerMessage(Level = LogLevel.Error, Message = "Échec du cycle de mises à jour automatiques")]
    private static partial void LogAutomaticFailed(ILogger logger, Exception exception);
}
