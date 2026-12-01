using System.Globalization;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Management;
using Upline.Security.Contracts.Quarantine;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Contracts.Updates;

namespace Upline.Security.Agent.Management;

/// <summary>
/// Exécute une commande de la console. Chaque commande se traduit par une ou plusieurs opérations
/// locales de la liste blanche (<see cref="ManagementCommands"/>). Il n'existe aucune commande
/// d'exécution de programme, de script ou de PowerShell.
/// </summary>
public sealed class CommandExecutor(LocalOperations operations, IClock clock)
{
    public static IReadOnlyList<string> SupportedCommands(LocalOperations operations)
    {
        ArgumentNullException.ThrowIfNull(operations);
        return ManagementCommands.All.Where(c => RequiredOperations(c).All(operations.IsAvailable)).ToList();
    }

    private static string[] RequiredOperations(string command) => command switch
    {
        ManagementCommands.QuickScan or ManagementCommands.FullScan => [Operations.ScanStart],
        ManagementCommands.CancelScan => [Operations.HealthGet, Operations.ScanCancel],
        ManagementCommands.CheckUpdates => [Operations.UpdatesCheck],
        ManagementCommands.InstallUpdates => [Operations.UpdatesCheck, Operations.UpdatesApply],
        ManagementCommands.QuarantineRestore => [Operations.QuarantineRestore],
        ManagementCommands.QuarantineDelete => [Operations.QuarantineDelete],
        _ => ["<inconnu>"],
    };

    public async Task<CommandResultRequest> ExecuteAsync(ManagementCommand command, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (!ManagementCommands.IsKnown(command.Command) || !SupportedCommands(operations).Contains(command.Command))
        {
            return Fail(ErrorCodes.UnknownOperation, "Commande inconnue ou non prise en charge par cet agent.");
        }

        if (command.ExpiresAt <= clock.UtcNow)
        {
            return Fail("EXPIRED", "Commande expirée avant d'atteindre le poste.");
        }

        if (ManagementCommands.RequiresQuarantineItem(command.Command) && command.QuarantineItemId is null)
        {
            return Fail(ErrorCodes.InvalidPayload, "Élément de quarantaine manquant.");
        }

        return command.Command switch
        {
            ManagementCommands.QuickScan => await StartScanAsync(ScanType.Quick, cancellationToken).ConfigureAwait(false),
            ManagementCommands.FullScan => await StartScanAsync(ScanType.Full, cancellationToken).ConfigureAwait(false),
            ManagementCommands.CancelScan => await CancelScanAsync(cancellationToken).ConfigureAwait(false),
            ManagementCommands.CheckUpdates => await CheckUpdatesAsync(cancellationToken).ConfigureAwait(false),
            ManagementCommands.InstallUpdates => await InstallUpdatesAsync(cancellationToken).ConfigureAwait(false),
            ManagementCommands.QuarantineRestore => await QuarantineAsync(Operations.QuarantineRestore, command.QuarantineItemId!.Value, cancellationToken).ConfigureAwait(false),
            ManagementCommands.QuarantineDelete => await QuarantineAsync(Operations.QuarantineDelete, command.QuarantineItemId!.Value, cancellationToken).ConfigureAwait(false),
            _ => Fail(ErrorCodes.UnknownOperation, "Commande inconnue."),
        };
    }

    private async Task<CommandResultRequest> StartScanAsync(ScanType type, CancellationToken cancellationToken)
    {
        var result = await operations.SendAsync<ScanProgress>(Operations.ScanStart, new ScanRequest(type), cancellationToken).ConfigureAwait(false);
        return result.Success && result.Value is not null
            ? Ok(string.Create(CultureInfo.InvariantCulture, $"Analyse {(type == ScanType.Full ? "complète" : "rapide")} démarrée ({result.Value.ScanId:D})."))
            : Fail(result.ErrorCode, result.Message);
    }

    private async Task<CommandResultRequest> CancelScanAsync(CancellationToken cancellationToken)
    {
        var health = await operations.SendAsync<HealthReport>(Operations.HealthGet, null, cancellationToken).ConfigureAwait(false);
        if (health.Value?.ActiveScan is not { IsFinished: false } active)
        {
            return Fail(ErrorCodes.NotFound, "Aucune analyse en cours sur ce poste.");
        }

        var result = await operations.SendRawAsync(Operations.ScanCancel, new ScanIdRequest(active.ScanId), cancellationToken).ConfigureAwait(false);
        return result.Success ? Ok("Analyse annulée.") : Fail(result.ErrorCode, result.Message);
    }

    private async Task<CommandResultRequest> CheckUpdatesAsync(CancellationToken cancellationToken)
    {
        var result = await operations.SendAsync<UpdateCheckResult>(Operations.UpdatesCheck, null, cancellationToken).ConfigureAwait(false);
        if (!result.Success || result.Value is null)
        {
            return Fail(result.ErrorCode, result.Message);
        }

        return result.Value.Succeeded
            ? Ok(result.Value.Available.Count == 0
                ? "Bases à jour."
                : string.Create(CultureInfo.InvariantCulture, $"{result.Value.Available.Count} mise(s) à jour disponible(s) : {string.Join(", ", result.Value.Available.Select(u => u.Version))}."))
            : Fail("UPDATE_CHECK_FAILED", result.Value.Message);
    }

    private async Task<CommandResultRequest> InstallUpdatesAsync(CancellationToken cancellationToken)
    {
        var check = await operations.SendAsync<UpdateCheckResult>(Operations.UpdatesCheck, null, cancellationToken).ConfigureAwait(false);
        if (!check.Success || check.Value is null || !check.Value.Succeeded)
        {
            return Fail(check.ErrorCode ?? "UPDATE_CHECK_FAILED", check.Value?.Message ?? check.Message);
        }

        var installable = check.Value.Available.Where(u => u.IsSupported).ToList();
        if (installable.Count == 0)
        {
            return Ok("Bases déjà à jour.");
        }

        var lines = new List<string>();
        var allOk = true;
        foreach (var update in installable)
        {
            var apply = await operations.SendAsync<UpdateResult>(Operations.UpdatesApply, new UpdateApplyRequest(update.Id), cancellationToken).ConfigureAwait(false);
            var ok = apply.Success && apply.Value?.Succeeded == true;
            allOk &= ok;
            lines.Add($"{update.Type} {update.Version} : {(ok ? "installée" : apply.Value?.Message ?? apply.Message ?? "échec")}");
        }

        var message = string.Join(" ; ", lines);
        return allOk ? Ok(message) : Fail("UPDATE_FAILED", message);
    }

    private async Task<CommandResultRequest> QuarantineAsync(string operation, Guid itemId, CancellationToken cancellationToken)
    {
        // Pas de « Force » à distance : un fichier toujours détecté n'est jamais restauré depuis la console.
        var result = await operations.SendAsync<QuarantineOperationResult>(operation, new QuarantineItemRequest(itemId, Force: false), cancellationToken).ConfigureAwait(false);
        if (!result.Success || result.Value is null)
        {
            return Fail(result.ErrorCode, result.Message);
        }

        return result.Value.Succeeded ? Ok(result.Value.Message) : Fail(result.Value.RequiresConfirmation ? "STILL_DETECTED" : "QUARANTINE_FAILED", result.Value.Message);
    }

    private CommandResultRequest Ok(string message) => new(true, null, PolicyApplier.Truncate(message), clock.UtcNow);

    private CommandResultRequest Fail(string? code, string? message) =>
        new(false, code ?? ErrorCodes.InternalError, PolicyApplier.Truncate(message ?? "Échec."), clock.UtcNow);
}
