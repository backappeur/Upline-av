namespace Upline.Security.Contracts.Ipc;

/// <summary>
/// Liste fermée des opérations autorisées. Aucune opération d'exécution de commandes,
/// de scripts ou de PowerShell n'existe et le serveur rejette tout nom absent de cette liste.
/// </summary>
public static class Operations
{
    public const string HealthGet = "health.get";
    public const string ScanStart = "scan.start";
    public const string ScanCancel = "scan.cancel";
    public const string ScanProgress = "scan.progress";
    public const string ThreatsList = "threats.list";
    public const string QuarantineList = "quarantine.list";
    public const string QuarantineRestore = "quarantine.restore";
    public const string QuarantineDelete = "quarantine.delete";
    public const string ProtectionGet = "protection.get";
    public const string ProtectionUpdate = "protection.update";
    public const string UpdatesCheck = "updates.check";
    public const string UpdatesApply = "updates.apply";
    public const string LogsQuery = "logs.query";
    public const string ScansList = "scans.list";
    public const string ScansReport = "scans.report";
    public const string ScheduleGet = "schedule.get";
    public const string ScheduleUpdate = "schedule.update";
    public const string UpdatesGet = "updates.get";
    public const string UpdatesConfigure = "updates.configure";
    public const string ScheduleCreate = "schedule.create";
    public const string ScheduleDelete = "schedule.delete";
    public const string ExclusionsList = "exclusions.list";
    public const string ExclusionsAdd = "exclusions.add";
    public const string ExclusionsUpdate = "exclusions.update";
    public const string ExclusionsRemove = "exclusions.remove";
}

/// <summary>Niveau de privilège requis pour une opération.</summary>
public enum OperationAccessLevel
{
    /// <summary>Lecture d'état : tout utilisateur local authentifié.</summary>
    Read = 0,

    /// <summary>Action non destructive : tout utilisateur local authentifié, auditée.</summary>
    Operate = 1,

    /// <summary>Action sensible : administrateur avec jeton élevé, auditée.</summary>
    Administer = 2,
}

public sealed record OperationDescriptor(string Name, OperationAccessLevel Permission);

public static class OperationCatalog
{
    public static IReadOnlyDictionary<string, OperationDescriptor> All { get; } =
        new OperationDescriptor[]
        {
            new(Operations.HealthGet, OperationAccessLevel.Read),
            new(Operations.ScanStart, OperationAccessLevel.Operate),
            new(Operations.ScanCancel, OperationAccessLevel.Operate),
            new(Operations.ScanProgress, OperationAccessLevel.Read),
            new(Operations.ThreatsList, OperationAccessLevel.Read),
            new(Operations.QuarantineList, OperationAccessLevel.Read),
            new(Operations.QuarantineRestore, OperationAccessLevel.Administer),
            new(Operations.QuarantineDelete, OperationAccessLevel.Administer),
            new(Operations.ProtectionGet, OperationAccessLevel.Read),
            new(Operations.ProtectionUpdate, OperationAccessLevel.Administer),
            new(Operations.UpdatesCheck, OperationAccessLevel.Operate),
            new(Operations.UpdatesApply, OperationAccessLevel.Administer),
            new(Operations.LogsQuery, OperationAccessLevel.Read),
            new(Operations.ScansList, OperationAccessLevel.Read),
            new(Operations.ScansReport, OperationAccessLevel.Read),
            new(Operations.ScheduleGet, OperationAccessLevel.Read),
            new(Operations.ScheduleUpdate, OperationAccessLevel.Administer),
            new(Operations.UpdatesGet, OperationAccessLevel.Read),
            new(Operations.UpdatesConfigure, OperationAccessLevel.Administer),
            new(Operations.ScheduleCreate, OperationAccessLevel.Administer),
            new(Operations.ScheduleDelete, OperationAccessLevel.Administer),
            new(Operations.ExclusionsList, OperationAccessLevel.Read),
            new(Operations.ExclusionsAdd, OperationAccessLevel.Administer),
            new(Operations.ExclusionsUpdate, OperationAccessLevel.Administer),
            new(Operations.ExclusionsRemove, OperationAccessLevel.Administer),
        }.ToDictionary(d => d.Name, StringComparer.Ordinal);

    public static bool TryGet(string? operation, out OperationDescriptor descriptor)
    {
        if (operation is not null && All.TryGetValue(operation, out var found))
        {
            descriptor = found;
            return true;
        }

        descriptor = null!;
        return false;
    }
}
