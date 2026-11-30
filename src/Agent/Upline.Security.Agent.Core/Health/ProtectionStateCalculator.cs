using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;

namespace Upline.Security.Agent.Core.Health;

/// <summary>
/// Dérive l'état de protection exclusivement de la santé réelle des modules.
/// Une protection n'est "Active" que si son module ET les moteurs de détection requis sont sains.
/// Un module « Degraded » fonctionne avec une couverture réduite : il reste compté comme actif,
/// avec son message d'avertissement. « Disabled » (désactivé par un administrateur) ne l'est jamais.
/// </summary>
public static class ProtectionStateCalculator
{
    public static IReadOnlyDictionary<ProtectionComponent, string> ComponentModules { get; } = new Dictionary<ProtectionComponent, string>
    {
        [ProtectionComponent.RealtimeFileMonitoring] = "protection.realtime",
        [ProtectionComponent.RansomwareShield] = "protection.ransomware",
        [ProtectionComponent.Amsi] = "platform.amsi",
        [ProtectionComponent.RemovableDrives] = "protection.removable",
    };

    /// <summary>Moteurs indispensables à toute protection effective.</summary>
    public static IReadOnlyList<string> RequiredDetectionModules { get; } = ["detection.core", "detection.sha256", "detection.signatures", "detection.scoring"];

    public static ProtectionState Compute(IReadOnlyList<ModuleHealthDto> modules)
    {
        ArgumentNullException.ThrowIfNull(modules);
        var byId = modules.ToDictionary(m => m.ModuleId, StringComparer.Ordinal);
        var detectionReady = RequiredDetectionModules.All(id => byId.TryGetValue(id, out var m) && m.Status == ModuleStatus.Healthy);

        var components = ComponentModules.Select(pair =>
        {
            byId.TryGetValue(pair.Value, out var module);
            var status = module?.Status ?? ModuleStatus.Unavailable;
            var running = status is ModuleStatus.Healthy or ModuleStatus.Degraded;
            var enabled = running && detectionReady;
            var message = module is null
                ? "Module absent."
                : enabled ? (status == ModuleStatus.Healthy ? "Opérationnel." : module.Message)
                : running ? "Moteurs de détection indisponibles."
                : module.Message;
            return new ProtectionComponentState(pair.Key, pair.Value, status, enabled, message, module?.PlannedRelease);
        }).ToList();

        var active = components.Count(c => c.IsEnabled);
        var level = active == 0 ? ProtectionLevel.NotAvailable
            : active == components.Count ? ProtectionLevel.Active
            : ProtectionLevel.Partial;
        return new ProtectionState(level, components);
    }
}
