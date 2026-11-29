namespace Upline.Security.Contracts.Protection;

/// <summary>Niveau global de protection, dérivé uniquement de l'état réel des modules.</summary>
public enum ProtectionLevel
{
    /// <summary>Aucun mécanisme de protection opérationnel.</summary>
    NotAvailable = 0,

    /// <summary>Certains mécanismes fonctionnent, d'autres non.</summary>
    Partial = 1,

    /// <summary>Tous les mécanismes requis sont opérationnels.</summary>
    Active = 2,
}

public enum ProtectionComponent
{
    RealtimeFileMonitoring = 0,
    RansomwareShield = 1,
    Amsi = 2,
    RemovableDrives = 3,
}
