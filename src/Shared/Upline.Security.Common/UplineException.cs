namespace Upline.Security.Common;

/// <summary>Exception de base du produit, porteuse d'un code d'erreur stable.</summary>
public class UplineException : Exception
{
    public UplineException()
        : this("UNKNOWN", "Erreur UPLINE SECURITY.")
    {
    }

    public UplineException(string message)
        : this("UNKNOWN", message)
    {
    }

    public UplineException(string message, Exception innerException)
        : this("UNKNOWN", message, innerException)
    {
    }

    public UplineException(string errorCode, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }

    public string ErrorCode { get; }
}

/// <summary>Fonctionnalité prévue dans une version ultérieure et non disponible.</summary>
public sealed class FeatureNotAvailableException : UplineException
{
    public FeatureNotAvailableException()
        : this("unknown", "?")
    {
    }

    public FeatureNotAvailableException(string message)
        : base("FEATURE_NOT_AVAILABLE", message)
    {
        Feature = "unknown";
        PlannedRelease = "?";
    }

    public FeatureNotAvailableException(string message, Exception innerException)
        : base("FEATURE_NOT_AVAILABLE", message, innerException)
    {
        Feature = "unknown";
        PlannedRelease = "?";
    }

    public FeatureNotAvailableException(string feature, string plannedRelease)
        : base("FEATURE_NOT_AVAILABLE", $"La fonctionnalité '{feature}' n'est pas disponible dans cette version (prévue : {plannedRelease}).")
    {
        Feature = feature;
        PlannedRelease = plannedRelease;
    }

    public string Feature { get; }

    public string PlannedRelease { get; }
}

/// <summary>Erreur de validation d'une entrée.</summary>
public sealed class UplineValidationException : UplineException
{
    public UplineValidationException()
        : base("VALIDATION_FAILED", "Entrée invalide.")
    {
    }

    public UplineValidationException(string message)
        : base("VALIDATION_FAILED", message)
    {
    }

    public UplineValidationException(string message, Exception innerException)
        : base("VALIDATION_FAILED", message, innerException)
    {
    }
}

/// <summary>Opération refusée car une opération du même type est déjà en cours.</summary>
public sealed class UplineBusyException : UplineException
{
    public UplineBusyException()
        : base("BUSY", "Opération déjà en cours.")
    {
    }

    public UplineBusyException(string message)
        : base("BUSY", message)
    {
    }

    public UplineBusyException(string message, Exception innerException)
        : base("BUSY", message, innerException)
    {
    }
}
