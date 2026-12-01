namespace Upline.Security.Contracts.Ipc;

/// <summary>Codes d'erreur stables renvoyés par le service.</summary>
public static class ErrorCodes
{
    public const string UnsupportedProtocolVersion = "UNSUPPORTED_PROTOCOL_VERSION";
    public const string InvalidRequest = "INVALID_REQUEST";
    public const string UnknownOperation = "UNKNOWN_OPERATION";
    public const string InvalidPayload = "INVALID_PAYLOAD";
    public const string AccessDenied = "ACCESS_DENIED";
    public const string NotFound = "NOT_FOUND";
    public const string FeatureNotAvailable = "FEATURE_NOT_AVAILABLE";
    public const string Busy = "BUSY";

    /// <summary>La fonction existe mais n'est pas incluse dans l'édition sous licence du poste.</summary>
    public const string LicenseRequired = "LICENSE_REQUIRED";
    public const string InternalError = "INTERNAL_ERROR";
}
