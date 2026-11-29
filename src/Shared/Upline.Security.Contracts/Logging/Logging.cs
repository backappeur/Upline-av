namespace Upline.Security.Contracts.Logging;

public enum LogLevelKind
{
    Debug = 0,
    Information = 1,
    Warning = 2,
    Error = 3,
    Critical = 4,
}

public enum LogCategory
{
    Application = 0,
    Security = 1,
    Detection = 2,
    Scan = 3,
    Update = 4,
    Quarantine = 5,
    Service = 6,
    Error = 7,
    Audit = 8,
    Communication = 9,
    Configuration = 10,
}

public enum AuditOutcome
{
    Allowed = 0,
    Denied = 1,
    Succeeded = 2,
    Failed = 3,
}
