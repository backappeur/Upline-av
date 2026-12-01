using Upline.Security.Console.Server.Data;
using Upline.Security.Console.Server.Services;
using Upline.Security.Contracts.Management;
using Upline.Security.Contracts.Protection;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Console.Server.Endpoints;

public sealed record LoginRequest(string UserName, string Password);

public sealed record SessionDto(string UserName, ConsoleRole Role, bool MustChangePassword, string ConsoleName, string Version);

public sealed record ChangePasswordRequest(string CurrentPassword, string NewPassword);

public sealed record DeviceRowDto(
    Guid Id,
    string MachineName,
    Guid? GroupId,
    string? GroupName,
    DeviceHealth Health,
    IReadOnlyList<string> Reasons,
    DateTime? LastSeenAt,
    string AgentVersion,
    string? OsName,
    string? OsVersion,
    ProtectionLevel? ProtectionLevel,
    bool RealtimeEnabled,
    string? SignaturesVersion,
    DateTime? SignaturesPublishedAt,
    int ActiveThreats,
    int ThreatsTotal,
    int QuarantineCount,
    DateTime? LastScanAt,
    bool ScanRunning,
    string? PolicyName,
    int? PolicyRevision,
    int? AppliedPolicyRevision,
    bool PolicyHasErrors,
    DateTime EnrolledAt,
    string? LastAddress);

public sealed record DeviceDetailDto(DeviceRowDto Device, DeviceReport? Report, IReadOnlyList<ThreatDto> Threats, IReadOnlyList<CommandDto> Commands);

public sealed record ThreatDto(
    long Id,
    Guid DeviceId,
    string MachineName,
    DateTime DetectedAt,
    string ThreatName,
    ThreatCategory Category,
    ThreatSeverity Severity,
    DetectionStatus Status,
    string FilePath,
    double ConfidenceScore,
    string ActionTaken,
    bool IsActive);

public sealed record CommandDto(
    Guid Id,
    Guid DeviceId,
    string MachineName,
    string Command,
    string? Target,
    ManagementCommandStatus Status,
    string CreatedBy,
    DateTime CreatedAt,
    DateTime ExpiresAt,
    DateTime? SentAt,
    DateTime? CompletedAt,
    string? ResultCode,
    string? ResultMessage);

public sealed record CreateCommandRequest(IReadOnlyList<Guid> DeviceIds, string Command, Guid? QuarantineItemId = null, string? Target = null);

public sealed record OverviewDto(
    string ConsoleName,
    int Devices,
    int Online,
    int Offline,
    int Ok,
    int Attention,
    int Threat,
    int RealtimeEnabled,
    int SignaturesUpToDate,
    int ActiveThreats,
    int Threats7Days,
    int QuarantinedFiles,
    int PendingCommands,
    IReadOnlyList<CountDto> SignatureVersions,
    IReadOnlyList<CountDto> AgentVersions,
    IReadOnlyList<CountDto> ReasonCounts,
    IReadOnlyList<DayCountDto> ThreatsPerDay,
    IReadOnlyList<ThreatDto> RecentThreats,
    IReadOnlyList<CommandDto> RecentCommands,
    IReadOnlyList<DeviceRowDto> AtRisk);

public sealed record CountDto(string Label, int Count);

public sealed record DayCountDto(DateOnly Day, int Count);

public sealed record GroupDto(Guid Id, string Name, string? Description, Guid? PolicyId, string? PolicyName, bool IsDefault, int DeviceCount);

public sealed record SaveGroupRequest(string Name, string? Description, Guid? PolicyId);

public sealed record MoveDeviceRequest(Guid GroupId);

public sealed record PolicyDto(
    Guid Id,
    string Name,
    string? Description,
    int Revision,
    ScheduledScanPolicy? ScheduledScan,
    UpdatePolicy? Updates,
    DateTime UpdatedAt,
    string UpdatedBy,
    int GroupCount,
    int DeviceCount,
    int DevicesCompliant);

public sealed record SavePolicyRequest(string Name, string? Description, ScheduledScanPolicy? ScheduledScan, UpdatePolicy? Updates);

public sealed record EnrollmentTokenDto(Guid Id, string Name, string Prefix, Guid? GroupId, string? GroupName, DateTime CreatedAt, DateTime ExpiresAt, int MaxUses, int Uses, bool IsRevoked, bool IsUsable, string CreatedBy);

public sealed record CreateEnrollmentTokenRequest(string Name, Guid? GroupId, int ValidDays, int MaxUses);

/// <param name="Token">Affiché une seule fois : seule son empreinte est conservée.</param>
public sealed record CreatedEnrollmentTokenDto(EnrollmentTokenDto Info, string Token, string ConsoleUrl);

public sealed record UserDto(Guid Id, string UserName, ConsoleRole Role, DateTime CreatedAt, DateTime? LastLoginAt, bool IsDisabled, bool IsLocked, bool MustChangePassword);

public sealed record CreateUserRequest(string UserName, string Password, ConsoleRole Role);

public sealed record AuditDto(long Id, DateTime At, string Actor, string Action, string? Target, string? Details, string? RemoteAddress, bool Success);

public sealed record PageDto<T>(IReadOnlyList<T> Items, int Total, int Page, int PageSize);

public sealed record ErrorDto(string Error, string Message);
