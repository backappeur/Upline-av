using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Upline.Security.Data.Local.Migrations
{
    /// <inheritdoc />
    public partial class InitialFoundation : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ActivityLogs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Timestamp = table.Column<DateTime>(type: "TEXT", nullable: false),
                    Level = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Category = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    EventType = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    Message = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: false),
                    Source = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ActivityLogs", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "AppSettings",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Key = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    Value = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: false),
                    UpdatedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    UpdatedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AppSettings", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "AuditLogs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Timestamp = table.Column<DateTime>(type: "TEXT", nullable: false),
                    Actor = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    ActorSid = table.Column<string>(type: "TEXT", maxLength: 184, nullable: true),
                    ClientProcessId = table.Column<int>(type: "INTEGER", nullable: true),
                    Operation = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    Target = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: true),
                    Outcome = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    RequestId = table.Column<Guid>(type: "TEXT", nullable: true),
                    Details = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AuditLogs", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "EngineErrors",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ModuleId = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    ErrorCode = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    Message = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: false),
                    Details = table.Column<string>(type: "TEXT", maxLength: 16000, nullable: true),
                    OccurredAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_EngineErrors", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "EngineStates",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ModuleId = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    Version = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Status = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Message = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: false),
                    CheckedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    LastHealthyAt = table.Column<DateTime>(type: "TEXT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_EngineStates", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "Exclusions",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Kind = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Scope = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Value = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: false),
                    Reason = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true),
                    IsEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    CreatedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    CreatedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Exclusions", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "ProtectionSettings",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Component = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    IsEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    UpdatedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    UpdatedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ProtectionSettings", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "ScanJobs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ScanType = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Status = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Trigger = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    RequestedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    CreatedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    StartedAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    CompletedAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    FilesScanned = table.Column<long>(type: "INTEGER", nullable: false),
                    ThreatsFound = table.Column<int>(type: "INTEGER", nullable: false),
                    ErrorsCount = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScanJobs", x => x.Id);
                    table.CheckConstraint("CK_ScanJobs_Counters", "\"FilesScanned\" >= 0 AND \"ThreatsFound\" >= 0 AND \"ErrorsCount\" >= 0");
                });

            migrationBuilder.CreateTable(
                name: "ScanSettings",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ScanType = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    MaxFileSizeBytes = table.Column<long>(type: "INTEGER", nullable: false),
                    ScanArchives = table.Column<bool>(type: "INTEGER", nullable: false),
                    MaxCpuPercent = table.Column<int>(type: "INTEGER", nullable: false),
                    UpdatedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScanSettings", x => x.Id);
                    table.CheckConstraint("CK_ScanSettings_MaxCpuPercent", "\"MaxCpuPercent\" BETWEEN 1 AND 100");
                    table.CheckConstraint("CK_ScanSettings_MaxFileSizeBytes", "\"MaxFileSizeBytes\" >= 0");
                });

            migrationBuilder.CreateTable(
                name: "ScheduledTasks",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Name = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    TaskType = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    ScanType = table.Column<string>(type: "TEXT", maxLength: 32, nullable: true),
                    Recurrence = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    IsEnabled = table.Column<bool>(type: "INTEGER", nullable: false),
                    NextRunAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    LastRunAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    CreatedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScheduledTasks", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SecurityEvents",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Timestamp = table.Column<DateTime>(type: "TEXT", nullable: false),
                    EventType = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    Severity = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Description = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: false),
                    RelatedEntityId = table.Column<Guid>(type: "TEXT", nullable: true),
                    Source = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityEvents", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SignatureVersions",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Version = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    PublishedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    InstalledAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    SignatureCount = table.Column<long>(type: "INTEGER", nullable: false),
                    Sha256 = table.Column<string>(type: "TEXT", fixedLength: true, maxLength: 64, nullable: false),
                    IsActive = table.Column<bool>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SignatureVersions", x => x.Id);
                    table.CheckConstraint("CK_SignatureVersions_Count", "\"SignatureCount\" >= 0");
                    table.CheckConstraint("CK_SignatureVersions_Sha256", "(length(\"Sha256\") = 64 AND \"Sha256\" NOT GLOB '*[^0-9a-f]*')");
                });

            migrationBuilder.CreateTable(
                name: "ThreatDefinitions",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Name = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    Category = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Severity = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Description = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true),
                    CreatedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ThreatDefinitions", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "UpdatePackages",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    PackageId = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    Version = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    UpdateType = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Sha256 = table.Column<string>(type: "TEXT", fixedLength: true, maxLength: 64, nullable: false),
                    SizeBytes = table.Column<long>(type: "INTEGER", nullable: false),
                    PublishedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    ReceivedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    Status = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    StoredFileName = table.Column<string>(type: "TEXT", maxLength: 128, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UpdatePackages", x => x.Id);
                    table.CheckConstraint("CK_UpdatePackages_Sha256", "(length(\"Sha256\") = 64 AND \"Sha256\" NOT GLOB '*[^0-9a-f]*')");
                    table.CheckConstraint("CK_UpdatePackages_Size", "\"SizeBytes\" >= 0");
                });

            migrationBuilder.CreateTable(
                name: "YaraRuleSets",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    Name = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    Version = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    RuleCount = table.Column<int>(type: "INTEGER", nullable: false),
                    Sha256 = table.Column<string>(type: "TEXT", fixedLength: true, maxLength: 64, nullable: false),
                    InstalledAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    IsActive = table.Column<bool>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_YaraRuleSets", x => x.Id);
                    table.CheckConstraint("CK_YaraRuleSets_Count", "\"RuleCount\" >= 0");
                    table.CheckConstraint("CK_YaraRuleSets_Sha256", "(length(\"Sha256\") = 64 AND \"Sha256\" NOT GLOB '*[^0-9a-f]*')");
                });

            migrationBuilder.CreateTable(
                name: "ScannedFiles",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ScanJobId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FilePath = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: false),
                    Sha256 = table.Column<string>(type: "TEXT", fixedLength: true, maxLength: 64, nullable: true),
                    FileSize = table.Column<long>(type: "INTEGER", nullable: false),
                    Verdict = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    ErrorMessage = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true),
                    ScannedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScannedFiles", x => x.Id);
                    table.CheckConstraint("CK_ScannedFiles_FileSize", "\"FileSize\" >= 0");
                    table.CheckConstraint("CK_ScannedFiles_Sha256", "(\"Sha256\" IS NULL OR (length(\"Sha256\") = 64 AND \"Sha256\" NOT GLOB '*[^0-9a-f]*'))");
                    table.ForeignKey(
                        name: "FK_ScannedFiles_ScanJobs_ScanJobId",
                        column: x => x.ScanJobId,
                        principalTable: "ScanJobs",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ScanResults",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ScanJobId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Verdict = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    TotalBytes = table.Column<long>(type: "INTEGER", nullable: false),
                    DurationMs = table.Column<long>(type: "INTEGER", nullable: false),
                    EnginesUsed = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: false),
                    Notes = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true),
                    CreatedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScanResults", x => x.Id);
                    table.CheckConstraint("CK_ScanResults_Sizes", "\"TotalBytes\" >= 0 AND \"DurationMs\" >= 0");
                    table.ForeignKey(
                        name: "FK_ScanResults_ScanJobs_ScanJobId",
                        column: x => x.ScanJobId,
                        principalTable: "ScanJobs",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ScanTargets",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ScanJobId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Kind = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Path = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScanTargets", x => x.Id);
                    table.ForeignKey(
                        name: "FK_ScanTargets_ScanJobs_ScanJobId",
                        column: x => x.ScanJobId,
                        principalTable: "ScanJobs",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "UpdateHistory",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    UpdatePackageId = table.Column<Guid>(type: "TEXT", nullable: false),
                    FromVersion = table.Column<string>(type: "TEXT", maxLength: 64, nullable: true),
                    ToVersion = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    Status = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    StartedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    CompletedAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    Message = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UpdateHistory", x => x.Id);
                    table.ForeignKey(
                        name: "FK_UpdateHistory_UpdatePackages_UpdatePackageId",
                        column: x => x.UpdatePackageId,
                        principalTable: "UpdatePackages",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "UpdateVerification",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    UpdatePackageId = table.Column<Guid>(type: "TEXT", nullable: false),
                    Step = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Succeeded = table.Column<bool>(type: "INTEGER", nullable: false),
                    Details = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true),
                    VerifiedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_UpdateVerification", x => x.Id);
                    table.ForeignKey(
                        name: "FK_UpdateVerification_UpdatePackages_UpdatePackageId",
                        column: x => x.UpdatePackageId,
                        principalTable: "UpdatePackages",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "DetectionEngineResults",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ScannedFileId = table.Column<Guid>(type: "TEXT", nullable: false),
                    EngineId = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    EngineVersion = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Status = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    ThreatName = table.Column<string>(type: "TEXT", maxLength: 256, nullable: true),
                    ThreatCategory = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    ConfidenceScore = table.Column<double>(type: "REAL", nullable: false),
                    Severity = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Explanation = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: false),
                    AnalyzedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_DetectionEngineResults", x => x.Id);
                    table.CheckConstraint("CK_DetectionEngineResults_Confidence", "\"ConfidenceScore\" >= 0 AND \"ConfidenceScore\" <= 1");
                    table.ForeignKey(
                        name: "FK_DetectionEngineResults_ScannedFiles_ScannedFileId",
                        column: x => x.ScannedFileId,
                        principalTable: "ScannedFiles",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "ThreatEvents",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ScanJobId = table.Column<Guid>(type: "TEXT", nullable: true),
                    ScannedFileId = table.Column<Guid>(type: "TEXT", nullable: true),
                    ThreatDefinitionId = table.Column<Guid>(type: "TEXT", nullable: true),
                    ThreatName = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    Category = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Severity = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Status = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    ConfidenceScore = table.Column<double>(type: "REAL", nullable: false),
                    FilePath = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: false),
                    Sha256 = table.Column<string>(type: "TEXT", fixedLength: true, maxLength: 64, nullable: true),
                    Source = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    ActionTaken = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    DetectedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ThreatEvents", x => x.Id);
                    table.CheckConstraint("CK_ThreatEvents_Confidence", "\"ConfidenceScore\" >= 0 AND \"ConfidenceScore\" <= 1");
                    table.CheckConstraint("CK_ThreatEvents_Sha256", "(\"Sha256\" IS NULL OR (length(\"Sha256\") = 64 AND \"Sha256\" NOT GLOB '*[^0-9a-f]*'))");
                    table.ForeignKey(
                        name: "FK_ThreatEvents_ScanJobs_ScanJobId",
                        column: x => x.ScanJobId,
                        principalTable: "ScanJobs",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                    table.ForeignKey(
                        name: "FK_ThreatEvents_ScannedFiles_ScannedFileId",
                        column: x => x.ScannedFileId,
                        principalTable: "ScannedFiles",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                    table.ForeignKey(
                        name: "FK_ThreatEvents_ThreatDefinitions_ThreatDefinitionId",
                        column: x => x.ThreatDefinitionId,
                        principalTable: "ThreatDefinitions",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "QuarantineItems",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    ThreatEventId = table.Column<Guid>(type: "TEXT", nullable: true),
                    OriginalPath = table.Column<string>(type: "TEXT", maxLength: 2048, nullable: false),
                    StoredFileName = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    Sha256 = table.Column<string>(type: "TEXT", fixedLength: true, maxLength: 64, nullable: false),
                    FileSize = table.Column<long>(type: "INTEGER", nullable: false),
                    ThreatName = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    Status = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    CreatedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    UpdatedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_QuarantineItems", x => x.Id);
                    table.CheckConstraint("CK_QuarantineItems_FileSize", "\"FileSize\" >= 0");
                    table.CheckConstraint("CK_QuarantineItems_Sha256", "(length(\"Sha256\") = 64 AND \"Sha256\" NOT GLOB '*[^0-9a-f]*')");
                    table.ForeignKey(
                        name: "FK_QuarantineItems_ThreatEvents_ThreatEventId",
                        column: x => x.ThreatEventId,
                        principalTable: "ThreatEvents",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "QuarantineActions",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "TEXT", nullable: false),
                    QuarantineItemId = table.Column<Guid>(type: "TEXT", nullable: false),
                    ActionType = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Result = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    PerformedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    PerformedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                    Message = table.Column<string>(type: "TEXT", maxLength: 4000, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_QuarantineActions", x => x.Id);
                    table.ForeignKey(
                        name: "FK_QuarantineActions_QuarantineItems_QuarantineItemId",
                        column: x => x.QuarantineItemId,
                        principalTable: "QuarantineItems",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ActivityLogs_Category_Timestamp",
                table: "ActivityLogs",
                columns: new[] { "Category", "Timestamp" });

            migrationBuilder.CreateIndex(
                name: "IX_ActivityLogs_Timestamp",
                table: "ActivityLogs",
                column: "Timestamp");

            migrationBuilder.CreateIndex(
                name: "IX_AppSettings_Key",
                table: "AppSettings",
                column: "Key",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_AuditLogs_Actor_Timestamp",
                table: "AuditLogs",
                columns: new[] { "Actor", "Timestamp" });

            migrationBuilder.CreateIndex(
                name: "IX_AuditLogs_Timestamp",
                table: "AuditLogs",
                column: "Timestamp");

            migrationBuilder.CreateIndex(
                name: "IX_DetectionEngineResults_ScannedFileId_EngineId",
                table: "DetectionEngineResults",
                columns: new[] { "ScannedFileId", "EngineId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_EngineErrors_ModuleId_OccurredAt",
                table: "EngineErrors",
                columns: new[] { "ModuleId", "OccurredAt" });

            migrationBuilder.CreateIndex(
                name: "IX_EngineStates_ModuleId",
                table: "EngineStates",
                column: "ModuleId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Exclusions_Kind_Scope_Value",
                table: "Exclusions",
                columns: new[] { "Kind", "Scope", "Value" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ProtectionSettings_Component",
                table: "ProtectionSettings",
                column: "Component",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_QuarantineActions_QuarantineItemId_PerformedAt",
                table: "QuarantineActions",
                columns: new[] { "QuarantineItemId", "PerformedAt" });

            migrationBuilder.CreateIndex(
                name: "IX_QuarantineItems_CreatedAt",
                table: "QuarantineItems",
                column: "CreatedAt");

            migrationBuilder.CreateIndex(
                name: "IX_QuarantineItems_Status",
                table: "QuarantineItems",
                column: "Status");

            migrationBuilder.CreateIndex(
                name: "IX_QuarantineItems_StoredFileName",
                table: "QuarantineItems",
                column: "StoredFileName",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_QuarantineItems_ThreatEventId",
                table: "QuarantineItems",
                column: "ThreatEventId");

            migrationBuilder.CreateIndex(
                name: "IX_ScanJobs_CreatedAt",
                table: "ScanJobs",
                column: "CreatedAt");

            migrationBuilder.CreateIndex(
                name: "IX_ScanJobs_Status",
                table: "ScanJobs",
                column: "Status");

            migrationBuilder.CreateIndex(
                name: "IX_ScannedFiles_ScanJobId",
                table: "ScannedFiles",
                column: "ScanJobId");

            migrationBuilder.CreateIndex(
                name: "IX_ScannedFiles_Sha256",
                table: "ScannedFiles",
                column: "Sha256");

            migrationBuilder.CreateIndex(
                name: "IX_ScanResults_ScanJobId",
                table: "ScanResults",
                column: "ScanJobId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ScanSettings_ScanType",
                table: "ScanSettings",
                column: "ScanType",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ScanTargets_ScanJobId",
                table: "ScanTargets",
                column: "ScanJobId");

            migrationBuilder.CreateIndex(
                name: "IX_ScheduledTasks_IsEnabled_NextRunAt",
                table: "ScheduledTasks",
                columns: new[] { "IsEnabled", "NextRunAt" });

            migrationBuilder.CreateIndex(
                name: "IX_ScheduledTasks_Name",
                table: "ScheduledTasks",
                column: "Name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_SecurityEvents_Timestamp",
                table: "SecurityEvents",
                column: "Timestamp");

            migrationBuilder.CreateIndex(
                name: "IX_SignatureVersions_IsActive",
                table: "SignatureVersions",
                column: "IsActive");

            migrationBuilder.CreateIndex(
                name: "IX_SignatureVersions_Version",
                table: "SignatureVersions",
                column: "Version",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ThreatDefinitions_Name",
                table: "ThreatDefinitions",
                column: "Name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ThreatEvents_DetectedAt",
                table: "ThreatEvents",
                column: "DetectedAt");

            migrationBuilder.CreateIndex(
                name: "IX_ThreatEvents_ScanJobId",
                table: "ThreatEvents",
                column: "ScanJobId");

            migrationBuilder.CreateIndex(
                name: "IX_ThreatEvents_ScannedFileId",
                table: "ThreatEvents",
                column: "ScannedFileId");

            migrationBuilder.CreateIndex(
                name: "IX_ThreatEvents_Sha256",
                table: "ThreatEvents",
                column: "Sha256");

            migrationBuilder.CreateIndex(
                name: "IX_ThreatEvents_Status",
                table: "ThreatEvents",
                column: "Status");

            migrationBuilder.CreateIndex(
                name: "IX_ThreatEvents_ThreatDefinitionId",
                table: "ThreatEvents",
                column: "ThreatDefinitionId");

            migrationBuilder.CreateIndex(
                name: "IX_UpdateHistory_StartedAt",
                table: "UpdateHistory",
                column: "StartedAt");

            migrationBuilder.CreateIndex(
                name: "IX_UpdateHistory_UpdatePackageId",
                table: "UpdateHistory",
                column: "UpdatePackageId");

            migrationBuilder.CreateIndex(
                name: "IX_UpdatePackages_PackageId_Version",
                table: "UpdatePackages",
                columns: new[] { "PackageId", "Version" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_UpdateVerification_UpdatePackageId_Step",
                table: "UpdateVerification",
                columns: new[] { "UpdatePackageId", "Step" });

            migrationBuilder.CreateIndex(
                name: "IX_YaraRuleSets_Name_Version",
                table: "YaraRuleSets",
                columns: new[] { "Name", "Version" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ActivityLogs");

            migrationBuilder.DropTable(
                name: "AppSettings");

            migrationBuilder.DropTable(
                name: "AuditLogs");

            migrationBuilder.DropTable(
                name: "DetectionEngineResults");

            migrationBuilder.DropTable(
                name: "EngineErrors");

            migrationBuilder.DropTable(
                name: "EngineStates");

            migrationBuilder.DropTable(
                name: "Exclusions");

            migrationBuilder.DropTable(
                name: "ProtectionSettings");

            migrationBuilder.DropTable(
                name: "QuarantineActions");

            migrationBuilder.DropTable(
                name: "ScanResults");

            migrationBuilder.DropTable(
                name: "ScanSettings");

            migrationBuilder.DropTable(
                name: "ScanTargets");

            migrationBuilder.DropTable(
                name: "ScheduledTasks");

            migrationBuilder.DropTable(
                name: "SecurityEvents");

            migrationBuilder.DropTable(
                name: "SignatureVersions");

            migrationBuilder.DropTable(
                name: "UpdateHistory");

            migrationBuilder.DropTable(
                name: "UpdateVerification");

            migrationBuilder.DropTable(
                name: "YaraRuleSets");

            migrationBuilder.DropTable(
                name: "QuarantineItems");

            migrationBuilder.DropTable(
                name: "UpdatePackages");

            migrationBuilder.DropTable(
                name: "ThreatEvents");

            migrationBuilder.DropTable(
                name: "ScannedFiles");

            migrationBuilder.DropTable(
                name: "ThreatDefinitions");

            migrationBuilder.DropTable(
                name: "ScanJobs");
        }
    }
}
