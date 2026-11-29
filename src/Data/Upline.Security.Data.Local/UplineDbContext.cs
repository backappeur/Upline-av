using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Upline.Security.Data.Models;

namespace Upline.Security.Data.Local;

/// <summary>
/// Base locale SQLite d'UPLINE SECURITY. Conventions : GUID, dates UTC, SHA-256 en
/// 64 caractères hexadécimaux minuscules, tailles en Int64, énumérations stockées en texte.
/// </summary>
public sealed class UplineDbContext(DbContextOptions<UplineDbContext> options) : DbContext(options)
{
    private const int PathLength = 2048;
    private const int NameLength = 256;
    private const int MessageLength = 4000;
    private const int EnumLength = 32;

    // Configuration
    public DbSet<AppSetting> AppSettings => Set<AppSetting>();

    public DbSet<ProtectionSetting> ProtectionSettings => Set<ProtectionSetting>();

    public DbSet<ScanSetting> ScanSettings => Set<ScanSetting>();

    public DbSet<Exclusion> Exclusions => Set<Exclusion>();

    public DbSet<ScheduledTask> ScheduledTasks => Set<ScheduledTask>();

    // Analyses
    public DbSet<ScanJob> ScanJobs => Set<ScanJob>();

    public DbSet<ScanTarget> ScanTargets => Set<ScanTarget>();

    public DbSet<ScanResult> ScanResults => Set<ScanResult>();

    public DbSet<ScannedFile> ScannedFiles => Set<ScannedFile>();

    // Détection
    public DbSet<ThreatEvent> ThreatEvents => Set<ThreatEvent>();

    public DbSet<DetectionEngineResult> DetectionEngineResults => Set<DetectionEngineResult>();

    public DbSet<ThreatDefinition> ThreatDefinitions => Set<ThreatDefinition>();

    // Quarantaine
    public DbSet<QuarantineItemRecord> QuarantineItems => Set<QuarantineItemRecord>();

    public DbSet<QuarantineAction> QuarantineActions => Set<QuarantineAction>();

    // Moteurs
    public DbSet<EngineState> EngineStates => Set<EngineState>();

    public DbSet<SignatureVersion> SignatureVersions => Set<SignatureVersion>();

    public DbSet<YaraRuleSet> YaraRuleSets => Set<YaraRuleSet>();

    public DbSet<EngineError> EngineErrors => Set<EngineError>();

    // Mises à jour
    public DbSet<UpdatePackage> UpdatePackages => Set<UpdatePackage>();

    public DbSet<UpdateHistoryEntry> UpdateHistory => Set<UpdateHistoryEntry>();

    public DbSet<UpdateVerification> UpdateVerification => Set<UpdateVerification>();

    // Journalisation
    public DbSet<ActivityLog> ActivityLogs => Set<ActivityLog>();

    public DbSet<SecurityEvent> SecurityEvents => Set<SecurityEvent>();

    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        configurationBuilder.Properties<Enum>().HaveConversion<string>().HaveMaxLength(EnumLength);
        configurationBuilder.Properties<DateTime>().HaveConversion<UtcDateTimeConverter>();
        configurationBuilder.Properties<DateTime?>().HaveConversion<NullableUtcDateTimeConverter>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ConfigureConfiguration(modelBuilder);
        ConfigureScans(modelBuilder);
        ConfigureDetection(modelBuilder);
        ConfigureQuarantine(modelBuilder);
        ConfigureEngines(modelBuilder);
        ConfigureUpdates(modelBuilder);
        ConfigureLogs(modelBuilder);
    }

    private static void ConfigureConfiguration(ModelBuilder b)
    {
        b.Entity<AppSetting>(e =>
        {
            e.ToTable("AppSettings");
            e.Property(x => x.Key).HasMaxLength(128).IsRequired();
            e.Property(x => x.Value).HasMaxLength(MessageLength).IsRequired();
            e.Property(x => x.UpdatedBy).HasMaxLength(NameLength).IsRequired();
            e.HasIndex(x => x.Key).IsUnique();
        });

        b.Entity<ProtectionSetting>(e =>
        {
            e.ToTable("ProtectionSettings");
            e.Property(x => x.UpdatedBy).HasMaxLength(NameLength).IsRequired();
            e.HasIndex(x => x.Component).IsUnique();
        });

        b.Entity<ScanSetting>(e =>
        {
            e.ToTable("ScanSettings", t =>
            {
                t.HasCheckConstraint("CK_ScanSettings_MaxCpuPercent", "\"MaxCpuPercent\" BETWEEN 1 AND 100");
                t.HasCheckConstraint("CK_ScanSettings_MaxFileSizeBytes", "\"MaxFileSizeBytes\" >= 0");
            });
            e.HasIndex(x => x.ScanType).IsUnique();
        });

        b.Entity<Exclusion>(e =>
        {
            e.ToTable("Exclusions");
            e.Property(x => x.Value).HasMaxLength(PathLength).IsRequired();
            e.Property(x => x.Reason).HasMaxLength(MessageLength);
            e.Property(x => x.CreatedBy).HasMaxLength(NameLength).IsRequired();
            e.HasIndex(x => new { x.Kind, x.Scope, x.Value }).IsUnique();
        });

        b.Entity<ScheduledTask>(e =>
        {
            e.ToTable("ScheduledTasks");
            e.Property(x => x.Name).HasMaxLength(NameLength).IsRequired();
            e.Property(x => x.Recurrence).HasMaxLength(NameLength).IsRequired();
            e.HasIndex(x => x.Name).IsUnique();
            e.HasIndex(x => new { x.IsEnabled, x.NextRunAt });
        });
    }

    private static void ConfigureScans(ModelBuilder b)
    {
        b.Entity<ScanJob>(e =>
        {
            e.ToTable("ScanJobs", t =>
            {
                t.HasCheckConstraint("CK_ScanJobs_Counters", "\"FilesScanned\" >= 0 AND \"ThreatsFound\" >= 0 AND \"ErrorsCount\" >= 0");
                t.HasCheckConstraint("CK_ScanJobs_V2Counters", "\"SuspiciousFound\" >= 0 AND \"BytesScanned\" >= 0");
            });
            e.Property(x => x.RequestedBy).HasMaxLength(NameLength).IsRequired();
            e.HasIndex(x => x.CreatedAt);
            e.HasIndex(x => x.Status);
            e.HasMany(x => x.Targets).WithOne(x => x.ScanJob).HasForeignKey(x => x.ScanJobId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Files).WithOne(x => x.ScanJob).HasForeignKey(x => x.ScanJobId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne(x => x.Result).WithOne(x => x.ScanJob).HasForeignKey<ScanResult>(x => x.ScanJobId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<ScanTarget>(e =>
        {
            e.ToTable("ScanTargets");
            e.Property(x => x.Path).HasMaxLength(PathLength).IsRequired();
        });

        b.Entity<ScanResult>(e =>
        {
            e.ToTable("ScanResults", t =>
            {
                t.HasCheckConstraint("CK_ScanResults_Sizes", "\"TotalBytes\" >= 0 AND \"DurationMs\" >= 0");
            });
            e.Property(x => x.EnginesUsed).HasMaxLength(MessageLength).IsRequired();
            e.Property(x => x.Notes).HasMaxLength(MessageLength);
            e.Property(x => x.SignaturesVersion).HasMaxLength(NameLength);
            e.HasIndex(x => x.ScanJobId).IsUnique();
        });

        b.Entity<ScannedFile>(e =>
        {
            e.ToTable("ScannedFiles", t =>
            {
                t.HasCheckConstraint("CK_ScannedFiles_FileSize", "\"FileSize\" >= 0");
                t.HasCheckConstraint("CK_ScannedFiles_Sha256", Sha256Check("Sha256", nullable: true));
            });
            e.Property(x => x.FilePath).HasMaxLength(PathLength).IsRequired();
            Sha256Column(e.Property(x => x.Sha256));
            e.Property(x => x.ErrorMessage).HasMaxLength(MessageLength);
            e.Property(x => x.Reasons).HasMaxLength(MessageLength);
            e.HasIndex(x => x.ScanJobId);
            e.HasIndex(x => x.Sha256);
            e.HasMany(x => x.EngineResults).WithOne(x => x.ScannedFile).HasForeignKey(x => x.ScannedFileId).OnDelete(DeleteBehavior.Cascade);
        });
    }

    private static void ConfigureDetection(ModelBuilder b)
    {
        b.Entity<ThreatDefinition>(e =>
        {
            e.ToTable("ThreatDefinitions");
            e.Property(x => x.Name).HasMaxLength(NameLength).IsRequired();
            e.Property(x => x.Description).HasMaxLength(MessageLength);
            e.HasIndex(x => x.Name).IsUnique();
        });

        b.Entity<ThreatEvent>(e =>
        {
            e.ToTable("ThreatEvents", t =>
            {
                t.HasCheckConstraint("CK_ThreatEvents_Confidence", "\"ConfidenceScore\" >= 0 AND \"ConfidenceScore\" <= 1");
                t.HasCheckConstraint("CK_ThreatEvents_Sha256", Sha256Check("Sha256", nullable: true));
            });
            e.Property(x => x.ThreatName).HasMaxLength(NameLength).IsRequired();
            e.Property(x => x.FilePath).HasMaxLength(PathLength).IsRequired();
            Sha256Column(e.Property(x => x.Sha256));
            e.HasIndex(x => x.DetectedAt);
            e.HasIndex(x => x.Sha256);
            e.HasIndex(x => x.Status);
            e.HasOne(x => x.ScanJob).WithMany().HasForeignKey(x => x.ScanJobId).OnDelete(DeleteBehavior.SetNull);
            e.HasOne(x => x.ScannedFile).WithMany().HasForeignKey(x => x.ScannedFileId).OnDelete(DeleteBehavior.SetNull);
            e.HasOne(x => x.ThreatDefinition).WithMany().HasForeignKey(x => x.ThreatDefinitionId).OnDelete(DeleteBehavior.SetNull);
        });

        b.Entity<DetectionEngineResult>(e =>
        {
            e.ToTable("DetectionEngineResults", t =>
            {
                t.HasCheckConstraint("CK_DetectionEngineResults_Confidence", "\"ConfidenceScore\" >= 0 AND \"ConfidenceScore\" <= 1");
            });
            e.Property(x => x.EngineId).HasMaxLength(64).IsRequired();
            e.Property(x => x.EngineVersion).HasMaxLength(32).IsRequired();
            e.Property(x => x.ThreatName).HasMaxLength(NameLength);
            e.Property(x => x.Explanation).HasMaxLength(MessageLength).IsRequired();
            e.HasIndex(x => new { x.ScannedFileId, x.EngineId }).IsUnique();
        });
    }

    private static void ConfigureQuarantine(ModelBuilder b)
    {
        b.Entity<QuarantineItemRecord>(e =>
        {
            e.ToTable("QuarantineItems", t =>
            {
                t.HasCheckConstraint("CK_QuarantineItems_Sha256", Sha256Check("Sha256", nullable: false));
                t.HasCheckConstraint("CK_QuarantineItems_FileSize", "\"FileSize\" >= 0");
            });
            e.Property(x => x.OriginalPath).HasMaxLength(PathLength).IsRequired();
            e.Property(x => x.StoredFileName).HasMaxLength(128).IsRequired();
            Sha256Column(e.Property(x => x.Sha256)).IsRequired();
            e.Property(x => x.ThreatName).HasMaxLength(NameLength).IsRequired();
            e.HasIndex(x => x.StoredFileName).IsUnique();
            e.HasIndex(x => x.Status);
            e.HasIndex(x => x.CreatedAt);
            e.HasOne(x => x.ThreatEvent).WithMany().HasForeignKey(x => x.ThreatEventId).OnDelete(DeleteBehavior.SetNull);

            // L'historique de quarantaine ne doit jamais disparaître avec l'élément.
            e.HasMany(x => x.Actions).WithOne(x => x.QuarantineItem).HasForeignKey(x => x.QuarantineItemId).OnDelete(DeleteBehavior.Restrict);
        });

        b.Entity<QuarantineAction>(e =>
        {
            e.ToTable("QuarantineActions");
            e.Property(x => x.PerformedBy).HasMaxLength(NameLength).IsRequired();
            e.Property(x => x.Message).HasMaxLength(MessageLength);
            e.HasIndex(x => new { x.QuarantineItemId, x.PerformedAt });
        });
    }

    private static void ConfigureEngines(ModelBuilder b)
    {
        b.Entity<EngineState>(e =>
        {
            e.ToTable("EngineStates");
            e.Property(x => x.ModuleId).HasMaxLength(64).IsRequired();
            e.Property(x => x.Version).HasMaxLength(32).IsRequired();
            e.Property(x => x.Message).HasMaxLength(MessageLength).IsRequired();
            e.HasIndex(x => x.ModuleId).IsUnique();
        });

        b.Entity<SignatureVersion>(e =>
        {
            e.ToTable("SignatureVersions", t =>
            {
                t.HasCheckConstraint("CK_SignatureVersions_Sha256", Sha256Check("Sha256", nullable: false));
                t.HasCheckConstraint("CK_SignatureVersions_Count", "\"SignatureCount\" >= 0");
            });
            e.Property(x => x.Version).HasMaxLength(64).IsRequired();
            Sha256Column(e.Property(x => x.Sha256)).IsRequired();
            e.HasIndex(x => x.Version).IsUnique();
            e.HasIndex(x => x.IsActive);
        });

        b.Entity<YaraRuleSet>(e =>
        {
            e.ToTable("YaraRuleSets", t =>
            {
                t.HasCheckConstraint("CK_YaraRuleSets_Sha256", Sha256Check("Sha256", nullable: false));
                t.HasCheckConstraint("CK_YaraRuleSets_Count", "\"RuleCount\" >= 0");
            });
            e.Property(x => x.Name).HasMaxLength(NameLength).IsRequired();
            e.Property(x => x.Version).HasMaxLength(64).IsRequired();
            Sha256Column(e.Property(x => x.Sha256)).IsRequired();
            e.HasIndex(x => new { x.Name, x.Version }).IsUnique();
        });

        b.Entity<EngineError>(e =>
        {
            e.ToTable("EngineErrors");
            e.Property(x => x.ModuleId).HasMaxLength(64).IsRequired();
            e.Property(x => x.ErrorCode).HasMaxLength(64).IsRequired();
            e.Property(x => x.Message).HasMaxLength(MessageLength).IsRequired();
            e.Property(x => x.Details).HasMaxLength(16000);
            e.HasIndex(x => new { x.ModuleId, x.OccurredAt });
        });
    }

    private static void ConfigureUpdates(ModelBuilder b)
    {
        b.Entity<UpdatePackage>(e =>
        {
            e.ToTable("UpdatePackages", t =>
            {
                t.HasCheckConstraint("CK_UpdatePackages_Sha256", Sha256Check("Sha256", nullable: false));
                t.HasCheckConstraint("CK_UpdatePackages_Size", "\"SizeBytes\" >= 0");
            });
            e.Property(x => x.PackageId).HasMaxLength(128).IsRequired();
            e.Property(x => x.Version).HasMaxLength(64).IsRequired();
            Sha256Column(e.Property(x => x.Sha256)).IsRequired();
            e.Property(x => x.StoredFileName).HasMaxLength(128);
            e.HasIndex(x => new { x.PackageId, x.Version }).IsUnique();
            e.HasMany(x => x.Verifications).WithOne(x => x.UpdatePackage).HasForeignKey(x => x.UpdatePackageId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<UpdateHistoryEntry>(e =>
        {
            e.ToTable("UpdateHistory");
            e.Property(x => x.FromVersion).HasMaxLength(64);
            e.Property(x => x.ToVersion).HasMaxLength(64).IsRequired();
            e.Property(x => x.Message).HasMaxLength(MessageLength);
            e.HasIndex(x => x.StartedAt);
            e.HasOne(x => x.UpdatePackage).WithMany().HasForeignKey(x => x.UpdatePackageId).OnDelete(DeleteBehavior.Restrict);
        });

        b.Entity<UpdateVerification>(e =>
        {
            e.ToTable("UpdateVerification");
            e.Property(x => x.Details).HasMaxLength(MessageLength);
            e.HasIndex(x => new { x.UpdatePackageId, x.Step });
        });
    }

    private static void ConfigureLogs(ModelBuilder b)
    {
        b.Entity<ActivityLog>(e =>
        {
            e.ToTable("ActivityLogs");
            e.Property(x => x.EventType).HasMaxLength(64).IsRequired();
            e.Property(x => x.Message).HasMaxLength(MessageLength).IsRequired();
            e.Property(x => x.Source).HasMaxLength(128).IsRequired();
            e.HasIndex(x => x.Timestamp);
            e.HasIndex(x => new { x.Category, x.Timestamp });
        });

        b.Entity<SecurityEvent>(e =>
        {
            e.ToTable("SecurityEvents");
            e.Property(x => x.EventType).HasMaxLength(64).IsRequired();
            e.Property(x => x.Description).HasMaxLength(MessageLength).IsRequired();
            e.Property(x => x.Source).HasMaxLength(128).IsRequired();
            e.HasIndex(x => x.Timestamp);
        });

        b.Entity<AuditLog>(e =>
        {
            e.ToTable("AuditLogs");
            e.Property(x => x.Actor).HasMaxLength(NameLength).IsRequired();
            e.Property(x => x.ActorSid).HasMaxLength(184);
            e.Property(x => x.Operation).HasMaxLength(64).IsRequired();
            e.Property(x => x.Target).HasMaxLength(PathLength);
            e.Property(x => x.Details).HasMaxLength(MessageLength);
            e.HasIndex(x => x.Timestamp);
            e.HasIndex(x => new { x.Actor, x.Timestamp });
        });
    }

    private static PropertyBuilder<T> Sha256Column<T>(PropertyBuilder<T> property) =>
        property.HasMaxLength(64).IsFixedLength();

    /// <summary>Contrainte SQLite : 64 caractères hexadécimaux minuscules.</summary>
    private static string Sha256Check(string column, bool nullable)
    {
        var rule = $"(length(\"{column}\") = 64 AND \"{column}\" NOT GLOB '*[^0-9a-f]*')";
        return nullable ? $"(\"{column}\" IS NULL OR {rule})" : rule;
    }
}

/// <summary>Garantit que toutes les dates lues et écrites sont en UTC.</summary>
public sealed class UtcDateTimeConverter() : ValueConverter<DateTime, DateTime>(
    v => v.Kind == DateTimeKind.Utc ? v : v.ToUniversalTime(),
    v => DateTime.SpecifyKind(v, DateTimeKind.Utc));

public sealed class NullableUtcDateTimeConverter() : ValueConverter<DateTime?, DateTime?>(
    v => v.HasValue ? (v.Value.Kind == DateTimeKind.Utc ? v.Value : v.Value.ToUniversalTime()) : v,
    v => v.HasValue ? DateTime.SpecifyKind(v.Value, DateTimeKind.Utc) : v);
