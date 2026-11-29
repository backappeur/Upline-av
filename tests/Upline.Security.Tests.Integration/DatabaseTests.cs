using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Upline.Security.Contracts.Logging;
using Upline.Security.Data.Local;
using Upline.Security.Data.Models;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Tests.Integration;

public sealed class DatabaseTests : IDisposable
{
    private readonly string _dbFile = Path.Combine(Path.GetTempPath(), "upline-tests", $"db-{Guid.NewGuid():N}.db");

    public DatabaseTests() => Directory.CreateDirectory(Path.GetDirectoryName(_dbFile)!);

    private UplineDbContext Create()
    {
        var builder = new DbContextOptionsBuilder<UplineDbContext>();
        DatabaseInitializer.Configure(builder, _dbFile);
        return new UplineDbContext(builder.Options);
    }

    public static readonly string[] ExpectedTables =
    [
        "AppSettings", "ProtectionSettings", "ScanSettings", "Exclusions", "ScheduledTasks",
        "ScanJobs", "ScanTargets", "ScanResults", "ScannedFiles",
        "ThreatEvents", "DetectionEngineResults", "ThreatDefinitions",
        "QuarantineItems", "QuarantineActions",
        "EngineStates", "SignatureVersions", "YaraRuleSets", "EngineErrors",
        "UpdatePackages", "UpdateHistory", "UpdateVerification",
        "ActivityLogs", "SecurityEvents", "AuditLogs",
    ];

    [Fact]
    public async Task Migrations_create_every_table_automatically()
    {
        await using var db = Create();
        var applied = await DatabaseInitializer.MigrateAsync(db, CancellationToken.None);
        Assert.Equal(2, applied.Count);

        var tables = await db.Database.SqlQueryRaw<string>("SELECT name AS \"Value\" FROM sqlite_master WHERE type = 'table'").ToListAsync();
        foreach (var table in ExpectedTables)
        {
            Assert.Contains(table, tables);
        }

        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
    }

    [Fact]
    public async Task Model_has_no_changes_missing_from_migrations()
    {
        await using var db = Create();
        Assert.False(db.Database.HasPendingModelChanges(), "Le modèle EF Core diffère de la dernière migration : créer une migration.");
    }

    [Fact]
    public async Task Migrating_twice_is_idempotent()
    {
        await using (var db = Create())
        {
            await DatabaseInitializer.MigrateAsync(db, CancellationToken.None);
        }

        await using (var db = Create())
        {
            Assert.Empty(await DatabaseInitializer.MigrateAsync(db, CancellationToken.None));
        }
    }

    [Fact]
    public async Task Dates_are_stored_and_read_as_utc()
    {
        await using var db = Create();
        await DatabaseInitializer.MigrateAsync(db, CancellationToken.None);
        var local = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Local);
        db.ActivityLogs.Add(new ActivityLog { Timestamp = local, Level = LogLevelKind.Information, Category = LogCategory.Service, EventType = "Test", Message = "m", Source = "t" });
        await db.SaveChangesAsync();

        await using var read = Create();
        var entry = await read.ActivityLogs.SingleAsync();
        Assert.Equal(DateTimeKind.Utc, entry.Timestamp.Kind);
        Assert.Equal(local.ToUniversalTime(), entry.Timestamp);
    }

    [Fact]
    public async Task Invalid_sha256_is_rejected_by_constraint()
    {
        await using var db = Create();
        await DatabaseInitializer.MigrateAsync(db, CancellationToken.None);
        db.SignatureVersions.Add(new SignatureVersion { Version = "1", Sha256 = new string('Z', 64), InstalledAt = DateTime.UtcNow, PublishedAt = DateTime.UtcNow });
        var ex = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
        Assert.IsType<SqliteException>(ex.InnerException);
    }

    [Fact]
    public async Task Confidence_outside_zero_one_is_rejected()
    {
        await using var db = Create();
        await DatabaseInitializer.MigrateAsync(db, CancellationToken.None);
        db.ThreatEvents.Add(new ThreatEvent { ThreatName = "EICAR", FilePath = "/tmp/x", ConfidenceScore = 1.5, Status = DetectionStatus.Detected, DetectedAt = DateTime.UtcNow });
        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
    }

    [Fact]
    public async Task Foreign_keys_are_enforced()
    {
        await using var db = Create();
        await DatabaseInitializer.MigrateAsync(db, CancellationToken.None);
        db.ScanTargets.Add(new ScanTarget { ScanJobId = Guid.NewGuid(), Path = "/tmp" });
        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
    }

    [Fact]
    public async Task Quarantine_history_cannot_be_lost_by_deleting_item()
    {
        await using var db = Create();
        await DatabaseInitializer.MigrateAsync(db, CancellationToken.None);
        var item = new QuarantineItemRecord { OriginalPath = "/tmp/a", StoredFileName = "q1", Sha256 = new string('a', 64), ThreatName = "EICAR-Test-File", CreatedAt = DateTime.UtcNow, UpdatedAt = DateTime.UtcNow };
        item.Actions.Add(new QuarantineAction { PerformedBy = "SYSTEM", PerformedAt = DateTime.UtcNow });
        db.QuarantineItems.Add(item);
        await db.SaveChangesAsync();

        await using var db2 = Create();
        db2.QuarantineItems.Remove(await db2.QuarantineItems.SingleAsync());
        await Assert.ThrowsAsync<DbUpdateException>(() => db2.SaveChangesAsync());
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        foreach (var file in new[] { _dbFile, _dbFile + "-wal", _dbFile + "-shm" })
        {
            try
            {
                File.Delete(file);
            }
            catch (IOException)
            {
            }
        }
    }
}
