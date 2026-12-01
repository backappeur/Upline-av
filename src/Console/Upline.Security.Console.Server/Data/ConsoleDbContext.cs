using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Upline.Security.Console.Server.Data;

public sealed class ConsoleDbContext(DbContextOptions<ConsoleDbContext> options) : DbContext(options)
{
    public DbSet<Device> Devices => Set<Device>();

    public DbSet<DeviceGroup> Groups => Set<DeviceGroup>();

    public DbSet<Policy> Policies => Set<Policy>();

    public DbSet<DeviceThreat> Threats => Set<DeviceThreat>();

    public DbSet<ConsoleCommand> Commands => Set<ConsoleCommand>();

    public DbSet<EnrollmentToken> EnrollmentTokens => Set<EnrollmentToken>();

    public DbSet<ConsoleUser> Users => Set<ConsoleUser>();

    public DbSet<AuditEntry> Audit => Set<AuditEntry>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);

        modelBuilder.Entity<Device>(e =>
        {
            e.Property(d => d.MachineName).HasMaxLength(255);
            e.Property(d => d.SecretHash).HasMaxLength(64);
            e.Property(d => d.ProtectionLevel).HasConversion<string>().HasMaxLength(32);
            e.HasIndex(d => d.MachineName);
            e.HasIndex(d => d.LastSeenAt);
            e.HasOne(d => d.Group).WithMany().HasForeignKey(d => d.GroupId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<DeviceGroup>(e =>
        {
            e.Property(g => g.Name).HasMaxLength(100);
            e.HasIndex(g => g.Name).IsUnique();
            e.HasOne(g => g.Policy).WithMany().HasForeignKey(g => g.PolicyId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<Policy>(e =>
        {
            e.Property(p => p.Name).HasMaxLength(100);
            e.HasIndex(p => p.Name).IsUnique();
        });

        modelBuilder.Entity<DeviceThreat>(e =>
        {
            e.HasIndex(t => new { t.DeviceId, t.ThreatId }).IsUnique();
            e.HasIndex(t => t.DetectedAt);
            e.Property(t => t.Category).HasConversion<string>().HasMaxLength(32);
            e.Property(t => t.Severity).HasConversion<string>().HasMaxLength(32);
            e.Property(t => t.Status).HasConversion<string>().HasMaxLength(32);
            e.HasOne(t => t.Device).WithMany().HasForeignKey(t => t.DeviceId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ConsoleCommand>(e =>
        {
            e.Property(c => c.Command).HasMaxLength(64);
            e.Property(c => c.Status).HasConversion<string>().HasMaxLength(32);
            e.HasIndex(c => new { c.DeviceId, c.Status });
            e.HasIndex(c => c.CreatedAt);
            e.HasOne(c => c.Device).WithMany().HasForeignKey(c => c.DeviceId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<EnrollmentToken>(e =>
        {
            e.HasIndex(t => t.TokenHash).IsUnique();
            e.HasOne(t => t.Group).WithMany().HasForeignKey(t => t.GroupId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<ConsoleUser>(e =>
        {
            e.Property(u => u.UserName).HasMaxLength(64).UseCollation("NOCASE");
            e.HasIndex(u => u.UserName).IsUnique();
            e.Property(u => u.Role).HasConversion<string>().HasMaxLength(32);
        });

        modelBuilder.Entity<AuditEntry>(e => e.HasIndex(a => a.At));

        // SQLite ne conserve pas le type de date : toutes les dates relues sont marquées UTC
        // (sinon l'interface les interpréterait comme des heures locales).
        var utc = new Microsoft.EntityFrameworkCore.Storage.ValueConversion.ValueConverter<DateTime, DateTime>(v => v, v => DateTime.SpecifyKind(v, DateTimeKind.Utc));
        var utcNullable = new Microsoft.EntityFrameworkCore.Storage.ValueConversion.ValueConverter<DateTime?, DateTime?>(v => v, v => v.HasValue ? DateTime.SpecifyKind(v.Value, DateTimeKind.Utc) : v);
        foreach (var property in modelBuilder.Model.GetEntityTypes().SelectMany(t => t.GetProperties()))
        {
            if (property.ClrType == typeof(DateTime))
            {
                property.SetValueConverter(utc);
            }
            else if (property.ClrType == typeof(DateTime?))
            {
                property.SetValueConverter(utcNullable);
            }
        }
    }
}

/// <summary>Pour <c>dotnet ef migrations add</c>.</summary>
public sealed class DesignTimeConsoleDbContextFactory : IDesignTimeDbContextFactory<ConsoleDbContext>
{
    public ConsoleDbContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<ConsoleDbContext>().UseSqlite("Data Source=design-time.db").Options);
}
