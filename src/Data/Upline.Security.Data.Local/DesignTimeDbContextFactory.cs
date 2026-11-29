using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Upline.Security.Data.Local;

/// <summary>Utilisée uniquement par "dotnet ef" pour générer les migrations.</summary>
public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<UplineDbContext>
{
    public UplineDbContext CreateDbContext(string[] args)
    {
        var builder = new DbContextOptionsBuilder<UplineDbContext>();
        DatabaseInitializer.Configure(builder, Path.Combine(Path.GetTempPath(), "upline-design.db"));
        return new UplineDbContext(builder.Options);
    }
}
