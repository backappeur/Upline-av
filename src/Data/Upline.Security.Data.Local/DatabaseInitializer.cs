using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Upline.Security.Data.Local;

/// <summary>Création automatique de la base et application des migrations EF Core.</summary>
public static class DatabaseInitializer
{
    public static async Task<IReadOnlyList<string>> MigrateAsync(UplineDbContext context, CancellationToken cancellationToken)
    {
        var pending = (await context.Database.GetPendingMigrationsAsync(cancellationToken).ConfigureAwait(false)).ToList();
        await context.Database.MigrateAsync(cancellationToken).ConfigureAwait(false);

        // Journal WAL : meilleures performances en lecture concurrente et robustesse en cas de coupure.
        await context.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;", cancellationToken).ConfigureAwait(false);
        return pending;
    }

    /// <summary>Chaîne de connexion avec clés étrangères activées et cache privé.</summary>
    public static string BuildConnectionString(string databaseFile) =>
        new SqliteConnectionStringBuilder
        {
            DataSource = databaseFile,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            ForeignKeys = true,
            Pooling = true,
            DefaultTimeout = 30,
        }.ToString();

    public static DbContextOptionsBuilder Configure(DbContextOptionsBuilder builder, string databaseFile) =>
        builder.UseSqlite(BuildConnectionString(databaseFile), sqlite => sqlite.MigrationsAssembly(typeof(UplineDbContext).Assembly.FullName));
}
