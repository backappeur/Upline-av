using Microsoft.EntityFrameworkCore;
using Upline.Security.Console.Server.Data;
using Upline.Security.Console.Server.Security;

namespace Upline.Security.Console.Server.Services;

/// <summary>Création ou migration de la base, groupe par défaut et premier compte administrateur.</summary>
public sealed partial class ConsoleBootstrapper(IDbContextFactory<ConsoleDbContext> factory, ConsoleOptions options, TimeProvider time, ILogger<ConsoleBootstrapper> logger)
{
    public const string DefaultAdminName = "admin";
    public const string InitialPasswordFile = "initial-admin-password.txt";

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        await db.Database.MigrateAsync(cancellationToken);
        var now = time.GetUtcNow().UtcDateTime;

        if (!await db.Groups.AnyAsync(g => g.IsDefault, cancellationToken))
        {
            db.Groups.Add(new DeviceGroup { Id = Guid.NewGuid(), Name = "Postes de travail", Description = "Groupe par défaut des nouveaux postes.", IsDefault = true, CreatedAt = now });
        }

        if (!await db.Users.AnyAsync(cancellationToken))
        {
            // Premier démarrage : mot de passe aléatoire écrit dans le dossier de données (réservé aux
            // administrateurs du serveur), à changer obligatoirement à la première connexion.
            var password = GeneratePassword();
            db.Users.Add(new ConsoleUser
            {
                Id = Guid.NewGuid(),
                UserName = DefaultAdminName,
                PasswordHash = PasswordHasher.Hash(password),
                Role = ConsoleRole.Administrator,
                CreatedAt = now,
                MustChangePassword = true,
                SecurityStamp = Secrets.NewSecret(),
            });
            var file = Path.Combine(options.ResolveDataRoot(), InitialPasswordFile);
            await File.WriteAllTextAsync(file, $"Compte : {DefaultAdminName}{Environment.NewLine}Mot de passe initial : {password}{Environment.NewLine}À changer à la première connexion. Supprimez ensuite ce fichier.{Environment.NewLine}", cancellationToken);
            LogInitialAdmin(logger, file);
        }

        await db.SaveChangesAsync(cancellationToken);
    }

    /// <summary>Réinitialise le mot de passe d'un compte (ligne de commande, sur le serveur).</summary>
    public async Task<string?> ResetPasswordAsync(string userName, CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        var user = await db.Users.FirstOrDefaultAsync(u => u.UserName == userName, cancellationToken);
        if (user is null)
        {
            return null;
        }

        var password = GeneratePassword();
        user.PasswordHash = PasswordHasher.Hash(password);
        user.MustChangePassword = true;
        user.IsDisabled = false;
        user.LockedUntil = null;
        user.FailedAttempts = 0;
        user.SecurityStamp = Secrets.NewSecret();
        db.Audit.Add(new AuditEntry { At = time.GetUtcNow().UtcDateTime, Actor = "serveur", Action = "user.reset-password", Target = user.UserName, Details = "Réinitialisation en ligne de commande." });
        await db.SaveChangesAsync(cancellationToken);
        return password;
    }

    internal static string GeneratePassword()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        var chars = System.Security.Cryptography.RandomNumberGenerator.GetItems<char>(alphabet, 20);
        // Garantit les familles exigées par la règle de complexité.
        return new string(chars) + "-7";
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Compte administrateur initial créé. Mot de passe dans : {File}")]
    private static partial void LogInitialAdmin(ILogger logger, string file);
}

/// <summary>Maintenance périodique : expiration des commandes, conservation limitée de l'historique.</summary>
public sealed partial class ConsoleMaintenance(IDbContextFactory<ConsoleDbContext> factory, ConsoleOptions options, TimeProvider time, ILogger<ConsoleMaintenance> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                await Task.Delay(TimeSpan.FromMinutes(5), time, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // La maintenance ne doit jamais arrêter la console.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogMaintenanceFailed(logger, ex);
                await Task.Delay(TimeSpan.FromMinutes(5), time, stoppingToken);
            }
        }
    }

    public async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var cutoff = now.AddDays(-options.RetentionDays);
        await using var db = await factory.CreateDbContextAsync(cancellationToken);
        await db.Commands.Where(c => c.Status == Contracts.Management.ManagementCommandStatus.Pending && c.ExpiresAt <= now)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.Status, Contracts.Management.ManagementCommandStatus.Expired).SetProperty(c => c.CompletedAt, now), cancellationToken);
        await db.Commands.Where(c => c.CreatedAt < cutoff).ExecuteDeleteAsync(cancellationToken);
        await db.Threats.Where(t => t.DetectedAt < cutoff).ExecuteDeleteAsync(cancellationToken);
        await db.Audit.Where(a => a.At < cutoff).ExecuteDeleteAsync(cancellationToken);
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Maintenance de la console en échec")]
    private static partial void LogMaintenanceFailed(ILogger logger, Exception exception);
}
