using System.Globalization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Upline.Security.Console.Server.Data;
using Upline.Security.Console.Server.Security;
using Upline.Security.Console.Server.Services;
using Upline.Security.Contracts.Management;

namespace Upline.Security.Console.Server.Endpoints;

/// <summary>API de l'interface d'administration (/api/admin/v1). Lecture : tout compte ; modification : administrateurs.</summary>
public static class AdminEndpoints
{
    public const int MaxLoginAttempts = 5;
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    public static void MapAdminApi(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/admin/v1");

        api.MapPost("/auth/login", LoginAsync).RequireRateLimiting(RateLimits.Login);
        api.MapPost("/auth/logout", async (HttpContext ctx) =>
        {
            await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return Results.NoContent();
        });

        var read = api.MapGroup(string.Empty).RequireAuthorization();
        var admin = api.MapGroup(string.Empty).RequireAuthorization(ConsoleClaims.AdministratorPolicy);

        read.MapGet("/auth/me", GetSessionAsync);
        read.MapPost("/auth/password", ChangePasswordAsync);

        read.MapGet("/overview", (FleetQueries q, CancellationToken ct) => q.GetOverviewAsync(ct));
        read.MapGet("/devices", GetDevicesAsync);
        read.MapGet("/devices/{id:guid}", GetDeviceAsync);
        admin.MapPut("/devices/{id:guid}/group", MoveDeviceAsync);
        admin.MapPost("/devices/{id:guid}/revoke", RevokeDeviceAsync);

        read.MapGet("/threats", GetThreatsAsync);

        read.MapGet("/commands", GetCommandsAsync);
        admin.MapPost("/commands", CreateCommandsAsync);
        admin.MapPost("/commands/{id:guid}/cancel", CancelCommandAsync);

        read.MapGet("/groups", GetGroupsAsync);
        admin.MapPost("/groups", (SaveGroupRequest r, HttpContext ctx, IDbContextFactory<ConsoleDbContext> f, AuditService a, TimeProvider t, CancellationToken ct) => SaveGroupAsync(null, r, ctx, f, a, t, ct));
        admin.MapPut("/groups/{id:guid}", (Guid id, SaveGroupRequest r, HttpContext ctx, IDbContextFactory<ConsoleDbContext> f, AuditService a, TimeProvider t, CancellationToken ct) => SaveGroupAsync(id, r, ctx, f, a, t, ct));
        admin.MapDelete("/groups/{id:guid}", DeleteGroupAsync);

        read.MapGet("/policies", GetPoliciesAsync);
        admin.MapPost("/policies", (SavePolicyRequest r, HttpContext ctx, IDbContextFactory<ConsoleDbContext> f, AuditService a, TimeProvider t, CancellationToken ct) => SavePolicyAsync(null, r, ctx, f, a, t, ct));
        admin.MapPut("/policies/{id:guid}", (Guid id, SavePolicyRequest r, HttpContext ctx, IDbContextFactory<ConsoleDbContext> f, AuditService a, TimeProvider t, CancellationToken ct) => SavePolicyAsync(id, r, ctx, f, a, t, ct));
        admin.MapDelete("/policies/{id:guid}", DeletePolicyAsync);

        admin.MapGet("/enrollment-tokens", GetTokensAsync);
        admin.MapPost("/enrollment-tokens", CreateTokenAsync);
        admin.MapPost("/enrollment-tokens/{id:guid}/revoke", RevokeTokenAsync);

        admin.MapGet("/users", GetUsersAsync);
        admin.MapPost("/users", CreateUserAsync);
        admin.MapPost("/users/{id:guid}/disable", (Guid id, HttpContext ctx, IDbContextFactory<ConsoleDbContext> f, AuditService a, CancellationToken ct) => SetUserDisabledAsync(id, true, ctx, f, a, ct));
        admin.MapPost("/users/{id:guid}/enable", (Guid id, HttpContext ctx, IDbContextFactory<ConsoleDbContext> f, AuditService a, CancellationToken ct) => SetUserDisabledAsync(id, false, ctx, f, a, ct));

        admin.MapGet("/audit", GetAuditAsync);
    }

    private static IResult Error(string code, string message, int status = StatusCodes.Status400BadRequest) =>
        Results.Json(new ErrorDto(code, message), statusCode: status);

    // ------------------------------------------------------------ session

    private static async Task<IResult> LoginAsync(LoginRequest request, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, TimeProvider time, ConsoleOptions options, CancellationToken ct)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.UserName) || string.IsNullOrEmpty(request.Password) || request.UserName.Length > 64 || request.Password.Length > PasswordHasher.MaxLength)
        {
            return Error("invalid", "Identifiants invalides.", StatusCodes.Status401Unauthorized);
        }

        var now = time.GetUtcNow().UtcDateTime;
        await using var db = await factory.CreateDbContextAsync(ct);
        var user = await db.Users.FirstOrDefaultAsync(u => u.UserName == request.UserName.Trim(), ct);
        if (user is null || user.IsDisabled)
        {
            // Même coût qu'une vérification réelle : ne révèle pas l'existence du compte.
            PasswordHasher.Verify(DummyHash.Value, request.Password);
            await audit.WriteAsync(request.UserName.Trim(), "auth.login", null, "Compte inconnu ou désactivé.", ctx.RemoteAddress(), success: false, ct);
            return Error("invalid", "Identifiants invalides.", StatusCodes.Status401Unauthorized);
        }

        if (user.LockedUntil is { } locked && locked > now)
        {
            await audit.WriteAsync(user.UserName, "auth.login", null, "Compte verrouillé.", ctx.RemoteAddress(), success: false, ct);
            return Error("locked", "Compte temporairement verrouillé après plusieurs échecs. Réessayez plus tard.", StatusCodes.Status423Locked);
        }

        if (!PasswordHasher.Verify(user.PasswordHash, request.Password))
        {
            user.FailedAttempts++;
            if (user.FailedAttempts >= MaxLoginAttempts)
            {
                user.LockedUntil = now + LockoutDuration;
                user.FailedAttempts = 0;
            }

            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(user.UserName, "auth.login", null, "Mot de passe incorrect.", ctx.RemoteAddress(), success: false, ct);
            return Error("invalid", "Identifiants invalides.", StatusCodes.Status401Unauthorized);
        }

        user.FailedAttempts = 0;
        user.LockedUntil = null;
        user.LastLoginAt = now;
        await db.SaveChangesAsync(ct);
        await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, ConsoleAuthExtensions.CreatePrincipal(user));
        await audit.WriteAsync(user.UserName, "auth.login", null, null, ctx.RemoteAddress(), cancellationToken: ct);
        return Results.Ok(new SessionDto(user.UserName, user.Role, user.MustChangePassword, options.ConsoleName, ConsoleVersion.Current));
    }

    private static async Task<IResult> GetSessionAsync(HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, ConsoleOptions options, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var user = await db.Users.AsNoTracking().FirstAsync(u => u.UserName == ctx.User.Actor(), ct);
        return Results.Ok(new SessionDto(user.UserName, user.Role, user.MustChangePassword, options.ConsoleName, ConsoleVersion.Current));
    }

    private static async Task<IResult> ChangePasswordAsync(ChangePasswordRequest request, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var user = await db.Users.FirstAsync(u => u.UserName == ctx.User.Actor(), ct);
        if (request is null || !PasswordHasher.Verify(user.PasswordHash, request.CurrentPassword ?? string.Empty))
        {
            return Error("invalid", "Mot de passe actuel incorrect.");
        }

        var errors = PasswordHasher.Validate(request.NewPassword);
        if (errors.Count > 0)
        {
            return Error("weak", string.Join(" ", errors));
        }

        if (request.NewPassword == request.CurrentPassword)
        {
            return Error("weak", "Le nouveau mot de passe doit être différent de l'actuel.");
        }

        user.PasswordHash = PasswordHasher.Hash(request.NewPassword);
        user.MustChangePassword = false;
        user.SecurityStamp = Secrets.NewSecret();
        await db.SaveChangesAsync(ct);
        await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, ConsoleAuthExtensions.CreatePrincipal(user));
        await audit.WriteAsync(user.UserName, "auth.password", user.UserName, null, ctx.RemoteAddress(), cancellationToken: ct);
        return Results.NoContent();
    }

    // ------------------------------------------------------------ postes

    private static async Task<IResult> GetDevicesAsync(FleetQueries queries, IDbContextFactory<ConsoleDbContext> factory, CancellationToken ct, string? search = null, DeviceHealth? health = null, Guid? groupId = null)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        IEnumerable<DeviceRowDto> rows = await queries.GetDevicesAsync(db, null, ct);
        if (!string.IsNullOrWhiteSpace(search))
        {
            rows = rows.Where(r => r.MachineName.Contains(search.Trim(), StringComparison.OrdinalIgnoreCase) || (r.LastAddress?.Contains(search.Trim(), StringComparison.Ordinal) ?? false));
        }

        if (health is not null)
        {
            rows = rows.Where(r => r.Health == health);
        }
        else
        {
            rows = rows.Where(r => r.Health != DeviceHealth.Revoked);
        }

        if (groupId is not null)
        {
            rows = rows.Where(r => r.GroupId == groupId);
        }

        return Results.Ok(rows.ToList());
    }

    private static async Task<IResult> GetDeviceAsync(Guid id, FleetQueries queries, IDbContextFactory<ConsoleDbContext> factory, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var rows = await queries.GetDevicesAsync(db, id, ct);
        if (rows.Count == 0)
        {
            return Results.NotFound();
        }

        var row = rows[0];
        var json = await db.Devices.AsNoTracking().Where(d => d.Id == id).Select(d => d.LastReportJson).FirstAsync(ct);
        var report = json is null ? null : ManagementJson.Deserialize<DeviceReport>(json);
        var threats = await db.Threats.AsNoTracking().Where(t => t.DeviceId == id).OrderByDescending(t => t.DetectedAt).Take(100).ToListAsync(ct);
        var commands = await db.Commands.AsNoTracking().Where(c => c.DeviceId == id).OrderByDescending(c => c.CreatedAt).Take(50).ToListAsync(ct);
        return Results.Ok(new DeviceDetailDto(
            row,
            report,
            threats.Select(t => FleetQueries.ToDto(t, row.MachineName)).ToList(),
            commands.Select(c => FleetQueries.ToDto(c, row.MachineName)).ToList()));
    }

    private static async Task<IResult> MoveDeviceAsync(Guid id, MoveDeviceRequest request, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var device = await db.Devices.FirstOrDefaultAsync(d => d.Id == id, ct);
        var group = await db.Groups.FirstOrDefaultAsync(g => g.Id == request.GroupId, ct);
        if (device is null || group is null)
        {
            return Results.NotFound();
        }

        device.GroupId = group.Id;
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), "device.move", device.MachineName, $"Groupe : {group.Name}", ctx.RemoteAddress(), cancellationToken: ct);
        return Results.NoContent();
    }

    private static async Task<IResult> RevokeDeviceAsync(Guid id, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, TimeProvider time, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var device = await db.Devices.FirstOrDefaultAsync(d => d.Id == id, ct);
        if (device is null)
        {
            return Results.NotFound();
        }

        device.IsRevoked = true;
        device.RevokedAt = time.GetUtcNow().UtcDateTime;
        foreach (var c in await db.Commands.Where(c => c.DeviceId == id && c.Status == ManagementCommandStatus.Pending).ToListAsync(ct))
        {
            c.Status = ManagementCommandStatus.Cancelled;
            c.CompletedAt = device.RevokedAt;
        }

        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), "device.revoke", device.MachineName, "Le poste ne peut plus se connecter avec son secret actuel.", ctx.RemoteAddress(), cancellationToken: ct);
        return Results.NoContent();
    }

    // ------------------------------------------------------------ menaces

    private static async Task<IResult> GetThreatsAsync(IDbContextFactory<ConsoleDbContext> factory, CancellationToken ct, int days = 30, bool activeOnly = false, Guid? deviceId = null)
    {
        days = Math.Clamp(days, 1, 3650);
        await using var db = await factory.CreateDbContextAsync(ct);
        var since = DateTime.UtcNow.AddDays(-days);
        var query = db.Threats.AsNoTracking().Include(t => t.Device).Where(t => t.DetectedAt >= since);
        if (deviceId is not null)
        {
            query = query.Where(t => t.DeviceId == deviceId);
        }

        if (activeOnly)
        {
            query = query.Where(t => t.Status == Detection.Contracts.DetectionStatus.Detected && t.ActionTaken == "None");
        }

        var items = await query.OrderByDescending(t => t.DetectedAt).Take(500).ToListAsync(ct);
        return Results.Ok(items.Select(t => FleetQueries.ToDto(t, t.Device?.MachineName ?? "?")).ToList());
    }

    // ------------------------------------------------------------ commandes

    private static async Task<IResult> GetCommandsAsync(IDbContextFactory<ConsoleDbContext> factory, CancellationToken ct, Guid? deviceId = null)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var query = db.Commands.AsNoTracking().Include(c => c.Device).AsQueryable();
        if (deviceId is not null)
        {
            query = query.Where(c => c.DeviceId == deviceId);
        }

        var items = await query.OrderByDescending(c => c.CreatedAt).Take(300).ToListAsync(ct);
        return Results.Ok(items.Select(c => FleetQueries.ToDto(c, c.Device?.MachineName ?? "?")).ToList());
    }

    private static async Task<IResult> CreateCommandsAsync(CreateCommandRequest request, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, ConsoleOptions options, TimeProvider time, CancellationToken ct)
    {
        if (request?.DeviceIds is not { Count: > 0 and <= 500 } || !ManagementCommands.IsKnown(request.Command))
        {
            return Error("invalid", "Commande inconnue ou aucun poste sélectionné.");
        }

        if (ManagementCommands.RequiresQuarantineItem(request.Command) != (request.QuarantineItemId is not null) ||
            (request.QuarantineItemId is not null && request.DeviceIds.Count != 1))
        {
            return Error("invalid", "Les commandes de quarantaine visent un seul élément d'un seul poste.");
        }

        await using var db = await factory.CreateDbContextAsync(ct);
        var ids = request.DeviceIds.Distinct().ToList();
        var devices = await db.Devices.Where(d => ids.Contains(d.Id) && !d.IsRevoked).ToListAsync(ct);
        if (devices.Count != ids.Count)
        {
            return Error("invalid", "Poste inconnu ou retiré.");
        }

        var now = time.GetUtcNow().UtcDateTime;
        var created = new List<ConsoleCommand>();
        foreach (var device in devices)
        {
            var command = new ConsoleCommand
            {
                Id = Guid.NewGuid(),
                DeviceId = device.Id,
                Command = request.Command,
                QuarantineItemId = request.QuarantineItemId,
                Target = request.Target is { Length: > 0 } t ? t[..Math.Min(t.Length, 512)] : null,
                Status = ManagementCommandStatus.Pending,
                CreatedBy = ctx.User.Actor(),
                CreatedAt = now,
                ExpiresAt = now.AddHours(options.CommandLifetimeHours),
            };
            db.Commands.Add(command);
            created.Add(command);
        }

        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), "command.create", string.Join(", ", devices.Select(d => d.MachineName).Take(20)), request.Command + (request.Target is null ? string.Empty : " : " + request.Target), ctx.RemoteAddress(), cancellationToken: ct);
        var names = devices.ToDictionary(d => d.Id, d => d.MachineName);
        return Results.Ok(created.Select(c => FleetQueries.ToDto(c, names[c.DeviceId])).ToList());
    }

    private static async Task<IResult> CancelCommandAsync(Guid id, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, TimeProvider time, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var command = await db.Commands.Include(c => c.Device).FirstOrDefaultAsync(c => c.Id == id, ct);
        if (command is null)
        {
            return Results.NotFound();
        }

        if (command.Status != ManagementCommandStatus.Pending)
        {
            return Error("state", "Seule une commande pas encore transmise au poste peut être annulée.", StatusCodes.Status409Conflict);
        }

        command.Status = ManagementCommandStatus.Cancelled;
        command.CompletedAt = time.GetUtcNow().UtcDateTime;
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), "command.cancel", command.Device?.MachineName, command.Command, ctx.RemoteAddress(), cancellationToken: ct);
        return Results.NoContent();
    }

    // ------------------------------------------------------------ groupes

    private static async Task<IResult> GetGroupsAsync(IDbContextFactory<ConsoleDbContext> factory, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var groups = await db.Groups.AsNoTracking().Include(g => g.Policy).OrderByDescending(g => g.IsDefault).ThenBy(g => g.Name).ToListAsync(ct);
        var counts = await db.Devices.Where(d => !d.IsRevoked && d.GroupId != null).GroupBy(d => d.GroupId!.Value).Select(g => new { g.Key, Count = g.Count() }).ToDictionaryAsync(x => x.Key, x => x.Count, ct);
        return Results.Ok(groups.Select(g => new GroupDto(g.Id, g.Name, g.Description, g.PolicyId, g.Policy?.Name, g.IsDefault, counts.GetValueOrDefault(g.Id))).ToList());
    }

    private static async Task<IResult> SaveGroupAsync(Guid? id, SaveGroupRequest request, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, TimeProvider time, CancellationToken ct)
    {
        if (request is null || !ValidName(request.Name) || request.Description is { Length: > 500 })
        {
            return Error("invalid", "Nom requis (100 caractères maximum).");
        }

        await using var db = await factory.CreateDbContextAsync(ct);
        if (await db.Groups.AnyAsync(g => g.Name == request.Name.Trim() && g.Id != id, ct))
        {
            return Error("duplicate", "Un groupe porte déjà ce nom.", StatusCodes.Status409Conflict);
        }

        if (request.PolicyId is { } pid && !await db.Policies.AnyAsync(p => p.Id == pid, ct))
        {
            return Error("invalid", "Politique inconnue.");
        }

        DeviceGroup group;
        if (id is null)
        {
            group = new DeviceGroup { Id = Guid.NewGuid(), Name = request.Name.Trim(), CreatedAt = time.GetUtcNow().UtcDateTime };
            db.Groups.Add(group);
        }
        else
        {
            group = await db.Groups.FirstOrDefaultAsync(g => g.Id == id, ct) ?? throw new BadHttpRequestException("Groupe inconnu.", StatusCodes.Status404NotFound);
        }

        group.Name = request.Name.Trim();
        group.Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim();
        group.PolicyId = request.PolicyId;
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), id is null ? "group.create" : "group.update", group.Name, request.PolicyId is null ? "Sans politique" : "Politique affectée", ctx.RemoteAddress(), cancellationToken: ct);
        return Results.Ok(new GroupDto(group.Id, group.Name, group.Description, group.PolicyId, null, group.IsDefault, 0));
    }

    private static async Task<IResult> DeleteGroupAsync(Guid id, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var group = await db.Groups.FirstOrDefaultAsync(g => g.Id == id, ct);
        if (group is null)
        {
            return Results.NotFound();
        }

        if (group.IsDefault)
        {
            return Error("state", "Le groupe par défaut ne peut pas être supprimé.", StatusCodes.Status409Conflict);
        }

        var fallback = await db.Groups.FirstAsync(g => g.IsDefault, ct);
        await db.Devices.Where(d => d.GroupId == id).ExecuteUpdateAsync(s => s.SetProperty(d => d.GroupId, fallback.Id), ct);
        db.Groups.Remove(group);
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), "group.delete", group.Name, $"Postes déplacés vers « {fallback.Name} ».", ctx.RemoteAddress(), cancellationToken: ct);
        return Results.NoContent();
    }

    // ------------------------------------------------------------ politiques

    private static async Task<IResult> GetPoliciesAsync(IDbContextFactory<ConsoleDbContext> factory, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var policies = await db.Policies.AsNoTracking().OrderBy(p => p.Name).ToListAsync(ct);
        var groups = await db.Groups.AsNoTracking().Where(g => g.PolicyId != null).ToListAsync(ct);
        var devices = await db.Devices.AsNoTracking().Where(d => !d.IsRevoked).Select(d => new { d.GroupId, d.AppliedPolicyId, d.AppliedPolicyRevision, d.PolicyHasErrors }).ToListAsync(ct);
        return Results.Ok(policies.Select(p =>
        {
            var groupIds = groups.Where(g => g.PolicyId == p.Id).Select(g => g.Id).ToHashSet();
            var targeted = devices.Where(d => d.GroupId is { } gid && groupIds.Contains(gid)).ToList();
            return ToDto(p, groupIds.Count, targeted.Count, targeted.Count(d => d.AppliedPolicyId == p.Id && d.AppliedPolicyRevision == p.Revision && !d.PolicyHasErrors));
        }).ToList());
    }

    private static PolicyDto ToDto(Policy p, int groups, int devices, int compliant) =>
        new(p.Id, p.Name, p.Description, p.Revision,
            p.ScheduledScanJson is null ? null : ManagementJson.Deserialize<ScheduledScanPolicy>(p.ScheduledScanJson),
            p.UpdatesJson is null ? null : ManagementJson.Deserialize<UpdatePolicy>(p.UpdatesJson),
            p.UpdatedAt, p.UpdatedBy, groups, devices, compliant);

    private static async Task<IResult> SavePolicyAsync(Guid? id, SavePolicyRequest request, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, TimeProvider time, CancellationToken ct)
    {
        if (request is null || !ValidName(request.Name) || request.Description is { Length: > 500 })
        {
            return Error("invalid", "Nom requis (100 caractères maximum).");
        }

        var errors = new List<string>();
        errors.AddRange(request.ScheduledScan?.Validate() ?? []);
        errors.AddRange(request.Updates?.Validate() ?? []);
        if (errors.Count > 0)
        {
            return Error("invalid", string.Join(" ", errors));
        }

        await using var db = await factory.CreateDbContextAsync(ct);
        if (await db.Policies.AnyAsync(p => p.Name == request.Name.Trim() && p.Id != id, ct))
        {
            return Error("duplicate", "Une politique porte déjà ce nom.", StatusCodes.Status409Conflict);
        }

        var now = time.GetUtcNow().UtcDateTime;
        Policy policy;
        if (id is null)
        {
            policy = new Policy { Id = Guid.NewGuid(), Name = request.Name.Trim(), CreatedAt = now, Revision = 0 };
            db.Policies.Add(policy);
        }
        else
        {
            policy = await db.Policies.FirstOrDefaultAsync(p => p.Id == id, ct) ?? throw new BadHttpRequestException("Politique inconnue.", StatusCodes.Status404NotFound);
        }

        policy.Name = request.Name.Trim();
        policy.Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim();
        policy.ScheduledScanJson = request.ScheduledScan is null ? null : ManagementJson.Serialize(request.ScheduledScan);
        policy.UpdatesJson = request.Updates is null ? null : ManagementJson.Serialize(request.Updates);
        policy.Revision++;
        policy.UpdatedAt = now;
        policy.UpdatedBy = ctx.User.Actor();
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), id is null ? "policy.create" : "policy.update", policy.Name, string.Create(CultureInfo.InvariantCulture, $"Révision {policy.Revision}"), ctx.RemoteAddress(), cancellationToken: ct);
        return Results.Ok(ToDto(policy, 0, 0, 0));
    }

    private static async Task<IResult> DeletePolicyAsync(Guid id, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var policy = await db.Policies.FirstOrDefaultAsync(p => p.Id == id, ct);
        if (policy is null)
        {
            return Results.NotFound();
        }

        if (await db.Groups.AnyAsync(g => g.PolicyId == id, ct))
        {
            return Error("state", "Cette politique est affectée à un groupe : retirez-la d'abord du groupe.", StatusCodes.Status409Conflict);
        }

        db.Policies.Remove(policy);
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), "policy.delete", policy.Name, null, ctx.RemoteAddress(), cancellationToken: ct);
        return Results.NoContent();
    }

    // ------------------------------------------------------------ inscription

    private static async Task<IResult> GetTokensAsync(IDbContextFactory<ConsoleDbContext> factory, TimeProvider time, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var now = time.GetUtcNow().UtcDateTime;
        var tokens = await db.EnrollmentTokens.AsNoTracking().Include(t => t.Group).OrderByDescending(t => t.CreatedAt).ToListAsync(ct);
        return Results.Ok(tokens.Select(t => ToDto(t, now)).ToList());
    }

    private static EnrollmentTokenDto ToDto(EnrollmentToken t, DateTime now) =>
        new(t.Id, t.Name, t.Prefix, t.GroupId, t.Group?.Name, t.CreatedAt, t.ExpiresAt, t.MaxUses, t.Uses, t.IsRevoked, !t.IsRevoked && t.ExpiresAt > now && t.Uses < t.MaxUses, t.CreatedBy);

    private static async Task<IResult> CreateTokenAsync(CreateEnrollmentTokenRequest request, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, TimeProvider time, CancellationToken ct)
    {
        if (request is null || !ValidName(request.Name) || request.ValidDays is < 1 or > 90 || request.MaxUses is < 1 or > 10_000)
        {
            return Error("invalid", "Nom requis ; validité de 1 à 90 jours ; 1 à 10 000 utilisations.");
        }

        await using var db = await factory.CreateDbContextAsync(ct);
        DeviceGroup? group = null;
        if (request.GroupId is { } gid && (group = await db.Groups.FirstOrDefaultAsync(g => g.Id == gid, ct)) is null)
        {
            return Error("invalid", "Groupe inconnu.");
        }

        var now = time.GetUtcNow().UtcDateTime;
        var secret = "UPL-" + Secrets.NewSecret();
        var token = new EnrollmentToken
        {
            Id = Guid.NewGuid(),
            Name = request.Name.Trim(),
            TokenHash = Secrets.Hash(secret),
            Prefix = secret[..8],
            GroupId = group?.Id,
            CreatedAt = now,
            ExpiresAt = now.AddDays(request.ValidDays),
            MaxUses = request.MaxUses,
            CreatedBy = ctx.User.Actor(),
        };
        db.EnrollmentTokens.Add(token);
        await db.SaveChangesAsync(ct);
        token.Group = group;
        await audit.WriteAsync(ctx.User.Actor(), "enrollment.create", token.Name, string.Create(CultureInfo.InvariantCulture, $"{token.MaxUses} utilisation(s), expire le {token.ExpiresAt:yyyy-MM-dd}"), ctx.RemoteAddress(), cancellationToken: ct);
        var url = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
        return Results.Ok(new CreatedEnrollmentTokenDto(ToDto(token, now), secret, url));
    }

    private static async Task<IResult> RevokeTokenAsync(Guid id, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var token = await db.EnrollmentTokens.FirstOrDefaultAsync(t => t.Id == id, ct);
        if (token is null)
        {
            return Results.NotFound();
        }

        token.IsRevoked = true;
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), "enrollment.revoke", token.Name, null, ctx.RemoteAddress(), cancellationToken: ct);
        return Results.NoContent();
    }

    // ------------------------------------------------------------ comptes

    private static async Task<IResult> GetUsersAsync(IDbContextFactory<ConsoleDbContext> factory, TimeProvider time, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var now = time.GetUtcNow().UtcDateTime;
        var users = await db.Users.AsNoTracking().OrderBy(u => u.UserName).ToListAsync(ct);
        return Results.Ok(users.Select(u => new UserDto(u.Id, u.UserName, u.Role, u.CreatedAt, u.LastLoginAt, u.IsDisabled, u.LockedUntil > now, u.MustChangePassword)).ToList());
    }

    private static async Task<IResult> CreateUserAsync(CreateUserRequest request, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, TimeProvider time, CancellationToken ct)
    {
        if (request is null || string.IsNullOrWhiteSpace(request.UserName) || request.UserName.Length > 64 ||
            !request.UserName.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or '@') || !Enum.IsDefined(request.Role))
        {
            return Error("invalid", "Identifiant invalide (lettres, chiffres, . - _ @ ; 64 caractères maximum).");
        }

        var errors = PasswordHasher.Validate(request.Password);
        if (errors.Count > 0)
        {
            return Error("weak", string.Join(" ", errors));
        }

        await using var db = await factory.CreateDbContextAsync(ct);
        if (await db.Users.AnyAsync(u => u.UserName == request.UserName, ct))
        {
            return Error("duplicate", "Ce compte existe déjà.", StatusCodes.Status409Conflict);
        }

        var user = new ConsoleUser
        {
            Id = Guid.NewGuid(),
            UserName = request.UserName,
            PasswordHash = PasswordHasher.Hash(request.Password),
            Role = request.Role,
            CreatedAt = time.GetUtcNow().UtcDateTime,
            MustChangePassword = true,
            SecurityStamp = Secrets.NewSecret(),
        };
        db.Users.Add(user);
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), "user.create", user.UserName, user.Role.ToString(), ctx.RemoteAddress(), cancellationToken: ct);
        return Results.Ok(new UserDto(user.Id, user.UserName, user.Role, user.CreatedAt, null, false, false, true));
    }

    private static async Task<IResult> SetUserDisabledAsync(Guid id, bool disabled, HttpContext ctx, IDbContextFactory<ConsoleDbContext> factory, AuditService audit, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        if (user is null)
        {
            return Results.NotFound();
        }

        if (string.Equals(user.UserName, ctx.User.Actor(), StringComparison.OrdinalIgnoreCase))
        {
            return Error("state", "Vous ne pouvez pas désactiver votre propre compte.", StatusCodes.Status409Conflict);
        }

        if (disabled && user.Role == ConsoleRole.Administrator &&
            !await db.Users.AnyAsync(u => u.Id != id && u.Role == ConsoleRole.Administrator && !u.IsDisabled, ct))
        {
            return Error("state", "Au moins un administrateur actif est nécessaire.", StatusCodes.Status409Conflict);
        }

        user.IsDisabled = disabled;
        user.SecurityStamp = Secrets.NewSecret();
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(ctx.User.Actor(), disabled ? "user.disable" : "user.enable", user.UserName, null, ctx.RemoteAddress(), cancellationToken: ct);
        return Results.NoContent();
    }

    // ------------------------------------------------------------ audit

    private static async Task<IResult> GetAuditAsync(IDbContextFactory<ConsoleDbContext> factory, CancellationToken ct, [FromQuery] int page = 1, [FromQuery] int pageSize = 100)
    {
        page = Math.Max(1, page);
        pageSize = Math.Clamp(pageSize, 1, 500);
        await using var db = await factory.CreateDbContextAsync(ct);
        var total = await db.Audit.CountAsync(ct);
        var items = await db.Audit.AsNoTracking().OrderByDescending(a => a.Id).Skip((page - 1) * pageSize).Take(pageSize).ToListAsync(ct);
        return Results.Ok(new PageDto<AuditDto>(items.Select(a => new AuditDto(a.Id, a.At, a.Actor, a.Action, a.Target, a.Details, a.RemoteAddress, a.Success)).ToList(), total, page, pageSize));
    }

    private static bool ValidName(string? name) => !string.IsNullOrWhiteSpace(name) && name.Trim().Length <= 100;

    private static class DummyHash
    {
        public static readonly string Value = PasswordHasher.Hash(Secrets.NewSecret());
    }
}
