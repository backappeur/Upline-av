using Microsoft.EntityFrameworkCore;
using Upline.Security.Agent.Core.Logging;
using Upline.Security.Common;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Data.Local;
using Upline.Security.Data.Models;

namespace Upline.Security.Agent.Core.Adapters;

/// <summary>
/// Gestion des exclusions (table Exclusions) et source unique <see cref="IExclusionProvider"/>
/// pour l'analyse et, à terme, la protection en temps réel. Les ensembles compilés sont mis en
/// cache par portée et invalidés à chaque modification. Chaque changement est journalisé
/// (catégorie Sécurité), en plus de l'audit des requêtes administrateur.
/// </summary>
public sealed class ExclusionService(IDbContextFactory<UplineDbContext> factory, IClock clock, IActivityJournal journal) : IExclusionProvider, IDisposable
{
    private readonly Lock _cacheLock = new();
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private Dictionary<ExclusionScope, ExclusionSet> _cache = [];
    private long _version;

    public event EventHandler? Changed;

    public async ValueTask<ExclusionSet> GetAsync(ExclusionScope scope, CancellationToken cancellationToken)
    {
        long version;
        lock (_cacheLock)
        {
            if (_cache.TryGetValue(scope, out var cached))
            {
                return cached;
            }

            version = _version;
        }

        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var rows = await db.Exclusions.AsNoTracking()
            .Where(e => e.IsEnabled && (e.Scope == ExclusionScope.All || e.Scope == scope))
            .Select(e => new { e.Kind, e.Value })
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        var set = new ExclusionSet(
            rows.Where(r => r.Kind == ExclusionKind.Path).Select(r => r.Value),
            rows.Where(r => r.Kind == ExclusionKind.Extension).Select(r => r.Value),
            rows.Where(r => r.Kind == ExclusionKind.Sha256).Select(r => r.Value));

        lock (_cacheLock)
        {
            // Une modification survenue pendant la lecture rend ce résultat obsolète : pas de mise en cache.
            if (version == _version)
            {
                _cache[scope] = set;
            }
        }

        return set;
    }

    public async Task<IReadOnlyList<ExclusionDto>> ListAsync(CancellationToken cancellationToken)
    {
        await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var rows = await db.Exclusions.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
        return rows.OrderBy(r => r.Kind).ThenBy(r => r.Value, StringComparer.OrdinalIgnoreCase).Select(ToDto).ToList();
    }

    public async Task<ExclusionDto> AddAsync(ExclusionAddRequest request, string performedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = request.Validate();
        if (errors.Count > 0)
        {
            throw new UplineValidationException(string.Join(" ", errors));
        }

        if (!ExclusionRules.TryNormalize(request.Kind, request.Value, out var value, out var error))
        {
            throw new UplineValidationException(error);
        }

        Exclusion row;
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
            var existing = await db.Exclusions.Where(e => e.Kind == request.Kind).Select(e => e.Value).ToListAsync(cancellationToken).ConfigureAwait(false);
            if (existing.Contains(value, request.Kind == ExclusionKind.Path ? ExclusionSet.PathComparer : StringComparer.OrdinalIgnoreCase))
            {
                throw new UplineValidationException("Cette exclusion existe déjà.");
            }

            if (await db.Exclusions.CountAsync(cancellationToken).ConfigureAwait(false) >= ExclusionRules.MaxExclusions)
            {
                throw new UplineValidationException($"Nombre maximal d'exclusions atteint ({ExclusionRules.MaxExclusions}).");
            }

            row = new Exclusion
            {
                Kind = request.Kind,
                Scope = request.Scope,
                Value = value,
                Reason = string.IsNullOrWhiteSpace(request.Reason) ? null : request.Reason.Trim(),
                IsEnabled = true,
                CreatedAt = clock.UtcNow,
                CreatedBy = performedBy,
            };
            db.Exclusions.Add(row);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeGate.Release();
        }

        Invalidate();
        await journal.WriteAsync(LogLevelKind.Warning, LogCategory.Security, "ExclusionAdded",
            $"Exclusion ajoutée par {performedBy} : {Describe(row.Kind)} {row.Value} ({Describe(row.Scope)}).", cancellationToken).ConfigureAwait(false);
        return ToDto(row);
    }

    public async Task<ExclusionDto?> SetEnabledAsync(Guid id, bool isEnabled, string performedBy, CancellationToken cancellationToken)
    {
        Exclusion? row;
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
            row = await db.Exclusions.FirstOrDefaultAsync(e => e.Id == id, cancellationToken).ConfigureAwait(false);
            if (row is null)
            {
                return null;
            }

            row.IsEnabled = isEnabled;
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeGate.Release();
        }

        Invalidate();
        await journal.WriteAsync(isEnabled ? LogLevelKind.Warning : LogLevelKind.Information, LogCategory.Security, isEnabled ? "ExclusionEnabled" : "ExclusionDisabled",
            $"Exclusion {(isEnabled ? "activée" : "désactivée")} par {performedBy} : {Describe(row.Kind)} {row.Value}.", cancellationToken).ConfigureAwait(false);
        return ToDto(row);
    }

    public async Task<bool> RemoveAsync(Guid id, string performedBy, CancellationToken cancellationToken)
    {
        Exclusion? row;
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await using var db = await factory.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
            row = await db.Exclusions.FirstOrDefaultAsync(e => e.Id == id, cancellationToken).ConfigureAwait(false);
            if (row is null)
            {
                return false;
            }

            db.Exclusions.Remove(row);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeGate.Release();
        }

        Invalidate();
        await journal.WriteAsync(LogLevelKind.Information, LogCategory.Security, "ExclusionRemoved",
            $"Exclusion supprimée par {performedBy} : {Describe(row.Kind)} {row.Value}.", cancellationToken).ConfigureAwait(false);
        return true;
    }

    public void Dispose() => _writeGate.Dispose();

    private void Invalidate()
    {
        lock (_cacheLock)
        {
            _cache = [];
            _version++;
        }

        Changed?.Invoke(this, EventArgs.Empty);
    }

    private static string Describe(ExclusionKind kind) => kind switch
    {
        ExclusionKind.Path => "chemin",
        ExclusionKind.Extension => "extension",
        ExclusionKind.Sha256 => "empreinte SHA-256",
        _ => kind.ToString(),
    };

    private static string Describe(ExclusionScope scope) => scope switch
    {
        ExclusionScope.Scan => "analyses",
        ExclusionScope.Realtime => "temps réel",
        _ => "partout",
    };

    private static ExclusionDto ToDto(Exclusion e) => new(e.Id, e.Kind, e.Scope, e.Value, e.Reason, e.IsEnabled, e.CreatedAt, e.CreatedBy);
}
