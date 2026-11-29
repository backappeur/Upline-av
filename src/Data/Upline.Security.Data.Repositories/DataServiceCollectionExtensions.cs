using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Upline.Security.Data.Local;

namespace Upline.Security.Data.Repositories;

public static class DataServiceCollectionExtensions
{
    /// <summary>Enregistre la base SQLite et les repositories.</summary>
    public static IServiceCollection AddUplineData(this IServiceCollection services, string databaseFile)
    {
        services.AddDbContextFactory<UplineDbContext>(options =>
            DatabaseInitializer.Configure(options, databaseFile));
        services.AddSingleton<IActivityLogRepository, ActivityLogRepository>();
        services.AddSingleton<IAuditLogRepository, AuditLogRepository>();
        services.AddSingleton<ISettingsRepository, SettingsRepository>();
        services.AddSingleton<IEngineStateRepository, EngineStateRepository>();
        services.AddSingleton<IDashboardRepository, DashboardRepository>();
        services.AddSingleton<IDatabaseHealthProbe, DatabaseHealthProbe>();
        return services;
    }
}
