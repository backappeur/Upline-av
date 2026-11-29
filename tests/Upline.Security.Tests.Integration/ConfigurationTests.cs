using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Upline.Security.Agent.Configuration;
using Upline.Security.Common;
using Upline.Security.Contracts.Configuration;
using Upline.Security.Contracts.Logging;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Integration;

public class ConfigurationTests
{
    [Fact]
    public async Task Default_values_are_returned_when_nothing_is_stored()
    {
        await using var agent = await TestAgentHost.StartAsync();
        var config = agent.Host.Services.GetRequiredService<IConfigurationService>();
        Assert.Equal("30", await config.GetAsync(SettingKeys.HealthCheckIntervalSeconds, CancellationToken.None));
    }

    [Fact]
    public async Task Valid_value_is_persisted_with_audit_entry()
    {
        await using var agent = await TestAgentHost.StartAsync();
        var config = agent.Host.Services.GetRequiredService<IConfigurationService>();
        await config.SetAsync(SettingKeys.HealthCheckIntervalSeconds, "60", "TEST\\admin", CancellationToken.None);
        await config.ReloadAsync(CancellationToken.None);

        Assert.Equal("60", await config.GetAsync(SettingKeys.HealthCheckIntervalSeconds, CancellationToken.None));
        await using var db = agent.CreateDbContext();
        var audit = await db.AuditLogs.SingleAsync(a => a.Operation == "configuration.set");
        Assert.Equal(AuditOutcome.Succeeded, audit.Outcome);
        Assert.Equal(SettingKeys.HealthCheckIntervalSeconds, audit.Target);
    }

    [Fact]
    public async Task Invalid_or_unknown_settings_are_refused()
    {
        await using var agent = await TestAgentHost.StartAsync();
        var config = agent.Host.Services.GetRequiredService<IConfigurationService>();
        await Assert.ThrowsAsync<UplineValidationException>(() => config.SetAsync(SettingKeys.HealthCheckIntervalSeconds, "0", "x", CancellationToken.None));
        await Assert.ThrowsAsync<UplineValidationException>(() => config.SetAsync("agent.execCommand", "calc.exe", "x", CancellationToken.None));
        await Assert.ThrowsAsync<UplineValidationException>(() => config.GetAsync("unknown.key", CancellationToken.None));
    }
}
