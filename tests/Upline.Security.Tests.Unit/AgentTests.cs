using Upline.Security.Agent.Communication.Server;
using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core.Health;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;

namespace Upline.Security.Tests.Unit;

public class OperationAuthorizerTests
{
    private static readonly ClientIdentity User = new("u", null, false, true, null);
    private static readonly ClientIdentity Admin = new("a", null, true, true, null);
    private static readonly ClientIdentity Unverified = new("x", null, true, false, null);

    [Fact]
    public void Read_and_operate_require_verified_client()
    {
        Assert.True(OperationAuthorizer.IsAllowed(OperationAccessLevel.Read, User));
        Assert.True(OperationAuthorizer.IsAllowed(OperationAccessLevel.Operate, User));
        Assert.False(OperationAuthorizer.IsAllowed(OperationAccessLevel.Read, Unverified));
    }

    [Fact]
    public void Administer_requires_verified_administrator()
    {
        Assert.False(OperationAuthorizer.IsAllowed(OperationAccessLevel.Administer, User));
        Assert.False(OperationAuthorizer.IsAllowed(OperationAccessLevel.Administer, Unverified));
        Assert.True(OperationAuthorizer.IsAllowed(OperationAccessLevel.Administer, Admin));
    }

    [Theory]
    [InlineData(Operations.QuarantineRestore)]
    [InlineData(Operations.QuarantineDelete)]
    [InlineData(Operations.ProtectionUpdate)]
    [InlineData(Operations.UpdatesApply)]
    [InlineData(Operations.RealtimeConfigure)]
    public void Sensitive_operations_are_admin_only(string operation)
    {
        Assert.True(OperationCatalog.TryGet(operation, out var descriptor));
        Assert.Equal(OperationAccessLevel.Administer, descriptor.Permission);
    }
}

public class ProtectionStateCalculatorTests
{
    private static ModuleHealthDto Module(string id, ModuleStatus status) =>
        new(id, "1.0.0", ModuleCategory.Protection, status, DateTime.UtcNow, "msg", null);

    [Fact]
    public void Foundation_state_is_never_reported_as_active()
    {
        var modules = new[]
        {
            Module("agent.core", ModuleStatus.Healthy),
            Module("protection.realtime", ModuleStatus.Unavailable),
            Module("detection.core", ModuleStatus.Unavailable),
        };

        var state = ProtectionStateCalculator.Compute(modules);
        Assert.Equal(ProtectionLevel.NotAvailable, state.Level);
        Assert.All(state.Components, c => Assert.False(c.IsEnabled));
    }

    [Fact]
    public void Healthy_component_without_detection_engines_is_not_enabled()
    {
        var modules = new[] { Module("protection.realtime", ModuleStatus.Healthy) };
        var state = ProtectionStateCalculator.Compute(modules);
        Assert.Equal(ProtectionLevel.NotAvailable, state.Level);
        Assert.False(state.Components.Single(c => c.Component == ProtectionComponent.RealtimeFileMonitoring).IsEnabled);
    }

    [Fact]
    public void Partial_when_some_components_and_engines_are_healthy()
    {
        var modules = ProtectionStateCalculator.RequiredDetectionModules.Select(id => Module(id, ModuleStatus.Healthy))
            .Append(Module("protection.realtime", ModuleStatus.Healthy))
            .ToList();
        var state = ProtectionStateCalculator.Compute(modules);
        Assert.Equal(ProtectionLevel.Partial, state.Level);
    }

    [Fact]
    public void Active_only_when_every_component_is_operational()
    {
        var modules = ProtectionStateCalculator.RequiredDetectionModules
            .Concat(ProtectionStateCalculator.ComponentModules.Values)
            .Select(id => Module(id, ModuleStatus.Healthy))
            .ToList();
        Assert.Equal(ProtectionLevel.Active, ProtectionStateCalculator.Compute(modules).Level);
    }
}

public class ValidationTests
{
    [Fact]
    public void LogsQueryRequest_validates_pagination_and_dates()
    {
        Assert.Empty(new LogsQueryRequest().Validate());
        Assert.NotEmpty(new LogsQueryRequest(Page: 0).Validate());
        Assert.NotEmpty(new LogsQueryRequest(PageSize: 1000).Validate());
        Assert.NotEmpty(new LogsQueryRequest(Search: new string('x', 500)).Validate());
        Assert.NotEmpty(new LogsQueryRequest(FromUtc: DateTime.UtcNow, ToUtc: DateTime.UtcNow.AddDays(-1)).Validate());
        Assert.NotEmpty(new LogsQueryRequest(Category: (LogCategory)999).Validate());
    }

    [Theory]
    [InlineData("valid.pipe-name_1", 8, true)]
    [InlineData("bad name", 8, false)]
    [InlineData("../escape", 8, false)]
    [InlineData("ok", 0, false)]
    [InlineData("ok", 65, false)]
    public void AgentOptions_validation(string pipeName, int maxConnections, bool valid)
    {
        var options = new AgentOptions { PipeName = pipeName, MaxPipeConnections = maxConnections };
        Assert.Equal(valid, options.Validate().Count == 0);
    }

    [Fact]
    public void AgentOptions_requires_absolute_data_root()
    {
        Assert.NotEmpty(new AgentOptions { DataRoot = "relative/dir" }.Validate());
    }

    [Theory]
    [InlineData(SettingKeys.HealthCheckIntervalSeconds, "30", true)]
    [InlineData(SettingKeys.HealthCheckIntervalSeconds, "1", false)]
    [InlineData(SettingKeys.HealthCheckIntervalSeconds, "-5", false)]
    [InlineData(SettingKeys.HealthCheckIntervalSeconds, "abc", false)]
    [InlineData(SettingKeys.UpdatesAutomatic, "true", true)]
    [InlineData(SettingKeys.UpdatesAutomatic, "yes", false)]
    public void Setting_definitions_validate_values(string key, string value, bool valid)
    {
        Assert.Equal(valid, SettingKeys.Definitions[key].Validate(value) is null);
    }
}
