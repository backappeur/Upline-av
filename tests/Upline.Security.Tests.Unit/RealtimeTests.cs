using Upline.Security.Agent.Configuration;
using Upline.Security.Agent.Core.Health;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Modules;
using Upline.Security.Contracts.Protection;
using Upline.Security.Protection.Realtime;

namespace Upline.Security.Tests.Unit;

public class RealtimeFilterTests
{
    private static readonly string Root = OperatingSystem.IsWindows() ? @"C:\Users\demo" : "/home/demo";

    private static string P(params string[] parts) => Path.Combine([Root, .. parts]);

    private static RealtimeSettingsSnapshot Settings(bool scanAll = false, string[]? paths = null, string[]? extensions = null) =>
        RealtimeSettingsSnapshot.Default with
        {
            Settings = new RealtimeSettingsDto(ScanAllFiles: scanAll),
            ExcludedPaths = paths ?? [],
            ExcludedExtensions = extensions ?? [],
        };

    [Theory]
    [InlineData("setup.exe", true)]
    [InlineData("FACTURE.PDF.EXE", true)]
    [InlineData("script.ps1", true)]
    [InlineData("macro.docm", true)]
    [InlineData("raccourci.lnk", true)]
    [InlineData("archive.zip", true)]
    [InlineData("eicar.com", true)]
    [InlineData("photo.jpg", false)]
    [InlineData("cache.dat", false)]
    [InlineData("sans-extension", false)]
    public void Default_mode_analyses_only_file_types_that_can_carry_code(string name, bool expected)
    {
        Assert.Equal(expected, RealtimeFileFilter.ShouldAnalyze(P("Downloads", name), isExecution: false, Settings(), []));
    }

    [Fact]
    public void Executions_and_scan_all_mode_analyse_every_file()
    {
        Assert.True(RealtimeFileFilter.ShouldAnalyze(P("Downloads", "programme.bin"), isExecution: true, Settings(), []));
        Assert.True(RealtimeFileFilter.ShouldAnalyze(P("Downloads", "photo.jpg"), isExecution: false, Settings(scanAll: true), []));
    }

    [Fact]
    public void Agent_data_and_quarantine_are_never_analysed()
    {
        var protectedRoot = P("ProgramData", "UPLINE SECURITY");
        Assert.False(RealtimeFileFilter.ShouldAnalyze(Path.Combine(protectedRoot, "Quarantine", "x.exe"), isExecution: true, Settings(), [protectedRoot]));
        Assert.True(RealtimeFileFilter.ShouldAnalyze(P("ProgramData", "UPLINE SECURITY-bis", "x.exe"), isExecution: false, Settings(), [protectedRoot]));
    }

    [Fact]
    public void Path_and_extension_exclusions_apply()
    {
        var settings = Settings(paths: [P("Outils")], extensions: ["exe", ".ps1"]);
        Assert.False(RealtimeFileFilter.ShouldAnalyze(P("Outils", "a", "b.dll"), isExecution: false, settings, []));
        Assert.False(RealtimeFileFilter.ShouldAnalyze(P("Downloads", "setup.EXE"), isExecution: false, settings, []));
        Assert.False(RealtimeFileFilter.ShouldAnalyze(P("Downloads", "x.ps1"), isExecution: false, settings, []));
        Assert.True(RealtimeFileFilter.ShouldAnalyze(P("Downloads", "x.bat"), isExecution: false, settings, []));
    }
}

public class RealtimeSettingsTests
{
    [Fact]
    public void Extra_paths_are_validated_like_any_client_path()
    {
        var root = OperatingSystem.IsWindows() ? @"C:\Dossier" : "/srv/dossier";
        Assert.Empty(new RealtimeSettingsDto(ExtraPaths: [root]).Validate());
        Assert.NotEmpty(new RealtimeSettingsDto(ExtraPaths: ["relatif"]).Validate());
        Assert.NotEmpty(new RealtimeSettingsDto(ExtraPaths: [root + "|autre"]).Validate());
        Assert.NotEmpty(new RealtimeSettingsDto(ExtraPaths: Enumerable.Range(0, RealtimeSettingsDto.MaxExtraPaths + 1).Select(i => $"{root}{i}").ToList()).Validate());
    }

    [Theory]
    [InlineData(SettingKeys.RealtimeEnabled, "false", true)]
    [InlineData(SettingKeys.RealtimeEnabled, "oui", false)]
    [InlineData(SettingKeys.RealtimeExtraPaths, "", true)]
    [InlineData(SettingKeys.RealtimeExtraPaths, "relatif|autre", false)]
    public void Persisted_settings_are_validated(string key, string value, bool valid)
    {
        Assert.Equal(valid, SettingKeys.Definitions[key].Validate(value) is null);
    }

    [Fact]
    public void Default_settings_protect_with_immediate_quarantine()
    {
        Assert.Equal("true", SettingKeys.Definitions[SettingKeys.RealtimeEnabled].DefaultValue);
        Assert.Equal("true", SettingKeys.Definitions[SettingKeys.RealtimeAutoQuarantine].DefaultValue);
        Assert.Equal("true", SettingKeys.Definitions[SettingKeys.RealtimeTerminateProcesses].DefaultValue);
        Assert.Equal("false", SettingKeys.Definitions[SettingKeys.RealtimeScanAllFiles].DefaultValue);
    }
}

public class RealtimeProtectionStateTests
{
    private static ModuleHealthDto Module(string id, ModuleStatus status) =>
        new(id, "1.0.0", ModuleCategory.Protection, status, DateTime.UtcNow, "message du module", null);

    private static ProtectionComponentState Realtime(ModuleStatus status)
    {
        var modules = ProtectionStateCalculator.RequiredDetectionModules.Select(id => Module(id, ModuleStatus.Healthy))
            .Append(Module("protection.realtime", status))
            .ToList();
        return ProtectionStateCalculator.Compute(modules).Components.Single(c => c.Component == ProtectionComponent.RealtimeFileMonitoring);
    }

    [Fact]
    public void Degraded_realtime_still_protects_and_says_why()
    {
        var state = Realtime(ModuleStatus.Degraded);
        Assert.True(state.IsEnabled);
        Assert.Equal("message du module", state.Message);
    }

    [Theory]
    [InlineData(ModuleStatus.Disabled)]
    [InlineData(ModuleStatus.Faulted)]
    [InlineData(ModuleStatus.Starting)]
    public void Disabled_or_faulted_realtime_is_never_reported_as_enabled(ModuleStatus status)
    {
        Assert.False(Realtime(status).IsEnabled);
    }
}
