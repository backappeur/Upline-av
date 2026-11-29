using Upline.Security.Contracts.Scanning;

namespace Upline.Security.Tests.Scanner;

/// <summary>Validation des demandes d'analyse (le scanner arrive en V2.0).</summary>
public class ScanRequestTests
{
    private static string Abs(string name) => OperatingSystem.IsWindows() ? $@"C:\Data\{name}" : $"/data/{name}";

    [Theory]
    [InlineData(ScanType.Quick)]
    [InlineData(ScanType.Full)]
    public void Quick_and_full_scans_take_no_targets(ScanType type)
    {
        Assert.Empty(new ScanRequest(type).Validate());
        Assert.NotEmpty(new ScanRequest(type, [Abs("a")]).Validate());
    }

    [Theory]
    [InlineData(ScanType.Custom)]
    [InlineData(ScanType.SingleFile)]
    [InlineData(ScanType.RemovableDrive)]
    public void Targeted_scans_require_targets(ScanType type)
    {
        Assert.NotEmpty(new ScanRequest(type).Validate());
        Assert.Empty(new ScanRequest(type, [Abs("a")]).Validate());
    }

    [Fact]
    public void Single_file_scan_accepts_one_target_only()
    {
        Assert.NotEmpty(new ScanRequest(ScanType.SingleFile, [Abs("a"), Abs("b")]).Validate());
    }

    [Fact]
    public void Targets_are_validated_against_path_attacks()
    {
        Assert.NotEmpty(new ScanRequest(ScanType.Custom, ["../../etc"]).Validate());
        Assert.NotEmpty(new ScanRequest(ScanType.Custom, [@"\\attacker\share"]).Validate());
    }

    [Fact]
    public void Target_count_is_limited()
    {
        var targets = Enumerable.Range(0, ScanRequest.MaxTargets + 1).Select(i => Abs(i.ToString(System.Globalization.CultureInfo.InvariantCulture))).ToList();
        Assert.NotEmpty(new ScanRequest(ScanType.Custom, targets).Validate());
    }

    [Fact]
    public void Undefined_scan_type_is_rejected()
    {
        Assert.NotEmpty(new ScanRequest((ScanType)42).Validate());
    }
}
