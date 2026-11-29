using System.Security.Cryptography;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Protection.Quarantine;
using Upline.Security.Scanner.FileSystem;
using Upline.Security.Scanner.Scheduler;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Scanner;

public class QuarantineVaultTests
{
    private static QuarantineVault NewVault(out string dir)
    {
        dir = TestSamples.CreateTempDirectory();
        return new QuarantineVault(Path.Combine(dir, "vault"), Path.Combine(dir, "quarantine.key"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(17)]
    [InlineData(QuarantineVault.ChunkSize)]
    [InlineData((QuarantineVault.ChunkSize * 2) + 123)]
    public async Task Round_trip_restores_identical_bytes(int size)
    {
        var vault = NewVault(out _);
        var data = RandomNumberGenerator.GetBytes(size);

        using var source = new MemoryStream(data);
        var (stored, sha, length) = await vault.StoreAsync(source, CancellationToken.None);
        Assert.Equal(size, length);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(data)), sha);

        using var restored = new MemoryStream();
        var restoredSha = await vault.ExtractAsync(stored, restored, CancellationToken.None);
        Assert.Equal(sha, restoredSha);
        Assert.Equal(data, restored.ToArray());
    }

    [Fact]
    public async Task Stored_file_is_encrypted_not_a_copy()
    {
        var vault = NewVault(out _);
        var eicar = TestSamples.Eicar;
        using var source = new MemoryStream(eicar);
        var (stored, _, _) = await vault.StoreAsync(source, CancellationToken.None);

        var raw = await File.ReadAllBytesAsync(vault.PathOf(stored));
        Assert.Equal("UPLQ"u8.ToArray(), raw[..4]);
        Assert.Equal(-1, raw.AsSpan().IndexOf(eicar.AsSpan(0, 16)));
    }

    [Fact]
    public async Task Tampered_vault_file_is_rejected()
    {
        var vault = NewVault(out _);
        using var source = new MemoryStream(RandomNumberGenerator.GetBytes(5000));
        var (stored, _, _) = await vault.StoreAsync(source, CancellationToken.None);

        var path = vault.PathOf(stored);
        var raw = await File.ReadAllBytesAsync(path);
        raw[^10] ^= 0xFF;
        await File.WriteAllBytesAsync(path, raw);

        using var destination = new MemoryStream();
        await Assert.ThrowsAnyAsync<Exception>(() => vault.ExtractAsync(stored, destination, CancellationToken.None));
    }

    [Fact]
    public async Task Vault_file_cannot_be_read_with_another_key()
    {
        var vault = NewVault(out var dir);
        using var source = new MemoryStream(RandomNumberGenerator.GetBytes(100));
        var (stored, _, _) = await vault.StoreAsync(source, CancellationToken.None);

        var other = new QuarantineVault(Path.Combine(dir, "vault"), Path.Combine(dir, "other.key"));
        using var destination = new MemoryStream();
        await Assert.ThrowsAnyAsync<Exception>(() => other.ExtractAsync(stored, destination, CancellationToken.None));
    }

    [Theory]
    [InlineData("..\\..\\Windows\\win.ini")]
    [InlineData("../etc/passwd")]
    [InlineData("")]
    public void Stored_names_cannot_escape_the_vault(string name)
    {
        var vault = NewVault(out _);
        Assert.ThrowsAny<Exception>(() => vault.PathOf(name));
    }
}

public class ScanRecurrenceTests
{
    [Theory]
    [InlineData("daily@02:30")]
    [InlineData("weekly:Sun@12:30")]
    [InlineData("weekly:Wed@00:00")]
    public void Recurrence_round_trips(string value) =>
        Assert.Equal(value, ScanRecurrence.Parse(value).ToString());

    [Theory]
    [InlineData("hourly@01:00")]
    [InlineData("daily@25:00")]
    [InlineData("weekly:Xyz@10:00")]
    [InlineData("daily")]
    public void Invalid_recurrence_is_rejected(string value) =>
        Assert.Throws<FormatException>(() => ScanRecurrence.Parse(value));

    [Fact]
    public void Next_daily_occurrence_is_strictly_after_now()
    {
        var r = new ScanRecurrence(ScheduleFrequency.Daily, null, new TimeOnly(12, 30));
        var now = new DateTime(2026, 11, 29, 12, 30, 0, DateTimeKind.Utc);
        Assert.Equal(new DateTime(2026, 11, 30, 12, 30, 0, DateTimeKind.Utc), r.NextOccurrenceUtc(now, TimeZoneInfo.Utc));
        Assert.Equal(new DateTime(2026, 11, 29, 12, 30, 0, DateTimeKind.Utc), r.NextOccurrenceUtc(now.AddMinutes(-1), TimeZoneInfo.Utc));
    }

    [Fact]
    public void Next_weekly_occurrence_lands_on_requested_day()
    {
        var r = new ScanRecurrence(ScheduleFrequency.Weekly, DayOfWeek.Wednesday, new TimeOnly(9, 0));
        var sunday = new DateTime(2026, 11, 29, 10, 0, 0, DateTimeKind.Utc);
        var next = r.NextOccurrenceUtc(sunday, TimeZoneInfo.Utc);
        Assert.Equal(DayOfWeek.Wednesday, next.DayOfWeek);
        Assert.Equal(new DateTime(2026, 12, 2, 9, 0, 0, DateTimeKind.Utc), next);
    }

    [Fact]
    public void Update_request_validation()
    {
        Assert.Empty(new ScheduledScanUpdateRequest(Guid.NewGuid(), ScheduleFrequency.Weekly, DayOfWeek.Sunday, "12:30", true).Validate());
        Assert.NotEmpty(new ScheduledScanUpdateRequest(Guid.NewGuid(), ScheduleFrequency.Weekly, null, "12:30", true).Validate());
        Assert.NotEmpty(new ScheduledScanUpdateRequest(Guid.NewGuid(), ScheduleFrequency.Daily, null, "7h", true).Validate());
        Assert.NotEmpty(new ScheduledScanUpdateRequest(Guid.NewGuid(), ScheduleFrequency.Daily, null, "07:00", true, Contracts.Scanning.ScanType.Custom).Validate());
    }
}

public class FileEnumerationTests
{
    [Fact]
    public void Enumerates_files_and_honours_exclusions()
    {
        var root = TestSamples.CreateTempDirectory();
        Directory.CreateDirectory(Path.Combine(root, "a", "b"));
        Directory.CreateDirectory(Path.Combine(root, "excluded"));
        File.WriteAllText(Path.Combine(root, "one.txt"), "1");
        File.WriteAllText(Path.Combine(root, "a", "b", "two.exe"), "2");
        File.WriteAllText(Path.Combine(root, "a", "skip.log"), "3");
        File.WriteAllText(Path.Combine(root, "excluded", "three.txt"), "4");

        var exclusions = new ScanExclusions([Path.Combine(root, "excluded")], ["log"]);
        var files = FileEnumerator.Enumerate([root], exclusions, ScanPlanner.UnlimitedDepth, CancellationToken.None)
            .Where(e => !e.IsError).Select(e => Path.GetFileName(e.Path)).Order().ToList();

        Assert.Equal(["one.txt", "two.exe"], files);
    }

    [Fact]
    public void Depth_limit_is_respected()
    {
        var root = TestSamples.CreateTempDirectory();
        Directory.CreateDirectory(Path.Combine(root, "d1", "d2"));
        File.WriteAllText(Path.Combine(root, "top.txt"), "1");
        File.WriteAllText(Path.Combine(root, "d1", "d2", "deep.txt"), "2");

        var files = FileEnumerator.Enumerate([root], ScanExclusions.None, 1, CancellationToken.None)
            .Where(e => !e.IsError).Select(e => Path.GetFileName(e.Path)).ToList();
        Assert.Contains("top.txt", files);
        Assert.DoesNotContain("deep.txt", files);
    }

    [Fact]
    public void Missing_root_is_reported_as_error_not_skipped()
    {
        var missing = Path.Combine(TestSamples.CreateTempDirectory(), "nope");
        var entries = FileEnumerator.Enumerate([missing], ScanExclusions.None, 4, CancellationToken.None, reportMissingRoots: true).ToList();
        Assert.Contains(entries, e => e.IsError);
    }

    [Fact]
    public void Custom_scan_plan_uses_only_the_requested_targets()
    {
        var root = TestSamples.CreateTempDirectory();
        var plan = ScanPlanner.Plan(Contracts.Scanning.ScanType.Custom, [root]);
        Assert.Equal([root], plan.Roots);
    }

    [Fact]
    public void Quick_scan_plan_has_bounded_depth()
    {
        var plan = ScanPlanner.Plan(Contracts.Scanning.ScanType.Quick, null);
        Assert.True(plan.MaxDepth < ScanPlanner.UnlimitedDepth);
    }
}
