using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Scanner.Scheduler;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Scanner;

public class ExclusionSetTests
{
    [Fact]
    public void Folder_exclusion_covers_its_content_but_not_siblings()
    {
        var root = TestSamples.CreateTempDirectory();
        var excluded = Path.Combine(root, "donnees");
        var set = new ExclusionSet([excluded + Path.DirectorySeparatorChar], [], []);

        Assert.True(set.IsPathExcluded(excluded));
        Assert.True(set.IsPathExcluded(Path.Combine(excluded, "sous", "fichier.txt")));
        Assert.False(set.IsPathExcluded(Path.Combine(root, "donnees-bis", "fichier.txt")));
        Assert.False(set.IsPathExcluded(Path.Combine(root, "autre.txt")));
    }

    [Fact]
    public void File_exclusion_matches_exact_file_only()
    {
        var root = TestSamples.CreateTempDirectory();
        var file = Path.Combine(root, "rapport.pdf");
        var set = new ExclusionSet([file], [], []);

        Assert.True(set.IsPathExcluded(file));
        Assert.False(set.IsPathExcluded(Path.Combine(root, "rapport.pdf.txt")));
    }

    [Fact]
    public void Extension_and_hash_exclusions_are_case_insensitive()
    {
        var hash = new string('A', 64);
        var set = new ExclusionSet([], ["*.LOG", "bak"], [hash]);

        Assert.True(set.IsPathExcluded("/data/app/trace.log"));
        Assert.True(set.IsPathExcluded("/data/app/old.BAK"));
        Assert.False(set.IsPathExcluded("/data/app/trace.txt"));
        Assert.True(set.IsHashExcluded(hash.ToLowerInvariant()));
        Assert.False(set.IsHashExcluded(new string('b', 64)));
        Assert.False(set.IsHashExcluded(null));
    }

    [Fact]
    public void Executable_extensions_stored_by_mistake_are_ignored()
    {
        var set = new ExclusionSet([], [".exe", ".ps1"], []);
        Assert.True(set.IsEmpty);
        Assert.False(set.IsPathExcluded("/tmp/outil.exe"));
    }
}

public class ExclusionRulesTests
{
    [Theory]
    [InlineData("log", ".log")]
    [InlineData(".LOG", ".log")]
    [InlineData("*.bak", ".bak")]
    [InlineData(" .tmp ", ".tmp")]
    public void Extensions_are_normalized(string input, string expected)
    {
        Assert.True(ExclusionRules.TryNormalize(ExclusionKind.Extension, input, out var normalized, out _));
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData(".exe")]
    [InlineData("dll")]
    [InlineData("*.ps1")]
    [InlineData(".js")]
    [InlineData(".lnk")]
    [InlineData(".docm")]
    public void Executable_extensions_are_refused(string input)
    {
        Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Extension, input, out _, out var error));
        Assert.Contains("exécutable", error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData(".a b")]
    [InlineData(".tar.gz")]
    [InlineData(".beaucoup-trop-longue")]
    public void Malformed_extensions_are_refused(string input) =>
        Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Extension, input, out _, out _));

    [Fact]
    public void Paths_must_be_absolute_local_and_not_a_drive_root()
    {
        var dir = TestSamples.CreateTempDirectory();
        Assert.True(ExclusionRules.TryNormalize(ExclusionKind.Path, dir + Path.DirectorySeparatorChar, out var normalized, out _));
        Assert.Equal(Path.TrimEndingDirectorySeparator(dir), normalized);

        Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Path, "relatif/dossier", out _, out _));
        Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Path, Path.Combine(dir, "..", "x"), out _, out _));
        Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Path, @"\\serveur\partage", out _, out _));
        Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Path, Path.GetPathRoot(dir), out _, out var rootError));
        Assert.Contains("racine", rootError, StringComparison.Ordinal);
    }

    [Fact]
    public void System_folders_and_their_parents_are_refused()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Path, profile, out _, out _));

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (windows.Length > 0)
        {
            Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Path, windows, out _, out _));
            Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Path, Path.Combine(windows, "Temp"), out _, out _));
        }
    }

    [Fact]
    public void Hashes_must_be_sha256()
    {
        Assert.True(ExclusionRules.TryNormalize(ExclusionKind.Sha256, " " + new string('F', 64) + " ", out var h, out _));
        Assert.Equal(new string('f', 64), h);
        Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Sha256, new string('f', 63), out _, out _));
        Assert.False(ExclusionRules.TryNormalize(ExclusionKind.Sha256, new string('z', 64), out _, out _));
    }

    [Fact]
    public void Add_request_validation()
    {
        Assert.Empty(new ExclusionAddRequest(ExclusionKind.Extension, ".log").Validate());
        Assert.NotEmpty(new ExclusionAddRequest(ExclusionKind.Process, "outil.exe").Validate());
        Assert.NotEmpty(new ExclusionAddRequest(ExclusionKind.Extension, " ").Validate());
        Assert.NotEmpty(new ExclusionAddRequest(ExclusionKind.Extension, ".log", (ExclusionScope)42).Validate());
        Assert.NotEmpty(new ExclusionAddRequest(ExclusionKind.Extension, ".log", Reason: new string('x', 201)).Validate());
    }
}

public class WeekdaysRecurrenceTests
{
    [Fact]
    public void Weekdays_recurrence_round_trips() =>
        Assert.Equal("weekdays@08:15", ScanRecurrence.Parse("weekdays@08:15").ToString());

    [Fact]
    public void Weekdays_recurrence_skips_the_weekend()
    {
        var r = new ScanRecurrence(ScheduleFrequency.Weekdays, null, new TimeOnly(8, 0));
        var fridayEvening = new DateTime(2026, 12, 4, 18, 0, 0, DateTimeKind.Utc);
        Assert.Equal(DayOfWeek.Friday, fridayEvening.DayOfWeek);
        Assert.Equal(new DateTime(2026, 12, 7, 8, 0, 0, DateTimeKind.Utc), r.NextOccurrenceUtc(fridayEvening, TimeZoneInfo.Utc));

        var mondayMorning = new DateTime(2026, 12, 7, 7, 0, 0, DateTimeKind.Utc);
        Assert.Equal(new DateTime(2026, 12, 7, 8, 0, 0, DateTimeKind.Utc), r.NextOccurrenceUtc(mondayMorning, TimeZoneInfo.Utc));
    }

    [Fact]
    public void Create_request_validation()
    {
        Assert.Empty(new ScheduledScanCreateRequest(ScheduleFrequency.Weekdays, null, "08:00").Validate());
        Assert.Empty(new ScheduledScanCreateRequest(ScheduleFrequency.Weekly, DayOfWeek.Friday, "22:00", ScanType.Full).Validate());
        Assert.NotEmpty(new ScheduledScanCreateRequest(ScheduleFrequency.Weekly, null, "22:00").Validate());
        Assert.NotEmpty(new ScheduledScanCreateRequest((ScheduleFrequency)9, null, "22:00").Validate());
        Assert.NotEmpty(new ScheduledScanCreateRequest(ScheduleFrequency.Daily, null, "22:00", ScanType.Custom).Validate());
    }
}
