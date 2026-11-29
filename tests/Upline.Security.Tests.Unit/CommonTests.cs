using Upline.Security.Common;

namespace Upline.Security.Tests.Unit;

public class Sha256HashTests
{
    [Fact]
    public void Normalize_returns_lowercase_hex()
    {
        var upper = new string('A', 64);
        Assert.Equal(new string('a', 64), Sha256Hash.Normalize($"  {upper} "));
    }

    [Theory]
    [InlineData("")]
    [InlineData("abc")]
    [InlineData("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public void Normalize_rejects_invalid_values(string value)
    {
        Assert.Throws<FormatException>(() => Sha256Hash.Normalize(value));
        Assert.False(Sha256Hash.TryNormalize(value, out _));
    }

    [Fact]
    public void FromBytes_requires_32_bytes()
    {
        Assert.Throws<ArgumentException>(() => Sha256Hash.FromBytes(new byte[31]));
        Assert.Equal(64, Sha256Hash.FromBytes(new byte[32]).Length);
    }
}

public class PathValidatorTests
{
    private static string Root => OperatingSystem.IsWindows() ? @"C:\" : "/";

    [Fact]
    public void Accepts_absolute_local_path()
    {
        var path = Path.Combine(Root, "Users", "Public", "file.txt");
        Assert.True(PathValidator.TryValidateClientPath(path, out var full, out var error), error);
        Assert.Equal(Path.GetFullPath(path), full);
    }

    [Theory]
    [InlineData("relative/file.txt")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(@"\\server\share\file.txt")]
    [InlineData(@"\\?\C:\Windows\file.txt")]
    [InlineData(@"\\.\PhysicalDrive0")]
    [InlineData("//server/share")]
    public void Rejects_relative_network_and_device_paths(string path)
    {
        Assert.False(PathValidator.TryValidateClientPath(path, out _, out var error));
        Assert.NotNull(error);
    }

    [Fact]
    public void Rejects_traversal_segments()
    {
        var path = Root + string.Join(Path.DirectorySeparatorChar, "data", "..", "secret.txt");
        Assert.False(PathValidator.TryValidateClientPath(path, out _, out _));
    }

    [Fact]
    public void Rejects_control_characters()
    {
        Assert.False(PathValidator.TryValidateClientPath(Root + "a\u0000b", out _, out _));
    }

    [Fact]
    public void Rejects_reserved_device_names()
    {
        Assert.False(PathValidator.TryValidateClientPath(Path.Combine(Root, "tmp", "CON.txt"), out _, out _));
    }

    [Fact]
    public void Rejects_too_long_paths()
    {
        Assert.False(PathValidator.TryValidateClientPath(Root + new string('a', PathValidator.MaxPathLength + 1), out _, out _));
    }

    [Fact]
    public void IsWithin_detects_escape_from_root()
    {
        var root = Path.Combine(Path.GetTempPath(), "upline-root");
        Assert.True(PathValidator.IsWithin(root, Path.Combine(root, "a", "b.txt")));
        Assert.False(PathValidator.IsWithin(root, Path.Combine(root, "..", "other.txt")));
        Assert.False(PathValidator.IsWithin(root, root + "-sibling"));
    }
}

public class GuardTests
{
    [Fact]
    public void Utc_rejects_local_dates()
    {
        Assert.Throws<ArgumentException>(() => Guard.Utc(DateTime.Now));
        Assert.Equal(DateTimeKind.Utc, Guard.Utc(DateTime.UtcNow).Kind);
    }

    [Fact]
    public void InRange_rejects_nan()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Guard.InRange(double.NaN, 0, 1));
    }
}
