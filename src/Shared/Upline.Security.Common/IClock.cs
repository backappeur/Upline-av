namespace Upline.Security.Common;

/// <summary>Horloge injectable : toutes les dates du produit sont en UTC.</summary>
public interface IClock
{
    DateTime UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public static SystemClock Instance { get; } = new();

    public DateTime UtcNow => DateTime.UtcNow;
}
