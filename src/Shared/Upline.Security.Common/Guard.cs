using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Upline.Security.Common;

/// <summary>Validations d'arguments homogènes.</summary>
public static class Guard
{
    public static string NotNullOrWhiteSpace([NotNull] string? value, [CallerArgumentExpression(nameof(value))] string? name = null)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("La valeur ne peut pas être vide.", name);
        }

        return value;
    }

    public static Guid NotEmpty(Guid value, [CallerArgumentExpression(nameof(value))] string? name = null)
    {
        if (value == Guid.Empty)
        {
            throw new ArgumentException("L'identifiant ne peut pas être vide.", name);
        }

        return value;
    }

    public static double InRange(double value, double min, double max, [CallerArgumentExpression(nameof(value))] string? name = null)
    {
        if (double.IsNaN(value) || value < min || value > max)
        {
            throw new ArgumentOutOfRangeException(name, value, $"La valeur doit être comprise entre {min} et {max}.");
        }

        return value;
    }

    public static long NotNegative(long value, [CallerArgumentExpression(nameof(value))] string? name = null)
    {
        if (value < 0)
        {
            throw new ArgumentOutOfRangeException(name, value, "La valeur ne peut pas être négative.");
        }

        return value;
    }

    public static DateTime Utc(DateTime value, [CallerArgumentExpression(nameof(value))] string? name = null)
    {
        if (value.Kind != DateTimeKind.Utc)
        {
            throw new ArgumentException("La date doit être exprimée en UTC.", name);
        }

        return value;
    }
}
