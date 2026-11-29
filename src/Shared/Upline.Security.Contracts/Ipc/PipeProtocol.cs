using System.Text.Json;
using System.Text.Json.Serialization;

namespace Upline.Security.Contracts.Ipc;

public static class PipeProtocol
{
    /// <summary>Version du protocole. Toute évolution incompatible l'incrémente.</summary>
    public const int CurrentVersion = 1;

    /// <summary>Taille maximale d'une trame (protection contre l'épuisement mémoire).</summary>
    public const int MaxFrameBytes = 1024 * 1024;

    /// <summary>Taille maximale de la charge utile d'une requête.</summary>
    public const int MaxRequestPayloadChars = 64 * 1024;

    public const int MaxOperationNameLength = 64;

    public static JsonSerializerOptions JsonOptions { get; } = CreateOptions();

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            MaxDepth = 32,
            AllowTrailingCommas = false,
            ReadCommentHandling = JsonCommentHandling.Disallow,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        };
        options.Converters.Add(new JsonStringEnumConverter(allowIntegerValues: false));
        options.MakeReadOnly(populateMissingResolver: true);
        return options;
    }

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, JsonOptions);

    public static T? Deserialize<T>(string json) => JsonSerializer.Deserialize<T>(json, JsonOptions);
}
