using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Detection.Yara;

/// <summary>Correspondance d'une règle avec ses métadonnées UPLINE.</summary>
public sealed record YaraMatch(string RuleName, IReadOnlyDictionary<string, string> Metadata)
{
    public string ThreatName => Metadata.TryGetValue("threat_name", out var name) && !string.IsNullOrWhiteSpace(name) ? name : RuleName;

    public bool IsSuspiciousOnly => !string.Equals(Get("verdict"), "detected", StringComparison.OrdinalIgnoreCase);

    public ThreatCategory Category => Enum.TryParse<ThreatCategory>(Get("category"), true, out var c) && Enum.IsDefined(c) ? c : ThreatCategory.Unknown;

    public ThreatSeverity Severity => Enum.TryParse<ThreatSeverity>(Get("severity"), true, out var s) && Enum.IsDefined(s) ? s : ThreatSeverity.Medium;

    /// <summary>Confiance déclarée par la règle (0–100), bornée.</summary>
    public double Confidence => int.TryParse(Get("confidence"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? Math.Clamp(v, 1, 100) / 100d : 0.6;

    private string? Get(string key) => Metadata.TryGetValue(key, out var value) ? value : null;
}

/// <summary>Règles YARA compilées (handle natif). Thread-safe pour l'analyse (limite YARA : 32 fils).</summary>
public sealed unsafe class CompiledYaraRules : IDisposable
{
    private IntPtr _rules;

    private CompiledYaraRules(IntPtr rules, int ruleCount)
    {
        _rules = rules;
        RuleCount = ruleCount;
    }

    public int RuleCount { get; }

    /// <summary>Compile les règles ; toute erreur de syntaxe fait échouer la compilation en bloc.</summary>
    public static CompiledYaraRules Compile(string source, out IReadOnlyList<string> warnings)
    {
        ArgumentNullException.ThrowIfNull(source);
        Check(YaraNative.yr_compiler_create(out var compiler), "yr_compiler_create");
        var messages = new CompilerMessages();
        var handle = GCHandle.Alloc(messages);
        try
        {
            YaraNative.yr_compiler_set_callback(compiler, &OnCompilerMessage, GCHandle.ToIntPtr(handle));
            var bytes = Encoding.UTF8.GetBytes(source + '\0');
            var ns = "upline\0"u8.ToArray();
            int errors;
            fixed (byte* rules = bytes)
            fixed (byte* nameSpace = ns)
            {
                errors = YaraNative.yr_compiler_add_string(compiler, rules, nameSpace);
            }

            if (errors > 0)
            {
                throw new FormatException("Règles YARA invalides : " + string.Join(" | ", messages.Errors));
            }

            Check(YaraNative.yr_compiler_get_rules(compiler, out var compiled), "yr_compiler_get_rules");
            warnings = messages.Warnings;
            return new CompiledYaraRules(compiled, CountRules(source));
        }
        finally
        {
            YaraNative.yr_compiler_destroy(compiler);
            handle.Free();
        }
    }

    public IReadOnlyList<YaraMatch> Scan(ReadOnlySpan<byte> data, int timeoutSeconds)
    {
        ObjectDisposedException.ThrowIf(_rules == IntPtr.Zero, this);
        var matches = new List<YaraMatch>();
        var handle = GCHandle.Alloc(matches);
        try
        {
            int result;
            fixed (byte* buffer = data)
            {
                result = YaraNative.yr_rules_scan_mem(_rules, buffer, (nuint)data.Length, YaraNative.ScanFlagsFastMode, &OnScanMessage, GCHandle.ToIntPtr(handle), timeoutSeconds);
            }

            if (result != YaraNative.ErrorSuccess)
            {
                throw new InvalidOperationException($"Analyse YARA interrompue (code libyara {result}).");
            }

            return matches;
        }
        finally
        {
            handle.Free();
        }
    }

    public void Dispose()
    {
        var rules = Interlocked.Exchange(ref _rules, IntPtr.Zero);
        if (rules != IntPtr.Zero)
        {
            _ = YaraNative.yr_rules_destroy(rules);
        }
    }

    private static int CountRules(string source) =>
        System.Text.RegularExpressions.Regex.Count(source, @"(?m)^\s*(?:private\s+|global\s+)*rule\s+\w+");

    private static void Check(int code, string function)
    {
        if (code != YaraNative.ErrorSuccess)
        {
            throw new InvalidOperationException($"{function} a échoué (code libyara {code}).");
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    private static void OnCompilerMessage(int errorLevel, byte* fileName, int lineNumber, IntPtr rule, byte* message, IntPtr userData)
    {
        if (GCHandle.FromIntPtr(userData).Target is not CompilerMessages messages)
        {
            return;
        }

        var text = $"ligne {lineNumber} : {YaraNative.ReadString((IntPtr)message)}";
        (errorLevel == 0 ? messages.Errors : messages.Warnings).Add(text);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    private static int OnScanMessage(IntPtr context, int message, IntPtr messageData, IntPtr userData)
    {
        if (message != YaraNative.CallbackMsgRuleMatching || GCHandle.FromIntPtr(userData).Target is not List<YaraMatch> matches)
        {
            return YaraNative.CallbackContinue;
        }

        var name = YaraNative.ReadString(Marshal.ReadIntPtr(messageData, YaraNative.RuleIdentifierOffset)) ?? "?";
        var metadata = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var meta = Marshal.ReadIntPtr(messageData, YaraNative.RuleMetasOffset);
        for (var i = 0; meta != IntPtr.Zero && i < 64; i++)
        {
            var current = meta + (i * YaraNative.MetaSize);
            var key = YaraNative.ReadString(Marshal.ReadIntPtr(current, 0));
            var type = Marshal.ReadInt32(current, 24);
            var flags = Marshal.ReadInt32(current, 28);
            if (key is not null)
            {
                metadata[key] = type switch
                {
                    YaraNative.MetaTypeString => YaraNative.ReadString(Marshal.ReadIntPtr(current, 8)) ?? string.Empty,
                    YaraNative.MetaTypeBoolean => Marshal.ReadInt64(current, 16) != 0 ? "true" : "false",
                    _ => Marshal.ReadInt64(current, 16).ToString(CultureInfo.InvariantCulture),
                };
            }

            if ((flags & YaraNative.MetaFlagsLastInRule) != 0)
            {
                break;
            }
        }

        matches.Add(new YaraMatch(name, metadata));
        return YaraNative.CallbackContinue;
    }

    private sealed class CompilerMessages
    {
        public List<string> Errors { get; } = [];

        public List<string> Warnings { get; } = [];
    }
}
