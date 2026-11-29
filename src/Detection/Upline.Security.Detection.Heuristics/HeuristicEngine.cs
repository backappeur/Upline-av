using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Upline.Security.Common;
using Upline.Security.Contracts.Modules;
using Upline.Security.Detection.Contracts;

namespace Upline.Security.Detection.Heuristics;

/// <summary>Indicateur heuristique : un signal, jamais une preuve.</summary>
public sealed record HeuristicIndicator(string Code, string Description, double Weight, ThreatCategory Category = ThreatCategory.Unknown);

/// <summary>
/// Moteur heuristique : structures PE inhabituelles, noms de fichiers trompeurs, scripts
/// téléchargeant et exécutant du code, commandes typiques des rançongiciels, notes de rançon.
/// Il ne produit au plus qu'un verdict <see cref="DetectionStatus.Suspicious"/> : jamais une détection
/// confirmée, jamais d'action destructive sur cette seule base.
/// </summary>
public sealed class HeuristicEngine(IClock clock) : IDetectionEngine, ISecurityModule
{
    public const string Id = "detection.heuristics";
    public const int MaxReadBytes = 16 * 1024 * 1024;
    public const int MaxTextBytes = 2 * 1024 * 1024;

    /// <summary>Score combiné à partir duquel le fichier est signalé comme suspect.</summary>
    public const double SuspiciousThreshold = 0.5;

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase) { ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".lnk", ".msi", ".dll", ".cpl", ".jar" };
    private static readonly HashSet<string> DocumentExtensions = new(StringComparer.OrdinalIgnoreCase) { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar" };
    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase) { ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd" };
    private static readonly HashSet<string> PackerSections = new(StringComparer.OrdinalIgnoreCase) { "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".MPRESS1", ".MPRESS2", ".petite", ".nsp0", ".nsp1", ".themida", ".vmp0", ".vmp1", ".enigma1" };

    private static readonly (Regex Pattern, HeuristicIndicator Indicator)[] ScriptRules =
    [
        (Rx(@"-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{100,}"), new("SCRIPT_ENCODED_COMMAND", "Commande PowerShell encodée en Base64", 0.3, ThreatCategory.Trojan)),
        (Rx(@"(?=.*-w(indowstyle)?\s+hidden)(?=.*-(ep|executionpolicy)\s+bypass)"), new("SCRIPT_HIDDEN_BYPASS", "Fenêtre masquée et contournement de la stratégie d'exécution", 0.2, ThreatCategory.Trojan)),
        (Rx(@"(downloadstring|downloadfile|downloaddata|invoke-webrequest|net\.webclient|bitsadmin\s+/transfer|certutil(\.exe)?\s+-urlcache)[\s\S]{0,400}(\biex\b|invoke-expression|start-process|\.run\(|shellexecute)|(\biex\b|invoke-expression)[\s\S]{0,200}(downloadstring|downloaddata|invoke-webrequest|net\.webclient)"), new("SCRIPT_DOWNLOAD_EXECUTE", "Téléchargement suivi d'une exécution", 0.3, ThreatCategory.Trojan)),
        (Rx(@"set-mppreference\s+[^\r\n]*-disable(realtimemonitoring|behaviormonitoring|ioavprotection)\s+(\$true|1)"), new("SCRIPT_DISABLE_DEFENDER", "Tentative de désactiver Microsoft Defender", 0.35, ThreatCategory.Trojan)),
    ];

    private static readonly (Regex Pattern, string Description)[] RansomwareCommands =
    [
        (Rx(@"vssadmin(\.exe)?\s+delete\s+shadows"), "suppression des clichés instantanés (vssadmin)"),
        (Rx(@"wmic(\.exe)?\s+shadowcopy\s+delete"), "suppression des clichés instantanés (wmic)"),
        (Rx(@"bcdedit(\.exe)?\s+/set\s+\{default\}\s+(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)"), "désactivation de la récupération Windows"),
        (Rx(@"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)"), "suppression des sauvegardes Windows"),
    ];

    private static readonly Regex RansomNote = Rx(@"(your (important )?files (have been|are) encrypted|vos fichiers (ont été|sont) (chiffrés|cryptés))");
    private static readonly Regex RansomPayment = Rx(@"(bitcoin|\bbtc\b|monero|\.onion\b|tor browser)");

    public string EngineId => Id;

    public string ModuleId => Id;

    public Version EngineVersion { get; } = new(2, 0, 0);

    public string Version => EngineVersion.ToString(3);

    public ModuleCategory Category => ModuleCategory.Detection;

    public bool IsRequired => false;

    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task ShutdownAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task<ModuleHealth> GetHealthAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new ModuleHealth(Id, Version, ModuleStatus.Healthy, clock.UtcNow, "Analyse heuristique PE, noms de fichiers, scripts et notes de rançon."));

    async Task<EngineHealth> IDetectionEngine.GetHealthAsync(CancellationToken cancellationToken)
    {
        var health = await GetHealthAsync(cancellationToken).ConfigureAwait(false);
        return new EngineHealth(Id, true, health.Message, health.CheckedAt);
    }

    public async Task<DetectionResult> AnalyzeAsync(ScanContext context, Stream content, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(content);
        var length = (int)Math.Min(context.FileSize, MaxReadBytes);
        var buffer = ArrayPool<byte>.Shared.Rent(Math.Max(length, 1));
        try
        {
            var read = 0;
            while (read < length)
            {
                var n = await content.ReadAsync(buffer.AsMemory(read, length - read), cancellationToken).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }

                read += n;
            }

            var indicators = Evaluate(context.FilePath, context.FileSize, buffer.AsSpan(0, read));
            return ToResult(indicators);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    /// <summary>Calcule les indicateurs d'un fichier (méthode pure, testable).</summary>
    public static IReadOnlyList<HeuristicIndicator> Evaluate(string filePath, long fileSize, ReadOnlySpan<byte> data)
    {
        var indicators = new List<HeuristicIndicator>();
        EvaluateName(Path.GetFileName(filePath), indicators);

        if (PeAnalyzer.LooksLikePe(data) && PeAnalyzer.TryParse(data) is { } pe)
        {
            EvaluatePe(pe, fileSize, indicators);
        }
        else if (data.Length <= MaxTextBytes && LooksLikeText(data))
        {
            var text = DecodeText(data);
            if (ScriptExtensions.Contains(Path.GetExtension(filePath)))
            {
                EvaluateScript(text, indicators);
            }

            EvaluateRansomwareText(text, indicators);
        }

        return indicators;
    }

    public static double CombinedScore(IEnumerable<HeuristicIndicator> indicators) =>
        1 - indicators.Aggregate(1d, (remaining, i) => remaining * (1 - Math.Clamp(i.Weight, 0, 0.95)));

    private DetectionResult ToResult(IReadOnlyList<HeuristicIndicator> indicators)
    {
        if (indicators.Count == 0)
        {
            return new DetectionResult(Id, DetectionStatus.Clean, 0, ThreatSeverity.Unknown, "Aucun indicateur heuristique.", clock.UtcNow);
        }

        var score = Math.Round(CombinedScore(indicators), 3);
        var details = string.Join(" ; ", indicators.Select(i => i.Description));
        if (score < SuspiciousThreshold)
        {
            return new DetectionResult(Id, DetectionStatus.Clean, 0, ThreatSeverity.Unknown, $"Indicateurs faibles sous le seuil ({score.ToString("0.00", CultureInfo.InvariantCulture)}) : {details}.", clock.UtcNow);
        }

        var primary = indicators.OrderByDescending(i => i.Weight).First();
        var ransomware = indicators.Any(i => i.Category == ThreatCategory.Ransomware);
        var category = ransomware ? ThreatCategory.Ransomware : primary.Category;
        var severity = ransomware ? ThreatSeverity.High : ThreatSeverity.Medium;
        var name = "Heur.Suspicious." + string.Concat(primary.Code.Split('_').Select(p => p[..1] + p[1..].ToLowerInvariant()));
        return new DetectionResult(Id, DetectionStatus.Suspicious, Math.Min(score, 0.85), severity, $"Indicateurs heuristiques (score {score.ToString("0.00", CultureInfo.InvariantCulture)}) : {details}.", clock.UtcNow, name, category);
    }

    private static void EvaluateName(string name, List<HeuristicIndicator> indicators)
    {
        if (name.Contains('‮', StringComparison.Ordinal))
        {
            indicators.Add(new("NAME_RTLO", "Nom de fichier contenant un caractère d'inversion de texte (RLO) pour masquer l'extension", 0.6, ThreatCategory.Trojan));
        }

        var extension = Path.GetExtension(name);
        var inner = Path.GetExtension(Path.GetFileNameWithoutExtension(name));
        if (ExecutableExtensions.Contains(extension) && DocumentExtensions.Contains(inner))
        {
            indicators.Add(new("NAME_DOUBLE_EXTENSION", $"Double extension trompeuse ({inner}{extension})", 0.45, ThreatCategory.Trojan));
        }
    }

    private static void EvaluatePe(PeInfo pe, long fileSize, List<HeuristicIndicator> indicators)
    {
        var packed = pe.Sections.Where(s => PackerSections.Contains(s.Name)).Select(s => s.Name).ToList();
        if (packed.Count > 0)
        {
            indicators.Add(new("PE_PACKER", $"Sections de compresseur d'exécutable ({string.Join(", ", packed)})", 0.2));
        }

        var highEntropy = pe.Sections.Where(s => s.IsExecutable && s.Entropy > 7.2).ToList();
        if (highEntropy.Count > 0)
        {
            indicators.Add(new("PE_HIGH_ENTROPY_CODE", $"Code compressé ou chiffré (entropie {highEntropy.Max(s => s.Entropy)!.Value.ToString("0.0", CultureInfo.InvariantCulture)} bits/octet)", 0.25));
        }

        if (pe.Sections.Any(s => s.IsExecutable && s.IsWritable))
        {
            indicators.Add(new("PE_WRITABLE_CODE", "Section à la fois exécutable et modifiable", 0.25));
        }

        if (pe.Sections.Count == 0 || pe.Sections.Count > 20)
        {
            indicators.Add(new("PE_SECTION_COUNT", $"Nombre de sections anormal ({pe.Sections.Count})", 0.15));
        }

        if (!pe.IsDll && pe.ImportDirectorySize == 0)
        {
            indicators.Add(new("PE_NO_IMPORTS", "Exécutable sans table d'importation", 0.2));
        }

        if (pe.EntryPoint != 0 && pe.Sections.Count > 0)
        {
            var entrySection = pe.Sections.FirstOrDefault(s => pe.EntryPoint >= s.VirtualAddress && pe.EntryPoint < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize));
            if (entrySection is null)
            {
                indicators.Add(new("PE_ENTRY_OUTSIDE", "Point d'entrée hors de toute section", 0.3));
            }
            else if (!entrySection.IsExecutable)
            {
                indicators.Add(new("PE_ENTRY_NON_CODE", $"Point d'entrée dans une section non exécutable ({entrySection.Name})", 0.25));
            }
        }

        if (pe.DeclaredEnd > fileSize)
        {
            indicators.Add(new("PE_TRUNCATED", "Sections déclarées au-delà de la fin du fichier", 0.1));
        }
    }

    private static void EvaluateScript(string text, List<HeuristicIndicator> indicators)
    {
        foreach (var (pattern, indicator) in ScriptRules)
        {
            if (SafeIsMatch(pattern, text))
            {
                indicators.Add(indicator);
            }
        }
    }

    private static void EvaluateRansomwareText(string text, List<HeuristicIndicator> indicators)
    {
        var commands = RansomwareCommands.Where(r => SafeIsMatch(r.Pattern, text)).Select(r => r.Description).ToList();
        if (commands.Count > 0)
        {
            indicators.Add(new("RANSOM_RECOVERY_SABOTAGE", $"Commandes typiques des rançongiciels : {string.Join(", ", commands)}", commands.Count >= 2 ? 0.5 : 0.3, ThreatCategory.Ransomware));
        }

        if (SafeIsMatch(RansomNote, text) && SafeIsMatch(RansomPayment, text))
        {
            indicators.Add(new("RANSOM_NOTE", "Texte de demande de rançon (fichiers chiffrés + paiement)", 0.5, ThreatCategory.Ransomware));
        }
    }

    private static bool LooksLikeText(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return false;
        }

        if (data.Length >= 2 && ((data[0] == 0xFF && data[1] == 0xFE) || (data[0] == 0xFE && data[1] == 0xFF)))
        {
            return true;
        }

        var sample = data[..Math.Min(data.Length, 4096)];
        var control = 0;
        foreach (var b in sample)
        {
            if (b == 0)
            {
                return false;
            }

            if (b < 0x09 || (b > 0x0D && b < 0x20))
            {
                control++;
            }
        }

        return control * 20 < sample.Length;
    }

    private static string DecodeText(ReadOnlySpan<byte> data)
    {
        if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(data[2..]);
        }

        if (data.Length >= 2 && data[0] == 0xFE && data[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(data[2..]);
        }

        return Encoding.UTF8.GetString(data);
    }

    private static bool SafeIsMatch(Regex regex, string text)
    {
        try
        {
            return regex.IsMatch(text);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static Regex Rx(string pattern) =>
        new(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline, RegexTimeout);
}
