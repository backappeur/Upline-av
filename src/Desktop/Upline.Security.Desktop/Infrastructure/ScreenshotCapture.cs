using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Upline.Security.Desktop.ViewModels;
using Upline.Security.Localization;

namespace Upline.Security.Desktop.Infrastructure;

/// <summary>
/// Outil de documentation : parcourt les pages de l'interface réelle, connectée au service,
/// et enregistre une capture PNG de chacune. N'est actif qu'avec --capture-screenshots.
/// </summary>
public sealed class ScreenshotCapture(Window window, ShellViewModel shell, AgentConnection connection, string outputDirectory, string? demoScanDirectory = null, string? demoUpdateDirectory = null)
{
    private static readonly string[] Pages =
    [
        "dashboard", "protection", "scan", "schedule", "exclusions", "threats", "quarantine", "ransomware",
        "history", "reports", "updates", "license", "settings", "about",
    ];

    public async Task RunAsync()
    {
        Directory.CreateDirectory(outputDirectory);
        var log = new List<string>();
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(30);
            while (connection.State != ConnectionState.Connected && DateTime.UtcNow < deadline)
            {
                await Task.Delay(250);
            }

            log.Add($"connection={connection.State} error={connection.LastError}");
            await Task.Delay(1500);

            var index = 1;
            foreach (var page in Pages)
            {
                await CaptureAsync(page, $"{index++:00}-{page}-fr.png", log);
            }

            if (demoUpdateDirectory is not null)
            {
                index = await CaptureDemoUpdateAsync(index, log);
            }

            if (demoScanDirectory is not null)
            {
                index = await CaptureDemoScheduleAndExclusionsAsync(index, log);
                index = await CaptureDemoScanAsync(index, log);
            }

            LocalizationManager.Instance.SetCulture(CultureInfo.GetCultureInfo("en-US"));
            foreach (var page in new[] { "dashboard", "scan", "schedule", "exclusions", "threats", "reports", "updates" })
            {
                await CaptureAsync(page, $"{index++:00}-{page}-en.png", log);
            }
        }
#pragma warning disable CA1031 // Outil de capture : toute erreur est consignée dans capture.log.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            log.Add("ERROR " + ex);
        }
        finally
        {
            await File.WriteAllLinesAsync(Path.Combine(outputDirectory, "capture.log"), log);
            Application.Current.Shutdown(0);
        }
    }

    /// <summary>
    /// Démonstration réelle de la planification et des exclusions : deux analyses planifiées et trois
    /// exclusions sont créées par le service (Named Pipe), puis une extension exécutable est refusée.
    /// L'analyse de démonstration qui suit prouve que le sous-dossier exclu n'est pas analysé.
    /// </summary>
    private async Task<int> CaptureDemoScheduleAndExclusionsAsync(int index, List<string> log)
    {
        shell.Navigate("schedule");
        await Task.Delay(1500);
        if (shell.CurrentPage is ScheduleViewModel schedule)
        {
            schedule.SelectedScanType = schedule.ScanTypes.First(t => t.Value == Contracts.Scanning.ScanType.Quick);
            schedule.SelectedFrequency = schedule.Frequencies.First(f => f.Value == Contracts.Ipc.Payloads.ScheduleFrequency.Weekdays);
            schedule.Time = "08:00";
            await schedule.SubmitAsync();
            log.Add($"schedule create weekdays: {schedule.Message}");
            schedule.SelectedScanType = schedule.ScanTypes.First(t => t.Value == Contracts.Scanning.ScanType.Full);
            schedule.SelectedFrequency = schedule.Frequencies.First(f => f.Value == Contracts.Ipc.Payloads.ScheduleFrequency.Weekly);
            schedule.SelectedDay = schedule.Days.First(d => d.Value == DayOfWeek.Friday);
            schedule.Time = "21:30";
            await schedule.SubmitAsync();
            log.Add($"schedule create weekly full: {schedule.Message}");
            await Task.Delay(1200);
            await SnapAsync($"{index++:00}-schedule-configured-fr.png", log);
        }

        shell.Navigate("exclusions");
        await Task.Delay(1500);
        if (shell.CurrentPage is ExclusionsViewModel exclusions)
        {
            async Task AddAsync(ExclusionInputKind kind, string value, string reason)
            {
                exclusions.SelectedKind = exclusions.Kinds.First(k => k.Value == kind);
                exclusions.Value = value;
                exclusions.Reason = reason;
                await exclusions.AddAsync();
                log.Add($"exclusion add {kind} {value}: {exclusions.Message}");
            }

            var cleanFile = Path.Combine(demoScanDirectory!, "lisez-moi.txt");
            var hash = File.Exists(cleanFile) ? Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(cleanFile))) : new string('0', 64);
            await AddAsync(ExclusionInputKind.Folder, Path.Combine(demoScanDirectory!, "exclu"), "Dossier de démonstration exclu");
            await AddAsync(ExclusionInputKind.Extension, ".bak", "Sauvegardes locales volumineuses");
            await AddAsync(ExclusionInputKind.Sha256, hash, "Fichier de confiance (lisez-moi.txt)");
            await Task.Delay(1200);
            await SnapAsync($"{index++:00}-exclusions-configured-fr.png", log);

            // Refus réel par le service : extension exécutable.
            exclusions.SelectedKind = exclusions.Kinds.First(k => k.Value == ExclusionInputKind.Extension);
            exclusions.Value = ".exe";
            exclusions.Reason = string.Empty;
            await exclusions.AddAsync();
            log.Add($"exclusion refused: {exclusions.Message}");
            await Task.Delay(600);
            await SnapAsync($"{index++:00}-exclusions-refused-fr.png", log);
            exclusions.Value = string.Empty;
        }

        return index;
    }

    /// <summary>
    /// Démonstration réelle : analyse personnalisée d'un dossier préparé par la CI (fichier de test
    /// EICAR inoffensif, script suspect inerte, fichier sain), puis capture des résultats.
    /// </summary>
    private async Task<int> CaptureDemoScanAsync(int index, List<string> log)
    {
        shell.Navigate("scan");
        await Task.Delay(800);
        await shell.ScanPage.StartAsync(Contracts.Scanning.ScanType.Custom, [demoScanDirectory!]);
        log.Add($"demo scan started error={shell.ScanPage.ErrorMessage}");
        await Task.Delay(300);
        await SnapAsync($"{index++:00}-scan-running-fr.png", log);

        var deadline = DateTime.UtcNow.AddSeconds(90);
        while (shell.ScanPage.Progress is not { IsFinished: true } && DateTime.UtcNow < deadline)
        {
            await Task.Delay(250);
        }

        log.Add($"demo scan status={shell.ScanPage.Progress?.Status} threats={shell.ScanPage.Progress?.ThreatsFound} suspicious={shell.ScanPage.Progress?.SuspiciousFound}");
        await Task.Delay(1200);
        await SnapAsync($"{index++:00}-scan-result-fr.png", log);

        foreach (var page in new[] { "threats", "quarantine", "reports", "dashboard" })
        {
            await CaptureAsync(page, $"{index++:00}-{page}-after-scan-fr.png", log);
        }

        // Boîte de confirmation de restauration (aucune restauration n'est effectuée).
        shell.Navigate("quarantine");
        await Task.Delay(1500);
        if (shell.CurrentPage is QuarantineViewModel q && q.Items.FirstOrDefault(i => i.CanAct) is { } item)
        {
            q.RestoreCommand.Execute(item);
            await Task.Delay(900);
            await SnapAsync($"{index++:00}-quarantine-confirm-fr.png", log);
            q.CancelConfirmationCommand.Execute(null);
        }

        return index;
    }

    /// <summary>
    /// Démonstration réelle des mises à jour : la source signée du dépôt (samples/update-feed) est
    /// configurée, interrogée puis installée par le service ; chaque étape du pipeline est capturée.
    /// </summary>
    private async Task<int> CaptureDemoUpdateAsync(int index, List<string> log)
    {
        await CaptureAsync("updates", $"{index++:00}-updates-before-fr.png", log);
        if (shell.CurrentPage is not UpdatesViewModel updates)
        {
            log.Add("updates page not available");
            return index;
        }

        updates.Source = demoUpdateDirectory!;
        updates.Automatic = false;
        await updates.SaveSettingsAsync();
        log.Add($"update settings: {updates.SettingsMessage}");
        await updates.CheckAsync();
        log.Add($"update check: {updates.StatusMessage} offers={updates.Offers.Count}");
        await Task.Delay(1200);
        await SnapAsync($"{index++:00}-updates-available-fr.png", log);

        foreach (var offer in updates.Offers.Where(o => o.IsSupported).ToList())
        {
            await updates.InstallAsync(offer);
            log.Add($"update install {offer.Title} {offer.VersionText}: {updates.StatusMessage}");
        }

        await Task.Delay(1500);
        await SnapAsync($"{index++:00}-updates-installed-fr.png", log);
        if (FindScrollViewer(window) is { } scroller)
        {
            scroller.ScrollToVerticalOffset(330);
            await Task.Delay(900);
            await SnapAsync($"{index++:00}-updates-pipeline-fr.png", log);
            scroller.ScrollToEnd();
            await Task.Delay(900);
            await SnapAsync($"{index++:00}-updates-history-fr.png", log);
        }

        await CaptureAsync("dashboard", $"{index++:00}-dashboard-after-update-fr.png", log);
        return index;
    }

    private static System.Windows.Controls.ScrollViewer? FindScrollViewer(DependencyObject root)
    {
        // Le ScrollViewer de la page affichée (le plus profond ayant un contenu défilable).
        System.Windows.Controls.ScrollViewer? found = null;
        var stack = new Stack<DependencyObject>([root]);
        while (stack.Count > 0)
        {
            var node = stack.Pop();
            if (node is System.Windows.Controls.ScrollViewer sv && sv.ScrollableHeight > 0 && sv.IsVisible)
            {
                found = sv;
            }

            for (var i = 0; i < System.Windows.Media.VisualTreeHelper.GetChildrenCount(node); i++)
            {
                stack.Push(System.Windows.Media.VisualTreeHelper.GetChild(node, i));
            }
        }

        return found;
    }

    private async Task SnapAsync(string fileName, List<string> log)
    {
        window.UpdateLayout();
        await Task.Delay(200);
        Render(fileName);
        log.Add($"{fileName} page={shell.SelectedItem?.Key} error={shell.CurrentPage?.ErrorMessage}");
    }

    private void Render(string fileName)
    {
        var scale = 1.5;
        var root = (FrameworkElement)window.Content;
        var bitmap = new RenderTargetBitmap((int)(root.ActualWidth * scale), (int)(root.ActualHeight * scale), 96 * scale, 96 * scale, PixelFormats.Pbgra32);
        bitmap.Render(root);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = File.Create(Path.Combine(outputDirectory, fileName));
        encoder.Save(stream);
    }

    private async Task CaptureAsync(string page, string fileName, List<string> log)
    {
        shell.Navigate(page);
        var deadline = DateTime.UtcNow.AddSeconds(10);
        await Task.Delay(400);
        while (shell.CurrentPage is { IsLoading: true } && DateTime.UtcNow < deadline)
        {
            await Task.Delay(100);
        }

        // Laisse les animations d'entrée se terminer.
        await Task.Delay(1400);
        window.UpdateLayout();

        var dpi = VisualTreeHelper.GetDpi(window);
        var scale = 1.5;
        var root = (FrameworkElement)window.Content;
        var bitmap = new RenderTargetBitmap(
            (int)(root.ActualWidth * scale),
            (int)(root.ActualHeight * scale),
            96 * scale,
            96 * scale,
            PixelFormats.Pbgra32);
        bitmap.Render(root);

        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        await using var stream = File.Create(Path.Combine(outputDirectory, fileName));
        encoder.Save(stream);
        log.Add($"{fileName} page={page} error={shell.CurrentPage?.ErrorMessage} dpi={dpi.PixelsPerDip}");
    }
}
