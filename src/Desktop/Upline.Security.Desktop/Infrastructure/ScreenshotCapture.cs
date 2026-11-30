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
        "dashboard", "protection", "scan", "threats", "quarantine", "ransomware",
        "history", "reports", "updates", "license", "settings", "about",
    ];

    /// <summary>Dossier de test protégé pour la démonstration anti-ransomware (contient UPLINE-SIMULATION.txt).</summary>
    public string? DemoRansomwareDirectory { get; init; }

    /// <summary>Simulateur de rançongiciel inoffensif (samples/ransomware-simulator).</summary>
    public string? DemoRansomwareScript { get; init; }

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
                index = await CaptureDemoScanAsync(index, log);
            }

            if (DemoRansomwareDirectory is not null && DemoRansomwareScript is not null)
            {
                index = await CaptureDemoRansomwareAsync(index, log);
            }

            LocalizationManager.Instance.SetCulture(CultureInfo.GetCultureInfo("en-US"));
            foreach (var page in new[] { "dashboard", "scan", "threats", "reports", "updates", "ransomware" })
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

    /// <summary>
    /// Démonstration réelle anti-ransomware : le dossier de test préparé par la CI est ajouté aux dossiers
    /// protégés, puis le simulateur inoffensif (chiffrement AES + renommage en série) y est lancé.
    /// Le service doit détecter et arrêter le processus : les captures montrent l'incident réel.
    /// </summary>
    private async Task<int> CaptureDemoRansomwareAsync(int index, List<string> log)
    {
        shell.Navigate("ransomware");
        await Task.Delay(1500);
        if (shell.CurrentPage is not RansomwareViewModel page)
        {
            log.Add("ransomware page not available");
            return index;
        }

        page.SetFolders([.. page.Folders.Select(f => f.Path), DemoRansomwareDirectory!]);
        page.Enabled = true;
        await page.SaveAsync();
        log.Add($"ransomware settings: {page.SettingsMessage} status={page.StatusTitle} / {page.StatusDetail}");
        await Task.Delay(2500);
        await page.RefreshAsync();
        await Task.Delay(1200);
        await SnapAsync($"{index++:00}-ransomware-protected-fr.png", log);

        using var simulator = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("powershell.exe")
        {
            ArgumentList = { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", DemoRansomwareScript!, "-Target", DemoRansomwareDirectory! },
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        });
        if (simulator is null)
        {
            log.Add("simulator not started");
            return index;
        }

        var output = simulator.StandardOutput.ReadToEndAsync();
        var exited = await Task.Run(() => simulator.WaitForExit(60_000));
        log.Add($"simulator pid={simulator.Id} exited={exited} code={(exited ? simulator.ExitCode : -1)}");
        log.Add("simulator output: " + (await output).Replace(Environment.NewLine, " | ", StringComparison.Ordinal));
        var encrypted = Directory.GetFiles(DemoRansomwareDirectory!, "*.upline-locked").Length;
        var remaining = Directory.GetFiles(DemoRansomwareDirectory!).Length;
        log.Add($"files encrypted={encrypted} total={remaining}");

        var deadline = DateTime.UtcNow.AddSeconds(15);
        do
        {
            await page.RefreshAsync();
            await Task.Delay(500);
        }
        while (page.Incidents.Count == 0 && DateTime.UtcNow < deadline);

        log.Add($"ransomware incidents={page.Incidents.Count} blocked={page.BlockedCount} events={page.EventsCount} alert={page.AlertMessage}");
        await Task.Delay(1200);
        FindScrollViewer(window)?.ScrollToTop();
        await SnapAsync($"{index++:00}-ransomware-blocked-fr.png", log);
        if (FindScrollViewer(window) is { } scroller)
        {
            scroller.ScrollToVerticalOffset(520);
            await Task.Delay(900);
            await SnapAsync($"{index++:00}-ransomware-incident-fr.png", log);
            scroller.ScrollToEnd();
            await Task.Delay(900);
            await SnapAsync($"{index++:00}-ransomware-settings-fr.png", log);
        }

        foreach (var other in new[] { "threats", "history", "protection", "dashboard" })
        {
            await CaptureAsync(other, $"{index++:00}-{other}-after-ransomware-fr.png", log);
        }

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
