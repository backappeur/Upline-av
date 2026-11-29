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
public sealed class ScreenshotCapture(Window window, ShellViewModel shell, AgentConnection connection, string outputDirectory, string? demoScanDirectory = null)
{
    private static readonly string[] Pages =
    [
        "dashboard", "protection", "scan", "threats", "quarantine", "ransomware",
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

            if (demoScanDirectory is not null)
            {
                index = await CaptureDemoScanAsync(index, log);
            }

            LocalizationManager.Instance.SetCulture(CultureInfo.GetCultureInfo("en-US"));
            foreach (var page in new[] { "dashboard", "scan", "threats", "reports" })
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
