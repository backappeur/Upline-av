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
public sealed class ScreenshotCapture(Window window, ShellViewModel shell, AgentConnection connection, string outputDirectory)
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

            LocalizationManager.Instance.SetCulture(CultureInfo.GetCultureInfo("en-US"));
            foreach (var page in new[] { "dashboard", "protection", "history" })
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
