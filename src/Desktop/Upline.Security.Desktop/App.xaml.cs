using System.Globalization;
using System.IO;
using System.Windows;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Common;
using Upline.Security.Desktop.Infrastructure;
using Upline.Security.Desktop.ViewModels;
using Upline.Security.Desktop.Views;
using Upline.Security.Localization;

namespace Upline.Security.Desktop;

/// <summary>
/// Point d'entrée de l'interface. Arguments :
///   --lang fr|en              force la langue ;
///   --capture-screenshots DIR  mode outil : capture chaque page en PNG puis quitte (documentation/CI) ;
///   --demo-scan DIR            avec le mode capture : analyse réellement DIR et capture les résultats.
///   --demo-update DIR          avec le mode capture : installe réellement les mises à jour signées de DIR.
///   --demo-ransomware DIR      avec le mode capture : protège DIR (dossier de test) et y lance le simulateur
///                              de rançongiciel --demo-ransomware-script FILE, puis capture le blocage réel.
/// Variable UPLINE_ALLOW_CONSOLE_AGENT=1 : accepte un agent lancé en console (développement uniquement).
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001", Justification = "Ressources libérées dans OnExit, fin de vie de l'application.")]
public partial class App : Application
{
    private Mutex? _singleInstance;
    private AgentConnection? _connection;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var args = e.Args;
        var captureDir = GetArg(args, "--capture-screenshots");

        if (captureDir is null)
        {
            _singleInstance = new Mutex(initiallyOwned: true, @"Local\UplineSecurityDesktop", out var isFirst);
            if (!isFirst)
            {
                Shutdown(0);
                return;
            }
        }

        var preferences = UserPreferences.Load();
        var lang = GetArg(args, "--lang") ?? preferences.Language;
        LocalizationManager.Instance.SetCulture(CultureInfo.GetCultureInfo(lang == "en" ? "en-US" : "fr-FR"));

        var allowConsoleAgent = Environment.GetEnvironmentVariable("UPLINE_ALLOW_CONSOLE_AGENT") == "1";
        _connection = new AgentConnection(new AgentClientOptions(ProductInfo.DefaultPipeName, TimeSpan.FromSeconds(15), RequireServiceSession: !allowConsoleAgent));

        var shell = new ShellViewModel(_connection, preferences);
        var window = new MainWindow { DataContext = shell };
        MainWindow = window;
        window.Show();
        _connection.Start();

        if (captureDir is not null)
        {
            var demo = GetArg(args, "--demo-scan");
            var demoUpdate = GetArg(args, "--demo-update");
            var demoRansomware = GetArg(args, "--demo-ransomware");
            var demoRansomwareScript = GetArg(args, "--demo-ransomware-script");
            _ = new ScreenshotCapture(window, shell, _connection, Path.GetFullPath(captureDir), demo is null ? null : Path.GetFullPath(demo), demoUpdate is null ? null : Path.GetFullPath(demoUpdate))
            {
                DemoRansomwareDirectory = demoRansomware is null ? null : Path.GetFullPath(demoRansomware),
                DemoRansomwareScript = demoRansomwareScript is null ? null : Path.GetFullPath(demoRansomwareScript),
            }.RunAsync();
        }
    }

    protected override async void OnExit(ExitEventArgs e)
    {
        if (_connection is not null)
        {
            await _connection.DisposeAsync();
        }

        _singleInstance?.Dispose();
        base.OnExit(e);
    }

    private static string? GetArg(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }
}
