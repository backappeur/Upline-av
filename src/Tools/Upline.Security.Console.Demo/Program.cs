using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Upline.Security.Agent.Management;
using Upline.Security.Console.Server;
using Upline.Security.Console.Server.Data;
using Upline.Security.Console.Server.Endpoints;
using Upline.Security.Console.Server.Services;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Management;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Tests.Shared;

// Démonstration : Upline.Security.Console.Demo <dossier> <port> <source-de-mises-à-jour> <wwwroot de la console>
// Lance une console réelle et cinq agents UPLINE SECURITY réels qui s'y inscrivent, puis
// effectue des actions réelles (analyses, commandes, politiques) pour remplir l'interface.
var root = Path.GetFullPath(args.Length > 0 ? args[0] : Path.Combine(Path.GetTempPath(), "upline-console-demo"));
var port = args.Length > 1 ? args[1] : "5080";
var feed = args.Length > 2 ? Path.GetFullPath(args[2]) : null;
var webRoot = args.Length > 3 ? Path.GetFullPath(args[3]) : null;
if (Directory.Exists(root))
{
    Directory.Delete(root, recursive: true);
}

Directory.CreateDirectory(root);
const string Password = "Demo-Console-2026!";
var url = $"http://127.0.0.1:{port}";

var console = ConsoleHost.Build(
[
    $"--Kestrel:Endpoints:Https:Url={url}",
    "--Upline:Console:DataRoot=" + Path.Combine(root, "console"),
    "--Upline:Console:HeartbeatSeconds=15",
    "--Upline:Console:ConsoleName=UPLINE Console · Siège",
    "--Serilog:MinimumLevel:Default=Warning",
], webRoot: webRoot);
await console.StartAsync();
Log($"Console : {url}");

using var admin = new Admin(new Uri(url));
var initial = File.ReadAllLines(Path.Combine(root, "console", ConsoleBootstrapper.InitialPasswordFile))
    .First(l => l.StartsWith("Mot de passe initial", StringComparison.Ordinal)).Split(':', 2)[1].Trim();
await admin.Post("auth/login", new LoginRequest("admin", initial));
await admin.Post("auth/password", new ChangePasswordRequest(initial, Password));
await admin.Post("users", new CreateUserRequest("auditeur", "Auditeur-Lecture-2026", ConsoleRole.Viewer));

var standard = await admin.Post<PolicyDto>("policies", new SavePolicyRequest(
    "Postes de travail — standard", "Analyse rapide hebdomadaire et bases automatiques.",
    new ScheduledScanPolicy(ScheduleFrequency.Weekly, DayOfWeek.Wednesday, "12:30", true, ScanType.Quick),
    new UpdatePolicy(feed is not null, 4, feed)));
var servers = await admin.Post<PolicyDto>("policies", new SavePolicyRequest(
    "Serveurs", "Analyse complète chaque nuit, mises à jour contrôlées.",
    new ScheduledScanPolicy(ScheduleFrequency.Daily, null, "02:00", true, ScanType.Full),
    new UpdatePolicy(false, 12, feed)));
var groups = await admin.Get<List<GroupDto>>("groups");
var workstations = groups.Single(g => g.IsDefault);
await admin.Put<GroupDto>("groups/" + workstations.Id, new SaveGroupRequest(workstations.Name, "Groupe par défaut des nouveaux postes.", standard.Id));
var serverGroup = await admin.Post<GroupDto>("groups", new SaveGroupRequest("Serveurs", "Serveurs de fichiers et d'applications.", servers.Id));
var direction = await admin.Post<GroupDto>("groups", new SaveGroupRequest("Direction", "Postes de la direction (réglages locaux).", null));

var tokenWs = (await admin.Post<CreatedEnrollmentTokenDto>("enrollment-tokens", new CreateEnrollmentTokenRequest("Déploiement postes — siège", null, 14, 50))).Token;
var tokenSrv = (await admin.Post<CreatedEnrollmentTokenDto>("enrollment-tokens", new CreateEnrollmentTokenRequest("Serveurs", serverGroup.Id, 7, 5))).Token;
var tokenDir = (await admin.Post<CreatedEnrollmentTokenDto>("enrollment-tokens", new CreateEnrollmentTokenRequest("Direction", direction.Id, 7, 3))).Token;
var expired = await admin.Post<CreatedEnrollmentTokenDto>("enrollment-tokens", new CreateEnrollmentTokenRequest("Pilote (révoqué)", null, 1, 2));
await admin.Post("enrollment-tokens/" + expired.Info.Id + "/revoke", null);

var agents = new Dictionary<string, TestAgentHost>();
async Task<TestAgentHost> StartAgent(string name, string token)
{
    var agent = await TestAgentHost.StartAsync(
        dataRoot: Path.Combine(root, "agents", name),
        identity: TestAgentHost.Administrator,
        configureOptions: o =>
        {
            o.Management.ServerUrl = url;
            o.Management.EnrollmentToken = token;
            o.Management.DeviceName = name;
        });
    agents[name] = agent;
    Log($"Agent {name} démarré");
    return agent;
}

foreach (var (name, token) in new[]
{
    ("PC-COMPTA-01", tokenWs), ("PC-COMPTA-02", tokenWs), ("PC-ACCUEIL", tokenWs), ("PC-RH-03", tokenWs),
    ("SRV-FICHIERS-01", tokenSrv), ("PC-DIRECTION-01", tokenDir),
})
{
    await StartAgent(name, token);
}

async Task<List<DeviceRowDto>> Devices() => await admin.Get<List<DeviceRowDto>>("devices");
await Until(async () => (await Devices()).Count(d => d.LastSeenAt is not null) == agents.Count, "inscription des postes");

// Analyses réelles : EICAR (standard de test inoffensif) et script suspect inerte.
async Task Scan(string name, params (string File, byte[] Content)[] files)
{
    var folder = Path.Combine(root, "samples", name);
    Directory.CreateDirectory(folder);
    foreach (var (file, content) in files)
    {
        await File.WriteAllBytesAsync(Path.Combine(folder, file), content);
    }

    await File.WriteAllBytesAsync(Path.Combine(folder, "lisez-moi.txt"), TestSamples.CleanText);
    await using var client = await agents[name].ConnectAsync();
    var scan = await client.SendAsync<ScanProgress>(Operations.ScanStart, new ScanRequest(ScanType.Custom, [folder]), CancellationToken.None);
    while (!(await client.SendAsync<ScanProgress>(Operations.ScanProgress, new ScanIdRequest(scan.ScanId), CancellationToken.None)).IsFinished)
    {
        await Task.Delay(200);
    }

    Log($"Analyse terminée sur {name}");
}

await Scan("PC-COMPTA-02", ("facture-scannee.pdf.com", TestSamples.Eicar), ("macro-export.ps1", TestSamples.SuspiciousScript));
await Scan("PC-RH-03", ("cv-candidat.com", TestSamples.Eicar));
await Scan("PC-COMPTA-01");
await Scan("SRV-FICHIERS-01", ("partage-public.ps1", TestSamples.SuspiciousScript));
await Scan("PC-DIRECTION-01");

void PokeAll()
{
    foreach (var a in agents.Values)
    {
        a.Host.Services.GetRequiredService<ManagementWorker>().ExchangeNow();
    }
}

PokeAll();
await Until(async () => (await Devices()).Count(d => d.ThreatsTotal > 0) >= 3, "remontée des menaces");

// Commandes réelles depuis la console.
var devices = (await Devices()).ToDictionary(d => d.MachineName);
if (feed is not null)
{
    await admin.Post("commands", new CreateCommandRequest([devices["SRV-FICHIERS-01"].Id, devices["PC-COMPTA-01"].Id], ManagementCommands.InstallUpdates));
}

await admin.Post("commands", new CreateCommandRequest([.. devices.Values.Where(d => d.MachineName != "PC-ACCUEIL").Select(d => d.Id)], ManagementCommands.CheckUpdates));
var compta2 = await admin.Get<DeviceDetailDto>("devices/" + devices["PC-COMPTA-02"].Id);
var item = compta2.Report!.Quarantine.Count > 0 ? compta2.Report.Quarantine[0] : null;
if (item is not null)
{
    await admin.Post("commands", new CreateCommandRequest([devices["PC-COMPTA-02"].Id], ManagementCommands.QuarantineRestore, item.Id, item.OriginalPath));
}

PokeAll();
await Until(async () => (await admin.Get<List<CommandDto>>("commands")).All(c => c.Status is ManagementCommandStatus.Succeeded or ManagementCommandStatus.Failed), "exécution des commandes", poke: PokeAll);

// Un poste qui s'arrête (portable emporté) : il passera « hors ligne » après 3 intervalles.
await agents["PC-ACCUEIL"].StopAsync();
await admin.Post("commands", new CreateCommandRequest([devices["PC-ACCUEIL"].Id], ManagementCommands.QuickScan));
Log("PC-ACCUEIL arrêté");

PokeAll();
await Task.Delay(2000);
await File.WriteAllTextAsync(Path.Combine(root, "READY"), url);
Log("PRÊT — Entrée pour arrêter.");
await Task.Run(() => System.Console.ReadLine());

foreach (var a in agents.Values)
{
    await a.DisposeAsync();
}

await console.StopAsync();
return 0;

static void Log(string message) => System.Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {message}");

static async Task Until(Func<Task<bool>> condition, string what, Action? poke = null)
{
    var deadline = DateTime.UtcNow.AddSeconds(120);
    while (!await condition())
    {
        if (DateTime.UtcNow > deadline)
        {
            throw new TimeoutException("Délai dépassé : " + what);
        }

        poke?.Invoke();
        await Task.Delay(500);
    }
}

internal sealed class Admin : IDisposable
{
    private static readonly System.Text.Json.JsonSerializerOptions Json = Create();
    private readonly HttpClient _http;

    public Admin(Uri baseAddress)
    {
        _http = new HttpClient(new HttpClientHandler { CookieContainer = new CookieContainer() }) { BaseAddress = new Uri(baseAddress, "/api/admin/v1/") };
        _http.DefaultRequestHeaders.Add("X-Upline-Request", "1");
    }

    private static System.Text.Json.JsonSerializerOptions Create()
    {
        var o = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        o.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
        return o;
    }

    public async Task<T> Get<T>(string path) => (await _http.GetFromJsonAsync<T>(path, Json))!;

    public async Task Post(string path, object? body)
    {
        var r = await _http.PostAsJsonAsync(path, body ?? new { }, Json);
        if (!r.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"{path} : {(int)r.StatusCode} {await r.Content.ReadAsStringAsync()}");
        }
    }

    public async Task<T> Post<T>(string path, object? body)
    {
        var r = await _http.PostAsJsonAsync(path, body ?? new { }, Json);
        if (!r.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"{path} : {(int)r.StatusCode} {await r.Content.ReadAsStringAsync()}");
        }

        return (await r.Content.ReadFromJsonAsync<T>(Json))!;
    }

    public async Task<T> Put<T>(string path, object body)
    {
        var r = await _http.PutAsJsonAsync(path, body, Json);
        if (!r.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"{path} : {(int)r.StatusCode} {await r.Content.ReadAsStringAsync()}");
        }

        return (await r.Content.ReadFromJsonAsync<T>(Json))!;
    }

    public void Dispose() => _http.Dispose();
}
