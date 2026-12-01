using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Upline.Security.Console.Server;
using Upline.Security.Console.Server.Endpoints;
using Upline.Security.Console.Server.Services;

namespace Upline.Security.Tests.Console;

/// <summary>Console réelle (Kestrel, HTTP sur la boucle locale, base SQLite temporaire).</summary>
public sealed class ConsoleTestServer : IAsyncDisposable
{
    public const string AdminPassword = "Upline-Console-2026!";

    private ConsoleTestServer(WebApplication app, string dataRoot, Uri baseAddress)
    {
        App = app;
        DataRoot = dataRoot;
        BaseAddress = baseAddress;
    }

    public WebApplication App { get; }

    public string DataRoot { get; }

    public Uri BaseAddress { get; }

    public static async Task<ConsoleTestServer> StartAsync()
    {
        Upline.Security.Console.Server.Security.PasswordHasher.Iterations = 1000;
        var dataRoot = Path.Combine(Path.GetTempPath(), "upline-tests", "console-" + Guid.NewGuid().ToString("N"));
        var app = ConsoleHost.Build(
            [
                "--Kestrel:Endpoints:Https:Url=http://127.0.0.1:0",
                "--Upline:Console:DataRoot=" + dataRoot,
                "--Upline:Console:HeartbeatSeconds=15",
                "--Upline:Console:ConsoleName=Console de test",
                "--Serilog:MinimumLevel:Default=Fatal",
            ],
            b => b.Logging.ClearProviders());
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        return new ConsoleTestServer(app, dataRoot, new Uri(address));
    }

    public string InitialPassword()
    {
        var text = File.ReadAllText(Path.Combine(DataRoot, ConsoleBootstrapper.InitialPasswordFile));
        return text.Split('\n').First(l => l.StartsWith("Mot de passe initial", StringComparison.Ordinal)).Split(':', 2)[1].Trim();
    }

    /// <summary>Client administrateur connecté (mot de passe initial déjà changé).</summary>
    public async Task<AdminClient> LoginAdminAsync()
    {
        var client = new AdminClient(BaseAddress);
        await client.LoginAsync("admin", InitialPassword());
        await client.PostAsync("/auth/password", new ChangePasswordRequest(InitialPassword(), AdminPassword));
        return client;
    }

    public async ValueTask DisposeAsync()
    {
        await App.StopAsync();
        await App.DisposeAsync();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
    }
}

/// <summary>Client de l'API d'administration (cookie de session + en-tête anti-CSRF).</summary>
public sealed class AdminClient : IDisposable
{
    private static readonly System.Text.Json.JsonSerializerOptions Json = CreateJson();
    private readonly HttpClient _http;

    public AdminClient(Uri baseAddress, bool csrfHeader = true)
    {
        _http = new HttpClient(new HttpClientHandler { CookieContainer = new CookieContainer(), UseCookies = true }) { BaseAddress = new Uri(baseAddress, "/api/admin/v1/") };
        if (csrfHeader)
        {
            _http.DefaultRequestHeaders.Add("X-Upline-Request", "1");
        }
    }

    private static System.Text.Json.JsonSerializerOptions CreateJson()
    {
        var o = new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web);
        o.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
        return o;
    }

    public async Task<HttpResponseMessage> LoginAsync(string user, string password) =>
        await _http.PostAsJsonAsync("auth/login", new LoginRequest(user, password), Json);

    public async Task<T> GetAsync<T>(string path)
    {
        var response = await _http.GetAsync(path.TrimStart('/'));
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    public async Task<HttpResponseMessage> PostRawAsync(string path, object? body) =>
        await _http.PostAsJsonAsync(path.TrimStart('/'), body ?? new { }, Json);

    public async Task<HttpResponseMessage> PutRawAsync(string path, object body) =>
        await _http.PutAsJsonAsync(path.TrimStart('/'), body, Json);

    public async Task PostAsync(string path, object? body)
    {
        var response = await PostRawAsync(path, body);
        Assert.True(response.IsSuccessStatusCode, $"{path} : {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
    }

    public async Task<T> PostAsync<T>(string path, object? body)
    {
        var response = await PostRawAsync(path, body);
        Assert.True(response.IsSuccessStatusCode, $"{path} : {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    public async Task<T> PutAsync<T>(string path, object body)
    {
        var response = await PutRawAsync(path, body);
        Assert.True(response.IsSuccessStatusCode, $"{path} : {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}");
        return (await response.Content.ReadFromJsonAsync<T>(Json))!;
    }

    public void Dispose() => _http.Dispose();
}

public static class Wait
{
    public static async Task<T> UntilAsync<T>(Func<Task<T>> probe, Func<T, bool> done, TimeSpan? timeout = null, Action? poke = null)
    {
        var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(30));
        while (true)
        {
            var value = await probe();
            if (done(value))
            {
                return value;
            }

            if (DateTime.UtcNow > deadline)
            {
                Assert.Fail("Condition non atteinte dans le délai imparti.");
            }

            poke?.Invoke();
            await Task.Delay(250);
        }
    }
}
