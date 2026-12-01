using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Upline.Security.Agent.Configuration;
using Upline.Security.Contracts.Management;

namespace Upline.Security.Agent.Management;

/// <summary>Transport vers la console. Toujours initié par l'agent.</summary>
public interface IManagementTransport
{
    Task<EnrollResponse> EnrollAsync(Uri server, EnrollRequest request, CancellationToken cancellationToken);

    Task<ReportResponse> ReportAsync(Uri server, Guid deviceId, string secret, DeviceReport report, CancellationToken cancellationToken);

    Task SendCommandResultAsync(Uri server, Guid deviceId, string secret, Guid commandId, CommandResultRequest result, CancellationToken cancellationToken);
}

/// <summary>Refus explicite de la console (jeton invalide, poste révoqué) : inutile de réessayer tel quel.</summary>
public sealed class ManagementRejectedException(string message) : Exception(message);

/// <summary>
/// Client HTTPS. Si une empreinte est configurée, seul le certificat correspondant est accepté
/// (épinglage) ; sinon la validation de chaîne standard de Windows s'applique.
/// </summary>
public sealed class ManagementHttpTransport : IManagementTransport, IDisposable
{
    private readonly HttpClient _http;

    public ManagementHttpTransport(ManagementOptions options, HttpMessageHandler? handler = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _http = new HttpClient(handler ?? CreateHandler(ManagementOptions.NormalizeThumbprint(options.ServerCertificateSha256)), disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(30),
            MaxResponseContentBufferSize = 4 * 1024 * 1024,
        };
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("UPLINE-SECURITY-Agent", Common.ProductInfo.Version.ToString(3)));
    }

    public async Task<EnrollResponse> EnrollAsync(Uri server, EnrollRequest request, CancellationToken cancellationToken)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, new Uri(server, ManagementProtocol.EnrollPath))
        {
            Content = JsonContent.Create(request, options: ManagementJson.Options),
        };
        return await SendAsync<EnrollResponse>(message, cancellationToken).ConfigureAwait(false);
    }

    public async Task<ReportResponse> ReportAsync(Uri server, Guid deviceId, string secret, DeviceReport report, CancellationToken cancellationToken)
    {
        using var message = Authenticated(HttpMethod.Post, new Uri(server, ManagementProtocol.ReportPath), deviceId, secret);
        message.Content = JsonContent.Create(report, options: ManagementJson.Options);
        return await SendAsync<ReportResponse>(message, cancellationToken).ConfigureAwait(false);
    }

    public async Task SendCommandResultAsync(Uri server, Guid deviceId, string secret, Guid commandId, CommandResultRequest result, CancellationToken cancellationToken)
    {
        var path = ManagementProtocol.CommandResultPathPrefix + commandId.ToString("D") + "/result";
        using var message = Authenticated(HttpMethod.Post, new Uri(server, path), deviceId, secret);
        message.Content = JsonContent.Create(result, options: ManagementJson.Options);
        using var response = await _http.SendAsync(message, cancellationToken).ConfigureAwait(false);
        EnsureAccepted(response);
    }

    public void Dispose() => _http.Dispose();

    private static HttpRequestMessage Authenticated(HttpMethod method, Uri uri, Guid deviceId, string secret)
    {
        var message = new HttpRequestMessage(method, uri);
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        message.Headers.Add(ManagementProtocol.DeviceIdHeader, deviceId.ToString("D"));
        return message;
    }

    private async Task<T> SendAsync<T>(HttpRequestMessage message, CancellationToken cancellationToken)
    {
        using var response = await _http.SendAsync(message, cancellationToken).ConfigureAwait(false);
        EnsureAccepted(response);
        return await response.Content.ReadFromJsonAsync<T>(ManagementJson.Options, cancellationToken).ConfigureAwait(false)
            ?? throw new HttpRequestException("Réponse vide de la console.");
    }

    private static void EnsureAccepted(HttpResponseMessage response)
    {
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.Gone)
        {
            throw new ManagementRejectedException(response.StatusCode == HttpStatusCode.Gone
                ? "Ce poste a été retiré de la console."
                : "La console a refusé l'authentification du poste.");
        }

        if (response.StatusCode == HttpStatusCode.BadRequest)
        {
            throw new ManagementRejectedException("La console a refusé la demande (jeton d'inscription invalide ou expiré, ou données invalides).");
        }

        response.EnsureSuccessStatusCode();
    }

    private static SocketsHttpHandler CreateHandler(string? pinnedSha256)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = true,
        };

        if (pinnedSha256 is not null)
        {
            handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                certificate is not null && CertificateMatches(certificate, pinnedSha256);
        }

        return handler;
    }

    public static bool CertificateMatches(X509Certificate certificate, string pinnedSha256)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var actual = Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData()));
        return CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.ASCII.GetBytes(actual),
            System.Text.Encoding.ASCII.GetBytes(pinnedSha256));
    }
}
