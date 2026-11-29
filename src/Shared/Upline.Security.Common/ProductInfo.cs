namespace Upline.Security.Common;

/// <summary>Identité produit, partagée par tous les composants.</summary>
public static class ProductInfo
{
    public const string ProductName = "UPLINE SECURITY";
    public const string Publisher = "UPLINE DIGITAL";
    public const string Edition = "CORE";
    public const string ReleaseName = "V2.1 Signed Updates";
    public const string ServiceName = "UplineSecurityAgent";
    public const string ServiceDisplayName = "UPLINE SECURITY Agent";
    public const string EventLogSource = "UPLINE SECURITY";
    public const string DefaultPipeName = "Upline.Security.Agent.v1";

    public static Version Version { get; } =
        typeof(ProductInfo).Assembly.GetName().Version ?? new Version(2, 1, 0, 0);
}
