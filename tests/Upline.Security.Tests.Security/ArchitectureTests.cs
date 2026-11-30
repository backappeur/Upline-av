using System.Reflection;
using Upline.Security.Agent.Communication.Server;
using Upline.Security.Contracts.Ipc;

namespace Upline.Security.Tests.Security;

public class ArchitectureTests
{
    private static readonly string[] EngineAssemblies =
    [
        "Upline.Security.Detection.Contracts", "Upline.Security.Detection.Core", "Upline.Security.Detection.Signatures",
        "Upline.Security.Detection.Yara", "Upline.Security.Detection.Heuristics", "Upline.Security.Detection.Scoring",
        "Upline.Security.Scanner.Core", "Upline.Security.Scanner.FileSystem", "Upline.Security.Scanner.Scheduler",
        "Upline.Security.Protection.Realtime", "Upline.Security.Protection.Ransomware", "Upline.Security.Protection.Quarantine",
        "Upline.Security.Updates.Core", "Upline.Security.Updates.Verification",
    ];

    [Fact]
    public void Operation_catalog_is_exactly_the_documented_allowlist()
    {
        string[] expected =
        [
            "health.get", "scan.start", "scan.cancel", "scan.progress", "threats.list", "quarantine.list",
            "quarantine.restore", "quarantine.delete", "protection.get", "protection.update", "updates.check",
            "updates.apply", "logs.query", "scans.list", "scans.report", "schedule.get", "schedule.update",
            "updates.get", "updates.configure", "schedule.create", "schedule.delete", "exclusions.list",
            "exclusions.add", "exclusions.update", "exclusions.remove",
        ];
        Assert.Equal(expected.Order(), OperationCatalog.All.Keys.Order());
    }

    [Fact]
    public void Notification_types_match_specification()
    {
        Assert.Equal(13, NotificationTypes.All.Count);
        Assert.Equal(NotificationTypes.All.Count, NotificationTypes.All.Distinct().Count());
    }

    [Theory]
    [MemberData(nameof(Engines))]
    public void Engines_never_depend_on_wpf_or_sqlite(string assemblyName)
    {
        var assembly = Assembly.Load(assemblyName);
        var references = assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(references, r => r.StartsWith("PresentationFramework", StringComparison.Ordinal));
        Assert.DoesNotContain(references, r => r.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal));
        Assert.DoesNotContain(references, r => r.StartsWith("Microsoft.Data.Sqlite", StringComparison.Ordinal));
        Assert.DoesNotContain(references, r => r.StartsWith("Upline.Security.Data", StringComparison.Ordinal));
        Assert.DoesNotContain(references, r => r.StartsWith("Upline.Security.Agent", StringComparison.Ordinal));
    }

    public static TheoryData<string> Engines()
    {
        var data = new TheoryData<string>();
        foreach (var name in EngineAssemblies)
        {
            data.Add(name);
        }

        return data;
    }

    [Fact]
    public void Contracts_do_not_depend_on_infrastructure()
    {
        var references = typeof(OperationCatalog).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(references, r => r.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal));
        Assert.DoesNotContain(references, r => r.StartsWith("Upline.Security.Agent", StringComparison.Ordinal));
    }

    [Fact]
    public void Dispatcher_refuses_handlers_outside_the_allowlist()
    {
        var rogue = new RogueHandler();
        Assert.Throws<InvalidOperationException>(() =>
            new RequestDispatcher([rogue], new NullAuditor(), Microsoft.Extensions.Logging.Abstractions.NullLogger<RequestDispatcher>.Instance));
    }

    private sealed class RogueHandler : IRequestHandler
    {
        public string Operation => "system.exec";

        public Task<HandlerResult> HandleAsync(RequestContext context, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private sealed class NullAuditor : IRequestAuditor
    {
        public Task AuditAsync(RequestContext? context, LocalRequest request, ClientIdentity client, bool allowed, HandlerResult? result, CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
