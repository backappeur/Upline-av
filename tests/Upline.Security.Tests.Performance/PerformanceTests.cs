using System.Diagnostics;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Cryptography;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Performance;

/// <summary>Budgets de performance volontairement larges : ils détectent les régressions grossières.</summary>
public class PerformanceTests
{
    [Fact]
    public async Task Sha256_streams_large_files_with_constant_memory()
    {
        var file = Path.Combine(Path.GetTempPath(), $"upline-perf-{Guid.NewGuid():N}.bin");
        var chunk = new byte[1024 * 1024];
        Random.Shared.NextBytes(chunk);
        await using (var fs = File.Create(file))
        {
            for (var i = 0; i < 64; i++)
            {
                await fs.WriteAsync(chunk);
            }
        }

        try
        {
            GC.Collect();
            var before = GC.GetTotalAllocatedBytes(precise: true);
            var sw = Stopwatch.StartNew();
            var hash = await Sha256FileHasher.ComputeFileAsync(file, CancellationToken.None);
            sw.Stop();
            var allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

            Assert.Equal(64, hash.Length);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"SHA-256 de 64 Mio en {sw.Elapsed}");
            Assert.True(allocated < 4 * 1024 * 1024, $"{allocated} octets alloués pour 64 Mio hachés");
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public async Task Named_pipe_round_trips_stay_fast()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();
        await client.SendAsync<ProtectionState>(Operations.ProtectionGet, null, CancellationToken.None);

        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 200; i++)
        {
            await client.SendAsync<ProtectionState>(Operations.ProtectionGet, null, CancellationToken.None);
        }

        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"200 requêtes en {sw.Elapsed}");
    }

    [Fact]
    public async Task Idle_agent_memory_stays_reasonable()
    {
        await using var agent = await TestAgentHost.StartAsync();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        var managed = GC.GetTotalMemory(forceFullCollection: true);
        Assert.True(managed < 150L * 1024 * 1024, $"Mémoire managée : {managed / 1024 / 1024} Mio");
    }
}
