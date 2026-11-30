using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Upline.Security.Agent.Communication.Client;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Contracts.Scanning;
using Upline.Security.Scanner.Core;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Integration;

/// <summary>
/// Analyses planifiées multiples et exclusions, de bout en bout sur l'agent complet : les
/// exclusions gérées par Named Pipe sont réellement respectées par le moteur d'analyse.
/// </summary>
public class ScheduleAndExclusionTests
{
    private static async Task<ScanProgress> RunScanAsync(TestAgentHost agent, AgentPipeClient client, string folder)
    {
        var started = await client.SendAsync<ScanProgress>(Operations.ScanStart, new ScanRequest(ScanType.Custom, [folder]), CancellationToken.None);
        await agent.Host.Services.GetRequiredService<ScanService>().WaitForCurrentAsync().WaitAsync(TimeSpan.FromSeconds(60));
        return await client.SendAsync<ScanProgress>(Operations.ScanProgress, new ScanIdRequest(started.ScanId), CancellationToken.None);
    }

    private static string CreateFolderWithEicar(string subFolder, string fileName, out string eicarPath)
    {
        var root = TestSamples.CreateTempDirectory();
        var dir = Path.Combine(root, subFolder);
        Directory.CreateDirectory(dir);
        eicarPath = Path.Combine(dir, fileName);
        File.WriteAllBytes(eicarPath, TestSamples.Eicar);
        File.WriteAllBytes(Path.Combine(root, "lisez-moi.txt"), TestSamples.CleanText);
        return root;
    }

    [Fact]
    public async Task Administrator_can_create_list_and_delete_several_schedules()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();

        var daily = await client.SendAsync<ScheduledScanDto>(Operations.ScheduleCreate, new ScheduledScanCreateRequest(ScheduleFrequency.Weekdays, null, "08:00"), CancellationToken.None);
        var full = await client.SendAsync<ScheduledScanDto>(Operations.ScheduleCreate, new ScheduledScanCreateRequest(ScheduleFrequency.Weekly, DayOfWeek.Friday, "21:30", ScanType.Full), CancellationToken.None);
        Assert.Equal(ScheduleFrequency.Weekdays, daily.Frequency);
        Assert.NotNull(daily.NextRunAt);
        Assert.Equal(ScanType.Full, full.ScanType);
        Assert.Equal(DayOfWeek.Friday, full.Day);

        var list = await client.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, CancellationToken.None);
        Assert.Equal(3, list.Count); // planification par défaut + 2
        Assert.Equal(list.Count, list.Select(s => s.Name).Distinct().Count());

        var duplicate = await client.SendRawAsync(Operations.ScheduleCreate, new ScheduledScanCreateRequest(ScheduleFrequency.Weekdays, null, "08:00"), CancellationToken.None);
        Assert.Equal(ErrorCodes.InvalidPayload, duplicate.ErrorCode);

        await client.SendAsync<ScheduleIdRequest>(Operations.ScheduleDelete, new ScheduleIdRequest(daily.Id), CancellationToken.None);
        list = await client.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, CancellationToken.None);
        Assert.DoesNotContain(list, s => s.Id == daily.Id);

        var missing = await client.SendRawAsync(Operations.ScheduleDelete, new ScheduleIdRequest(daily.Id), CancellationToken.None);
        Assert.Equal(ErrorCodes.NotFound, missing.ErrorCode);
    }

    [Fact]
    public async Task Schedule_count_is_limited()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        for (var i = 0; i < ScheduledScanCreateRequest.MaxSchedules - 1; i++)
        {
            await client.SendAsync<ScheduledScanDto>(Operations.ScheduleCreate, new ScheduledScanCreateRequest(ScheduleFrequency.Daily, null, $"0{i}:00"), CancellationToken.None);
        }

        var refused = await client.SendRawAsync(Operations.ScheduleCreate, new ScheduledScanCreateRequest(ScheduleFrequency.Daily, null, "23:00"), CancellationToken.None);
        Assert.Equal(ErrorCodes.InvalidPayload, refused.ErrorCode);
    }

    [Fact]
    public async Task Standard_user_can_read_but_not_change_schedules_or_exclusions()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.StandardUser);
        await using var user = await agent.ConnectAsync();

        var schedule = Assert.Single(await user.SendAsync<List<ScheduledScanDto>>(Operations.ScheduleGet, null, CancellationToken.None));
        Assert.Empty(await user.SendAsync<List<ExclusionDto>>(Operations.ExclusionsList, null, CancellationToken.None));

        Assert.Equal(ErrorCodes.AccessDenied, (await user.SendRawAsync(Operations.ScheduleCreate, new ScheduledScanCreateRequest(ScheduleFrequency.Daily, null, "03:00"), CancellationToken.None)).ErrorCode);
        Assert.Equal(ErrorCodes.AccessDenied, (await user.SendRawAsync(Operations.ScheduleDelete, new ScheduleIdRequest(schedule.Id), CancellationToken.None)).ErrorCode);
        Assert.Equal(ErrorCodes.AccessDenied, (await user.SendRawAsync(Operations.ExclusionsAdd, new ExclusionAddRequest(ExclusionKind.Extension, ".log"), CancellationToken.None)).ErrorCode);
        Assert.Equal(ErrorCodes.AccessDenied, (await user.SendRawAsync(Operations.ExclusionsUpdate, new ExclusionUpdateRequest(Guid.NewGuid(), false), CancellationToken.None)).ErrorCode);
        Assert.Equal(ErrorCodes.AccessDenied, (await user.SendRawAsync(Operations.ExclusionsRemove, new ExclusionIdRequest(Guid.NewGuid()), CancellationToken.None)).ErrorCode);
    }

    [Fact]
    public async Task Folder_exclusion_is_respected_by_the_scan_engine_until_disabled()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var root = CreateFolderWithEicar("exclu", "eicar-test.com", out var eicar);

        var exclusion = await client.SendAsync<ExclusionDto>(Operations.ExclusionsAdd, new ExclusionAddRequest(ExclusionKind.Path, Path.Combine(root, "exclu"), ExclusionScope.All, "Dossier de test"), CancellationToken.None);
        Assert.Equal(ExclusionKind.Path, exclusion.Kind);
        Assert.Equal(TestAgentHost.Administrator.UserName, exclusion.CreatedBy);

        var excluded = await RunScanAsync(agent, client, root);
        Assert.Equal(ScanStatus.Completed, excluded.Status);
        Assert.Equal(1, excluded.FilesScanned);
        Assert.Equal(0, excluded.ThreatsFound);
        Assert.True(File.Exists(eicar));

        await client.SendAsync<ExclusionDto>(Operations.ExclusionsUpdate, new ExclusionUpdateRequest(exclusion.Id, false), CancellationToken.None);
        var detected = await RunScanAsync(agent, client, root);
        Assert.Equal(2, detected.FilesScanned);
        Assert.Equal(1, detected.ThreatsFound);

        var logs = await client.SendAsync<PagedResult<ActivityLogEntryDto>>(Operations.LogsQuery, new LogsQueryRequest(Category: LogCategory.Security, Search: "Exclusion"), CancellationToken.None);
        Assert.Contains(logs.Items, l => l.EventType == "ExclusionAdded");
        Assert.Contains(logs.Items, l => l.EventType == "ExclusionDisabled");
    }

    [Fact]
    public async Task Extension_and_hash_exclusions_are_respected_and_removable()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var root = CreateFolderWithEicar("donnees", "echantillon.quarantine-test", out _);

        var ext = await client.SendAsync<ExclusionDto>(Operations.ExclusionsAdd, new ExclusionAddRequest(ExclusionKind.Extension, "*.quarantine-test"), CancellationToken.None);
        Assert.Equal(".quarantine-test", ext.Value);
        Assert.Equal(0, (await RunScanAsync(agent, client, root)).ThreatsFound);

        await client.SendAsync<ExclusionIdRequest>(Operations.ExclusionsRemove, new ExclusionIdRequest(ext.Id), CancellationToken.None);
        var hash = Convert.ToHexString(SHA256.HashData(TestSamples.Eicar));
        await client.SendAsync<ExclusionDto>(Operations.ExclusionsAdd, new ExclusionAddRequest(ExclusionKind.Sha256, hash, ExclusionScope.Scan), CancellationToken.None);
        var byHash = await RunScanAsync(agent, client, root);
        Assert.Equal(0, byHash.ThreatsFound);
        Assert.Equal(2, byHash.FilesScanned);

        var list = await client.SendAsync<List<ExclusionDto>>(Operations.ExclusionsList, null, CancellationToken.None);
        var single = Assert.Single(list);
        Assert.Equal(hash.ToLowerInvariant(), single.Value);
    }

    [Fact]
    public async Task Realtime_scoped_exclusions_do_not_affect_scans()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var root = CreateFolderWithEicar("rt", "eicar-test.com", out _);

        await client.SendAsync<ExclusionDto>(Operations.ExclusionsAdd, new ExclusionAddRequest(ExclusionKind.Path, root, ExclusionScope.Realtime), CancellationToken.None);
        Assert.Equal(1, (await RunScanAsync(agent, client, root)).ThreatsFound);

        var provider = agent.Host.Services.GetRequiredService<IExclusionProvider>();
        Assert.True((await provider.GetAsync(ExclusionScope.Realtime, CancellationToken.None)).IsPathExcluded(Path.Combine(root, "rt", "x.txt")));
        Assert.False((await provider.GetAsync(ExclusionScope.Scan, CancellationToken.None)).IsPathExcluded(Path.Combine(root, "rt", "x.txt")));
    }

    [Fact]
    public async Task Dangerous_or_duplicate_exclusions_are_refused()
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var client = await agent.ConnectAsync();
        var dir = TestSamples.CreateTempDirectory();

        foreach (var request in new[]
        {
            new ExclusionAddRequest(ExclusionKind.Path, Path.GetPathRoot(dir)!),
            new ExclusionAddRequest(ExclusionKind.Path, "dossier/relatif"),
            new ExclusionAddRequest(ExclusionKind.Extension, ".exe"),
            new ExclusionAddRequest(ExclusionKind.Sha256, "1234"),
            new ExclusionAddRequest(ExclusionKind.Process, "outil.exe"),
        })
        {
            var response = await client.SendRawAsync(Operations.ExclusionsAdd, request, CancellationToken.None);
            Assert.Equal(ErrorCodes.InvalidPayload, response.ErrorCode);
        }

        await client.SendAsync<ExclusionDto>(Operations.ExclusionsAdd, new ExclusionAddRequest(ExclusionKind.Path, dir), CancellationToken.None);
        var duplicate = await client.SendRawAsync(Operations.ExclusionsAdd, new ExclusionAddRequest(ExclusionKind.Path, dir + Path.DirectorySeparatorChar, ExclusionScope.Scan), CancellationToken.None);
        Assert.Equal(ErrorCodes.InvalidPayload, duplicate.ErrorCode);
        Assert.Single(await client.SendAsync<List<ExclusionDto>>(Operations.ExclusionsList, null, CancellationToken.None));
    }
}
