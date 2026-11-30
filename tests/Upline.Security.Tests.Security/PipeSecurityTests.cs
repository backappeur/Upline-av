using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Upline.Security.Agent.Communication.Framing;
using Upline.Security.Contracts.Ipc;
using Upline.Security.Contracts.Ipc.Payloads;
using Upline.Security.Contracts.Logging;
using Upline.Security.Tests.Shared;

namespace Upline.Security.Tests.Security;

/// <summary>Tests offensifs du canal Named Pipe : chaque requête hostile doit être refusée et tracée.</summary>
public class PipeSecurityTests
{
    private static async Task<NamedPipeClientStream> RawConnectAsync(TestAgentHost agent)
    {
        var pipe = new NamedPipeClientStream(".", agent.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous | (OperatingSystem.IsWindows() ? PipeOptions.None : PipeOptions.CurrentUserOnly));
        await pipe.ConnectAsync(5000);
        return pipe;
    }

    private static async Task<LocalResponse> SendAsync(Stream pipe, LocalRequest request)
    {
        await PipeFraming.WriteAsync(pipe, request, CancellationToken.None);
        var message = await PipeFraming.ReadAsync(pipe, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));
        return Assert.IsType<LocalResponse>(message);
    }

    [Theory]
    [InlineData("cmd.exec")]
    [InlineData("powershell.run")]
    [InlineData("process.start")]
    [InlineData("HEALTH.GET")]
    [InlineData("")]
    public async Task Unknown_operations_are_rejected_and_audited(string operation)
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.Administrator);
        await using var pipe = await RawConnectAsync(agent);
        var response = await SendAsync(pipe, new LocalRequest { RequestId = Guid.NewGuid(), Operation = operation });

        Assert.False(response.Success);
        Assert.Equal(ErrorCodes.UnknownOperation, response.ErrorCode);
        await using var db = agent.CreateDbContext();
        Assert.Contains(await db.AuditLogs.ToListAsync(), a => a.Outcome == AuditOutcome.Denied);
    }

    [Theory]
    [InlineData(Operations.QuarantineRestore)]
    [InlineData(Operations.QuarantineDelete)]
    [InlineData(Operations.ProtectionUpdate)]
    [InlineData(Operations.UpdatesApply)]
    [InlineData(Operations.RealtimeConfigure)]
    public async Task Standard_user_cannot_run_sensitive_operations(string operation)
    {
        await using var agent = await TestAgentHost.StartAsync(identity: TestAgentHost.StandardUser);
        await using var pipe = await RawConnectAsync(agent);
        var response = await SendAsync(pipe, new LocalRequest { RequestId = Guid.NewGuid(), Operation = operation, PayloadJson = "{}" });

        Assert.Equal(ErrorCodes.AccessDenied, response.ErrorCode);
        await using var db = agent.CreateDbContext();
        var audit = await db.AuditLogs.SingleAsync(a => a.Operation == operation);
        Assert.Equal(AuditOutcome.Denied, audit.Outcome);
        Assert.Equal(TestAgentHost.StandardUser.UserName, audit.Actor);
        Assert.Equal(TestAgentHost.StandardUser.Sid, audit.ActorSid);
    }

    [Fact]
    public async Task Unverified_client_cannot_even_read()
    {
        var anonymous = new Upline.Security.Agent.Communication.Server.ClientIdentity("anonymous", null, false, false, null);
        await using var agent = await TestAgentHost.StartAsync(identity: anonymous);
        await using var pipe = await RawConnectAsync(agent);
        var response = await SendAsync(pipe, new LocalRequest { RequestId = Guid.NewGuid(), Operation = Operations.HealthGet });
        Assert.Equal(ErrorCodes.AccessDenied, response.ErrorCode);
    }

    [Fact]
    public async Task Wrong_protocol_version_is_rejected()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var pipe = await RawConnectAsync(agent);
        var response = await SendAsync(pipe, new LocalRequest { ProtocolVersion = 99, RequestId = Guid.NewGuid(), Operation = Operations.HealthGet });
        Assert.Equal(ErrorCodes.UnsupportedProtocolVersion, response.ErrorCode);
    }

    [Fact]
    public async Task Empty_request_id_is_rejected()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var pipe = await RawConnectAsync(agent);
        var response = await SendAsync(pipe, new LocalRequest { RequestId = Guid.Empty, Operation = Operations.HealthGet });
        Assert.Equal(ErrorCodes.InvalidRequest, response.ErrorCode);
    }

    [Fact]
    public async Task Oversized_payload_is_rejected()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var pipe = await RawConnectAsync(agent);
        var payload = "{\"search\":\"" + new string('a', PipeProtocol.MaxRequestPayloadChars) + "\"}";
        var response = await SendAsync(pipe, new LocalRequest { RequestId = Guid.NewGuid(), Operation = Operations.LogsQuery, PayloadJson = payload });
        Assert.Equal(ErrorCodes.InvalidPayload, response.ErrorCode);
    }

    [Fact]
    public async Task Malformed_payload_returns_error_without_crashing_service()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var pipe = await RawConnectAsync(agent);
        var response = await SendAsync(pipe, new LocalRequest { RequestId = Guid.NewGuid(), Operation = Operations.LogsQuery, PayloadJson = "{\"page\":\"DROP TABLE\"}" });
        Assert.Equal(ErrorCodes.InvalidPayload, response.ErrorCode);

        var after = await SendAsync(pipe, new LocalRequest { RequestId = Guid.NewGuid(), Operation = Operations.HealthGet });
        Assert.True(after.Success);
    }

    [Fact]
    public async Task Oversized_frame_closes_connection_but_service_stays_up()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using (var pipe = await RawConnectAsync(agent))
        {
            var header = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(header, int.MaxValue);
            await pipe.WriteAsync(header);
            await pipe.FlushAsync();
            var buffer = new byte[16];
            var read = await pipe.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(0, read);
        }

        await using var client = await agent.ConnectAsync();
        var report = await client.SendAsync<HealthReport>(Operations.HealthGet, null, CancellationToken.None);
        Assert.True(report.Database.IsAvailable);
    }

    [Fact]
    public async Task Garbage_bytes_close_connection_but_service_stays_up()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using (var pipe = await RawConnectAsync(agent))
        {
            var junk = Encoding.UTF8.GetBytes("GET / HTTP/1.1\r\n\r\n");
            var frame = new byte[4 + junk.Length];
            BinaryPrimitives.WriteInt32LittleEndian(frame, junk.Length);
            junk.CopyTo(frame, 4);
            await pipe.WriteAsync(frame);
            var read = await pipe.ReadAsync(new byte[16]).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(0, read);
        }

        await using var client = await agent.ConnectAsync();
        Assert.True((await client.SendRawAsync(Operations.HealthGet, null, CancellationToken.None)).Success);
    }

    [Fact]
    public async Task Search_text_is_treated_literally_not_as_sql_or_wildcard()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var client = await agent.ConnectAsync();
        foreach (var search in new[] { "%", "_", "' OR 1=1 --", "\"; DROP TABLE ActivityLogs; --" })
        {
            var result = await client.SendAsync<PagedResult<ActivityLogEntryDto>>(Operations.LogsQuery, new LogsQueryRequest(Search: search), CancellationToken.None);
            Assert.Equal(0, result.TotalCount);
        }

        await using var db = agent.CreateDbContext();
        Assert.NotEmpty(await db.ActivityLogs.ToListAsync());
    }

    [Fact]
    public async Task Server_refuses_messages_other_than_requests()
    {
        await using var agent = await TestAgentHost.StartAsync();
        await using var pipe = await RawConnectAsync(agent);
        await PipeFraming.WriteAsync(pipe, new LocalNotification { NotificationId = Guid.NewGuid(), EventType = NotificationTypes.AgentStopped, OccurredAt = DateTime.UtcNow }, CancellationToken.None);
        var read = await pipe.ReadAsync(new byte[16]).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(0, read);
    }
}
