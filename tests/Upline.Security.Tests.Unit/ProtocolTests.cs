using Upline.Security.Agent.Communication.Framing;
using Upline.Security.Contracts.Ipc;

namespace Upline.Security.Tests.Unit;

public class PipeFramingTests
{
    [Fact]
    public async Task Request_roundtrips_through_framing()
    {
        var request = new LocalRequest { RequestId = Guid.NewGuid(), Operation = Operations.HealthGet, PayloadJson = "{\"a\":1}" };
        using var stream = new MemoryStream();
        await PipeFraming.WriteAsync(stream, request, CancellationToken.None);
        stream.Position = 0;

        var read = await PipeFraming.ReadAsync(stream, CancellationToken.None);
        var typed = Assert.IsType<LocalRequest>(read);
        Assert.Equal(request.RequestId, typed.RequestId);
        Assert.Equal(request.Operation, typed.Operation);
        Assert.Equal(PipeProtocol.CurrentVersion, typed.ProtocolVersion);
    }

    [Fact]
    public async Task Clean_end_of_stream_returns_null()
    {
        using var stream = new MemoryStream();
        Assert.Null(await PipeFraming.ReadAsync(stream, CancellationToken.None));
    }

    [Fact]
    public async Task Oversized_frame_header_is_rejected()
    {
        using var stream = new MemoryStream(BitConverter.GetBytes(PipeProtocol.MaxFrameBytes + 1));
        await Assert.ThrowsAsync<PipeProtocolException>(() => PipeFraming.ReadAsync(stream, CancellationToken.None));
    }

    [Fact]
    public async Task Truncated_frame_is_rejected()
    {
        var bytes = BitConverter.GetBytes(100).Concat(new byte[10]).ToArray();
        using var stream = new MemoryStream(bytes);
        await Assert.ThrowsAsync<PipeProtocolException>(() => PipeFraming.ReadAsync(stream, CancellationToken.None));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"kind\":\"exec\",\"command\":\"calc\"}")]
    [InlineData("{\"kind\":\"request\",\"requestId\":\"00000000-0000-0000-0000-000000000001\",\"operation\":\"health.get\",\"unexpected\":true}")]
    public async Task Malformed_or_unknown_messages_are_rejected(string json)
    {
        var payload = System.Text.Encoding.UTF8.GetBytes(json);
        using var stream = new MemoryStream(BitConverter.GetBytes(payload.Length).Concat(payload).ToArray());
        await Assert.ThrowsAsync<PipeProtocolException>(() => PipeFraming.ReadAsync(stream, CancellationToken.None));
    }

    [Fact]
    public void Enums_are_serialized_as_strings()
    {
        var json = PipeProtocol.Serialize(new Upline.Security.Contracts.Ipc.Payloads.ProtectionUpdateRequest(Upline.Security.Contracts.Protection.ProtectionComponent.Amsi, true));
        Assert.Contains("\"Amsi\"", json, StringComparison.Ordinal);
    }
}
