using Google.Protobuf;
using Gvx.Errors;
using Gvx.Eventchannel;
using Gvx.Eventchannel.Proto;
using EC = Gvx.Eventchannel.Eventchannel;

namespace Gvx.Tests;

/// <summary>Differential tests for pkg/eventchannel (oracle/golden_eventchannel.go).</summary>
public class EventchannelGoldenTests
{
    private static string Hex(byte[] b) => Convert.ToHexStringLower(b);

    private static Dictionary<string, string> Fields(out List<(string Kind, IMessage Msg)> inputs, out List<(string Key, string Hex, string Err)> outs)
    {
        var d = new Dictionary<string, string>();
        inputs = [];
        outs = [];
        string? lastOut = null;
        foreach (var line in Golden.Lines("eventchannel", "stream.txt"))
        {
            var f = line.Split(' ', 4);
            switch (f[0])
            {
                case "in":
                    var md = ProtoWireGoldenTests.Registry.Find(f[2])!;
                    inputs.Add((f[1], md.Parser.ParseFrom(Convert.FromHexString(f[3]))));
                    break;
                case "out":
                    lastOut = f[2];
                    break;
                case "err":
                    outs.Add((f[1], lastOut!, line[(f[0].Length + f[1].Length + 2)..]));
                    break;
                default:
                    d[f[0]] = f[1];
                    break;
            }
        }
        return d;
    }

    [Fact]
    public void SocketStreamMatchesGo()
    {
        var want = Fields(out var inputs, out _);
        var ms = new MemoryStream();
        var sock = EC.SocketEmitter(new StreamEventSocket(ms));
        var debug = EC.DebugEmitterFrom(sock);
        var dms = new MemoryStream();
        var donly = EC.DebugEmitterFrom(EC.SocketEmitter(new StreamEventSocket(dms)));
        foreach (var (kind, msg) in inputs)
        {
            var e = kind == "debug" ? debug : sock;
            Assert.Null(e.Emit(msg, out bool hangup));
            Assert.False(hangup);
            Assert.Null(donly.Emit(msg, out _));
        }
        Assert.Equal(want["stream"], Hex(ms.ToArray()));
        Assert.Equal(want["dstream"], Hex(dms.ToArray()));
    }

    [Fact]
    public void ProcessAllMatchesGo()
    {
        var want = Fields(out _, out var outs);
        byte[] dstream = Convert.FromHexString(want["dstream"]);
        Assert.Equal(3, outs.Count);
        foreach (var (key, hex, err) in outs)
        {
            string[] filters = key == "-" ? [] : key.Split(',');
            var p = new EventProcessor(filters) { Now = () => "<time>" };
            var output = new MemoryStream();
            var got = p.Run(new MemoryStream(dstream), output);
            Assert.Equal(err, got?.Message ?? "-");
            Assert.Equal(hex, Hex(output.ToArray()));
        }
    }

    [Fact]
    public void ProcessAllShortFrameIsUnexpectedEOF()
    {
        // Go reads ten length bytes up front, so a frame shorter than that fails.
        var err = EventProcessor.ProcessAll(new MemoryStream([2, 0, 0]), [], new MemoryStream());
        Assert.Same(GoError.ErrUnexpectedEOF, err);
        Assert.Null(EventProcessor.ProcessAll(new MemoryStream(), [], new MemoryStream()));
    }

    private sealed class FakeEmitter(GoError? err, bool hangup) : Gvx.Eventchannel.IEmitter
    {
        public int Emitted;
        public int Closed;

        public GoError? Emit(IMessage msg, out bool h)
        {
            Emitted++;
            h = hangup;
            return err;
        }

        public GoError? Close()
        {
            Closed++;
            return err;
        }

        public override string ToString() => "fake";
    }

    [Fact]
    public void MultiEmitterDropsHungUpEmitters()
    {
        var me = new Gvx.Eventchannel.MultiEmitter();
        var ok = new FakeEmitter(null, false);
        var bad = new FakeEmitter(new GoError("boom"), true);
        me.AddEmitter(ok);
        me.AddEmitter(ok);
        me.AddEmitter(bad);
        var ev = new DebugEvent { Name = "n" };
        var err = me.Emit(ev, out bool hangup);
        Assert.False(hangup);
        Assert.Equal("error emitting name:\"n\": on fake: boom", err!.Message);
        Assert.Null(me.Emit(ev, out _));
        Assert.Equal(2, ok.Emitted);
        Assert.Equal(1, bad.Emitted);
        Assert.Null(me.Close());
        Assert.Equal(1, ok.Closed);
        Assert.Equal(0, bad.Closed);
    }

    [Fact]
    public void SocketEmitterReportsHangupOnEpipe()
    {
        var e = EC.SocketEmitter(new BrokenSocket());
        var err = e.Emit(new DebugEvent(), out bool hangup);
        Assert.True(hangup);
        Assert.Equal(Errno.EPIPE, ((ErrnoError)err!).Errno);
    }

    private sealed class BrokenSocket : IEventSocket
    {
        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            n = 0;
            return Errno.EPIPE;
        }

        public Errno Close() => Errno.NOERRNO;
    }

    [Fact]
    public void RateLimitedEmitterDropsBeyondBurst()
    {
        var inner = new FakeEmitter(null, false);
        // A zero rate allows exactly the burst, as x/time/rate does.
        var e = EC.RateLimitedEmitterFrom(inner, 0, 3);
        for (int i = 0; i < 10; i++)
        {
            Assert.Null(e.Emit(new DebugEvent(), out _));
        }
        Assert.Equal(3, inner.Emitted);
        var unlimited = new FakeEmitter(null, false);
        var u = EC.RateLimitedEmitterFrom(unlimited, double.MaxValue, 0);
        for (int i = 0; i < 10; i++)
        {
            u.Emit(new DebugEvent(), out _);
        }
        Assert.Equal(10, unlimited.Emitted);
    }
}
