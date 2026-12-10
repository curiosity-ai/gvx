// Test fakes for Gvx.Wireguard: the C# twins of the seams in
// oracle/wgdeviceshadow/seams.go. Keep them identical.

using System.Threading.Channels;
using Gvx.Wireguard;
using Gvx.Wireguard.Conn;
using Gvx.Wireguard.Tun;

namespace Gvx.Tests;

/// <summary>An xorshift64* stream; each byte is the top byte of one step (wgRand).</summary>
internal sealed class WgDetRandom(ulong seed) : IRandom
{
    private ulong _s = seed;
    private readonly Lock _mu = new();

    public ulong Next()
    {
        lock (_mu)
        {
            _s ^= _s >> 12;
            _s ^= _s << 25;
            _s ^= _s >> 27;
            return _s * 0x2545F4914F6CDD1DUL;
        }
    }

    public void Read(Span<byte> b)
    {
        for (int i = 0; i < b.Length; i++)
        {
            b[i] = (byte)(Next() >> 56);
        }
    }
}

/// <summary>A manual clock whose timers fire on Advance, in deadline then arm order.</summary>
internal sealed class WgFakeClock(WgDetRandom rand) : IClock
{
    public const long BaseUnix = 1700000000;

    private readonly Lock _mu = new();
    private readonly List<FakeTimer> _timers = [];
    private long _now;
    private long _seq;

    public long NowNs
    {
        get
        {
            lock (_mu)
            {
                return _now;
            }
        }
    }

    public long Now() => NowNs;

    public long WallUnixNanos() => (BaseUnix * 1_000_000_000L) + NowNs;

    public uint Jitter(uint n) => (uint)(rand.Next() % n);

    public IClockTimer NewTimer(Action f) => new FakeTimer(this, f);

    public void Advance(long d)
    {
        long end;
        lock (_mu)
        {
            end = _now + d;
        }
        while (true)
        {
            FakeTimer? t = null;
            lock (_mu)
            {
                _timers.RemoveAll(x => !x.Armed);
                foreach (FakeTimer x in _timers)
                {
                    if (t is null || x.When < t.When || (x.When == t.When && x.Seq < t.Seq))
                    {
                        t = x;
                    }
                }
                if (t is null || t.When > end)
                {
                    _now = end;
                    return;
                }
                t.Armed = false;
                if (t.When > _now)
                {
                    _now = t.When;
                }
            }
            t.F();
        }
    }

    private sealed class FakeTimer(WgFakeClock c, Action f) : IClockTimer
    {
        public readonly Action F = f;
        public bool Armed;
        public long When;
        public long Seq;

        public void Reset(long d)
        {
            lock (c._mu)
            {
                bool was = Armed;
                Armed = true;
                When = c._now + d;
                Seq = ++c._seq;
                if (!was)
                {
                    c._timers.Add(this);
                }
            }
        }

        public void Stop()
        {
            lock (c._mu)
            {
                Armed = false;
            }
        }
    }
}

/// <summary>A bind that records sends and has no receivers (fakeBind).</summary>
internal sealed class WgFakeBind : IBind
{
    private readonly Lock _mu = new();
    private List<byte[]> _sends = [];

    public Exception? Open(ushort port, out ReceiveFunc[] fns, out ushort actualPort)
    {
        fns = [];
        actualPort = port == 0 ? (ushort)51820 : port;
        return null;
    }

    public Exception? Close() => null;

    public Exception? SetMark(uint mark) => null;

    public Exception? Send(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, IEndpoint ep)
    {
        lock (_mu)
        {
            foreach (ReadOnlyMemory<byte> b in bufs)
            {
                _sends.Add(b.ToArray());
            }
        }
        return null;
    }

    public List<byte[]> Take()
    {
        lock (_mu)
        {
            List<byte[]> s = _sends;
            _sends = [];
            return s;
        }
    }

    public IEndpoint ParseEndpoint(string s)
    {
        try
        {
            return new StdNetEndpoint(GoNetip.ParseAddrPort(s));
        }
        catch (GoNetipException e)
        {
            throw new FormatException(e.Message, e);
        }
    }

    public int BatchSize() => 1;
}

/// <summary>A tun that never yields packets; Close ends Read and Events (fakeTUN).</summary>
internal sealed class WgFakeTun : IDevice
{
    private readonly Channel<TunEvent> _events = Channel.CreateBounded<TunEvent>(1);
    private readonly ManualResetEventSlim _closed = new();
    private int _once;

    public Exception? Read(ReadOnlySpan<Memory<byte>> bufs, Span<int> sizes, int offset, out int n)
    {
        _closed.Wait();
        n = 0;
        return TunErrors.ErrClosed;
    }

    public Exception? Write(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, int offset, out int n)
    {
        n = bufs.Length;
        return null;
    }

    public Exception? MTU(out long mtu)
    {
        mtu = 1420;
        return null;
    }

    public string Name() => "fake0";

    public ChannelReader<TunEvent> Events() => _events.Reader;

    public Exception? Close()
    {
        if (Interlocked.Exchange(ref _once, 1) == 0)
        {
            _closed.Set();
            _events.Writer.Complete();
        }
        return null;
    }

    public int BatchSize() => 1;
}
