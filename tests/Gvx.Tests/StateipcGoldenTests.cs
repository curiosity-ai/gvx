// Differential tests for pkg/sentry/state/stateipc against
// tests/golden/stateipc (oracle/golden_stateipc.go).
//
// ClientMatchesGo reruns the client scenario with the C# client and server
// and the C# twin of the oracle's recording impl, and compares every line:
// urpc bytes through a relay, impl calls, and results. ServerMatchesGo
// sends Go's hand-built datagrams to the C# server and compares the replies.

using System.Text;
using Gvx.Errors;
using Gvx.Flipcall;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.State.Stateipc;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using UnetSocket = Gvx.Unet.Socket;
using UrpcClient = Gvx.Urpc.Client;
using UrpcServer = Gvx.Urpc.Server;

namespace Gvx.Tests;

[Collection("stateipc")]
public sealed class StateipcGoldenTests
{
    private sealed class ImplLog
    {
        private readonly Lock _mu = new();
        private List<string> _lines = [];

        public void Add(string s)
        {
            lock (_mu)
            {
                _lines.Add(s);
            }
        }

        public List<string> Peek()
        {
            lock (_mu)
            {
                return [.. _lines];
            }
        }

        public List<string> Take()
        {
            lock (_mu)
            {
                List<string> l = _lines;
                _lines = [];
                return l;
            }
        }
    }

    private static string Settings(ClientFileRangeSetting[]? s) =>
        s is { Length: > 0 } ? string.Join(",", s.Select(x => $"{x.FileRange.Start}-{x.FileRange.End}:{(long)x.Property}")) : "-";

    private sealed class PatternReaderAt : Gvx.Secio.IReaderAt
    {
        public Errno ReadAt(Span<byte> p, long off, out int n)
        {
            n = 0;
            if (off == 777)
            {
                return Errno.EIO;
            }
            n = off == 666 ? p.Length / 2 : p.Length;
            for (int i = 0; i < n; i++)
            {
                p[i] = (byte)(off + i);
            }
            return n < p.Length ? GoErr.EOF : Errno.NOERRNO;
        }
    }

    private sealed class Reader(ImplLog log) : IAsyncReader
    {
        private readonly IOReader _r = new(new PatternReaderAt(), 64, 3, 4);
        private int _nreg;

        public Errno Close()
        {
            log.Add("rclose");
            return _r.Close();
        }

        public ulong MaxReadBytes() => _r.MaxReadBytes();

        public int MaxRanges() => _r.MaxRanges();

        public int MaxParallel() => _r.MaxParallel();

        public bool NeedRegisterDestinationFD() => _r.NeedRegisterDestinationFD();

        public Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df)
        {
            _nreg++;
            log.Add($"regdst {_nreg} {size} {Settings(settings)}");
            df = _nreg;
            return size == 13 ? Errno.ENOSPC : Errno.NOERRNO;
        }

        public void AddRead(int id, long off, object? dstFile, FileRange dstFR, Iovec dstMap) => _r.AddRead(id, off, dstFile, dstFR, dstMap);

        public void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps) =>
            _r.AddReadv(id, off, total, dstFile, dstFRs, dstMaps);

        public Errno Wait(List<Completion> cs, int minCompletions)
        {
            log.Add($"rwait {cs.Count} {minCompletions}");
            if (minCompletions == 99)
            {
                return Errno.EAGAIN;
            }
            int start = cs.Count;
            Errno e = _r.Wait(cs, minCompletions);
            cs.Sort(start, cs.Count - start, Comparer<Completion>.Create((a, b) => a.ID.CompareTo(b.ID)));
            return e;
        }
    }

    private sealed class Sink : Gvx.Io.IWriter
    {
        public readonly List<byte> Data = [];

        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            Data.AddRange(p);
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    private sealed class Writer : IAsyncWriter
    {
        private readonly ImplLog log;
        private readonly Sink _sink = new();
        private readonly IOWriter W;
        private int _nreg;

        public Writer(ImplLog log)
        {
            this.log = log;
            W = new IOWriter(_sink, 64, 3, 2);
        }

        public Errno Close()
        {
            log.Add($"wclose {Convert.ToHexStringLower([.. _sink.Data])}");
            return W.Close();
        }

        public ulong MaxWriteBytes() => W.MaxWriteBytes();

        public int MaxRanges() => W.MaxRanges();

        public int MaxParallel() => W.MaxParallel();

        public bool NeedRegisterSourceFD() => W.NeedRegisterSourceFD();

        public Errno RegisterSourceFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? sf)
        {
            _nreg++;
            log.Add($"regsrc {_nreg} {size} {Settings(settings)}");
            sf = _nreg * 10;
            return Errno.NOERRNO;
        }

        public void AddWrite(int id, object? srcFile, FileRange srcFR, Iovec srcMap) => W.AddWrite(id, srcFile, srcFR, srcMap);

        public void AddWritev(int id, ulong total, object? srcFile, FileRange[]? srcFRs, Iovec[] srcMaps) =>
            W.AddWritev(id, total, srcFile, srcFRs, srcMaps);

        public Errno Wait(List<Completion> cs, int minCompletions)
        {
            log.Add($"wwait {cs.Count} {minCompletions}");
            return W.Wait(cs, minCompletions);
        }

        public void Reserve(ulong n) => log.Add($"reserve {n}");

        public Errno Finalize()
        {
            log.Add("finalize");
            return W.Finalize();
        }
    }

    private sealed class Impl(ImplLog log) : IAsyncFileServerImpl
    {
        public void Destroy() => log.Add("destroy");

        public IAsyncReader OpenRead(string path)
        {
            log.Add($"openread {path}");
            return path == "missing" ? throw new InvalidOperationException($"no such file: {path}") : new Reader(log);
        }

        public IAsyncWriter OpenWrite(string path)
        {
            log.Add($"openwrite {path}");
            return new Writer(log);
        }
    }

    /// <summary>Copies messages and fds from src to dst and records them (the C# twin of urpcRelay).</summary>
    private sealed class Relay
    {
        private readonly Lock _mu = new();
        private readonly List<byte> _data = [];
        private int _fds;

        public void Run(UnetSocket src, UnetSocket dst)
        {
            byte[] buf = new byte[1 << 16];
            while (true)
            {
                var r = src.Reader(true);
                r.EnableFDs(128);
                if (r.Read(buf, out long n) != Errno.NOERRNO)
                {
                    dst.Close();
                    return;
                }
                r.ExtractFDs(out int[] fds);
                lock (_mu)
                {
                    _data.AddRange(buf.AsSpan(0, (int)n));
                    _fds += fds.Length;
                }
                var w = dst.Writer(true);
                if (fds.Length > 0)
                {
                    w.PackFDs(fds);
                }
                for (long off = 0; off < n;)
                {
                    if (w.Write(buf.AsSpan((int)off, (int)(n - off)), out long m) != Errno.NOERRNO)
                    {
                        return;
                    }
                    w.UnpackFDs();
                    off += m;
                }
                foreach (int fd in fds)
                {
                    Posix.Close(fd);
                }
            }
        }

        public (byte[] Data, int Fds) Take()
        {
            lock (_mu)
            {
                byte[] d = [.. _data];
                int f = _fds;
                _data.Clear();
                _fds = 0;
                return (d, f);
            }
        }
    }

    private static (UnetSocket Client, UrpcServer Server, Relay Up, Relay Down) Serve(ImplLog log)
    {
        AsyncFileServer srv = AsyncFileServer.New(new Impl(log));
        var us = new UrpcServer();
        srv.RegisterOn(us);
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? cA, out UnetSocket? cB));
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? sA, out UnetSocket? sB));
        us.StartHandling(sB!);
        var up = new Relay();
        var down = new Relay();
        new Thread(() => up.Run(cB!, sA!)) { IsBackground = true }.Start();
        new Thread(() => down.Run(sA!, cB!)) { IsBackground = true }.Start();
        return (cA!, us, up, down);
    }

    private static string Err(Exception? e) => e is null ? "nil" : Convert.ToHexStringLower(Encoding.UTF8.GetBytes(e.Message));

    private static string Err(Errno e, string? text) =>
        e == Errno.NOERRNO ? "nil" : Convert.ToHexStringLower(Encoding.UTF8.GetBytes(text ?? e.Message()));

    private static string Completions(List<Completion> cs) => cs.Count == 0 ? "-" : string.Join(",", cs.Select(c =>
        $"{c.ID}/{c.N}/{(c.Err == Errno.NOERRNO ? "nil" : c.Err == GoErr.EOF ? "EOF" : (uint)c.Err < GoErr.Base ? ((uint)c.Err).ToString() : "other")}"));

    private static (int Fd, nint Map) Memfd(int size)
    {
        Assert.Equal(Errno.NOERRNO, Gvx.Memutil.Memutil.CreateMemFD("stateipc-golden", 0, out long fd));
        Assert.Equal(0, Posix.Ftruncate((int)fd, size));
        long m = Posix.Mmap(0, (ulong)size, 3, 1, (int)fd, 0);
        Assert.True(m > 0);
        Span<byte> s = HostMemory.Span((nint)m, size);
        for (int i = 0; i < size; i++)
        {
            s[i] = (byte)(i * 3);
        }
        return ((int)fd, (nint)m);
    }

    [Fact]
    public void ClientMatchesGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("memfd and fd passing are Linux-only");
        }
        var log = new ImplLog();
        (UnetSocket sock, UrpcServer us, Relay up, Relay down) = Serve(log);
        var lines = new List<string>();
        void Flush(string res)
        {
            (byte[] u, int uf) = up.Take();
            if (u.Length > 0)
            {
                lines.Add($"rpc up {Convert.ToHexStringLower(u)} {uf}");
            }
            (byte[] d, int df) = down.Take();
            if (d.Length > 0)
            {
                lines.Add($"rpc down {Convert.ToHexStringLower(d)} {df}");
            }
            lines.AddRange(log.Take().Select(l => "impl " + l));
            lines.Add("res " + res);
        }

        AsyncFileClient c = AsyncFileClient.New(new UrpcClient(sock));
        Flush("openread-missing " + Err(Record.Exception(() => c.OpenRead("missing"))));
        IAsyncReader ar = c.OpenRead("pages");
        Flush($"openread {ar.MaxReadBytes()} {ar.MaxRanges()} {ar.MaxParallel()}");
        (int fd, nint m) = Memfd(256);
        Errno e = ar.RegisterDestinationFD(fd, 256, [new ClientFileRangeSetting(new FileRange(0, 128), ClientFileRangeProperty.PropertyNoHugepage)], out object? dst);
        Flush("regdst " + Err(e, null));
        e = ar.RegisterDestinationFD(fd, 256, [new ClientFileRangeSetting(new FileRange(0, 512), ClientFileRangeProperty.PropertyHugepage)], out _);
        Flush("regdst-bad " + Err(e, ((AsyncReadWriter)ar).LastError));
        e = ar.RegisterDestinationFD(fd, 13, null, out _);
        Flush("regdst-nospc " + Err(e, ((AsyncReadWriter)ar).LastError));

        var cs = new List<Completion>();
        ar.AddRead(0, 10, dst, new FileRange(0, 16), default);
        ar.AddReadv(1, 666, 20, dst, [new FileRange(32, 40), new FileRange(64, 76)], []);
        e = ar.Wait(cs, 2);
        Flush("wait " + Completions(cs) + " " + Err(e, null));
        lines.Add("data " + Convert.ToHexStringLower(HostMemory.Span(m, 256)));

        cs.Clear();
        ar.AddRead(2, 0, dst, new FileRange(0, 0), default);
        ar.AddReadv(3, 0, 0, dst, null, []);
        ar.AddRead(0, 0, dst, new FileRange(250, 260), default);
        ar.AddRead(1, 777, dst, new FileRange(100, 170), default);
        e = ar.Wait(cs, 0);
        Flush("wait-bad " + Completions(cs) + " " + Err(e, null));
        cs.Clear();
        ar.AddRead(0, 777, dst, new FileRange(100, 110), default);
        ar.AddReadv(1, 5, 0, dst, [new FileRange(0, 30), new FileRange(40, 80)], []);
        ar.AddReadv(2, 300, 0, dst, [new FileRange(200, 210), new FileRange(220, 230), new FileRange(240, 256)], []);
        e = ar.Wait(cs, 3);
        Flush("wait-mixed " + Completions(cs) + " " + Err(e, null));
        lines.Add("data " + Convert.ToHexStringLower(HostMemory.Span(m, 256)));
        e = ar.Close();
        Flush("rclose " + Err(e, null));

        IAsyncWriter aw = c.OpenWrite("out");
        Flush($"openwrite {aw.MaxWriteBytes()} {aw.MaxRanges()} {aw.MaxParallel()}");
        (int sfd, _) = Memfd(64);
        e = aw.RegisterSourceFD(sfd, 64, null, out object? src);
        Flush("regsrc " + Err(e, null));
        aw.Reserve(1000);
        cs.Clear();
        aw.AddWrite(0, src, new FileRange(4, 12), default);
        aw.AddWritev(1, 6, src, [new FileRange(0, 2), new FileRange(60, 64)], []);
        e = aw.Wait(cs, 2);
        Flush("wwait " + Completions(cs) + " " + Err(e, null));
        aw.Reserve(10);
        cs.Clear();
        e = aw.Wait(cs, 0);
        Flush("wwait-reserve " + Completions(cs) + " " + Err(e, null));
        e = aw.Finalize();
        // Finalize makes the server close its file after replying; wait for
        // it, as the oracle does.
        for (int t = 0; t < 10000 && !log.Peek().Any(l => l.StartsWith("wclose", StringComparison.Ordinal)); t++)
        {
            Thread.Sleep(1);
        }
        Flush("finalize " + Err(e, null));
        e = aw.Close();
        Flush("wclose " + Err(e, null));
        c.DecRef();
        us.Stop(0);
        Flush("stop");
        Posix.Close(fd);
        Posix.Close(sfd);

        string[] want = Golden.Lines("stateipc", "client.txt");
        Assert.Equal(want.Length, lines.Count);
        for (int i = 0; i < want.Length; i++)
        {
            Assert.Equal(want[i], lines[i]);
        }
    }

    private sealed class RawClient(UrpcClient uc)
    {
        public readonly UrpcClient Uc = uc;
        public readonly Endpoint Ep = new();

        public OpenResponse Open(string path, long mode)
        {
            var resp = new OpenResponse();
            Uc.Call("AsyncFileServer.Open", new OpenRequest { Path = path, Mode = mode }, ref resp, StateipcJson.Default.OpenRequest, StateipcJson.Default.OpenResponse);
            using SafeFileHandle f = resp.Files![0];
            Assert.Null(Ep.Init(EndpointSide.ClientSide, new PacketWindowDescriptor((int)f.DangerousGetHandle(), resp.PacketWindowOffset, resp.PacketWindowLength)));
            Assert.Null(Ep.Connect());
            return resp;
        }

        public uint Register(uint handle, int size)
        {
            (int fd, _) = Memfd(size);
            var req = new RegisterClientFileRequest { Handle = handle, Files = [new SafeFileHandle(fd, true)], Size = (ulong)size, Writable = true };
            var resp = new RegisterClientFileResponse();
            Uc.Call("AsyncFileServer.RegisterClientFile", req, ref resp, StateipcJson.Default.RegisterClientFileRequest, StateipcJson.Default.RegisterClientFileResponse);
            req.Close();
            return resp.Handle;
        }
    }

    [Fact]
    public void ServerMatchesGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("memfd and fd passing are Linux-only");
        }
        var log = new ImplLog();
        (UnetSocket sock, UrpcServer us, _, _) = Serve(log);
        var uc = new UrpcClient(sock);
        var lines = new List<string>();
        string[] want = Golden.Lines("stateipc", "server.txt");
        RawClient? r = null;
        int opens = 0;
        for (int li = 0; li < want.Length; li++)
        {
            string line = want[li];
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "open":
                {
                    r = new RawClient(uc);
                    OpenResponse resp = r.Open(opens == 0 ? "pages" : "out", opens == 0 ? 1 : 2);
                    lines.Add($"open {resp.Handle} {resp.MaxIOBytes} {resp.MaxRanges} {resp.MaxParallel} {resp.PacketWindowLength}");
                    r.Register(resp.Handle, opens == 0 ? 128 : 64);
                    log.Take();
                    opens++;
                    break;
                }
                case "req":
                {
                    if (lines.Count > 0 && lines[^1].StartsWith("resp 0 0b", StringComparison.Ordinal))
                    {
                        // The reader ended; the next request goes to a new file.
                        r!.Ep.Destroy();
                        r = new RawClient(uc);
                        r.Open("pages2", 1);
                    }
                    byte[] req = Convert.FromHexString(f[2]);
                    req.CopyTo(r!.Ep.Data);
                    GoError? err = r.Ep.SendRecv(uint.Parse(f[1]), out uint n);
                    // A terminal datagram closes the server's reader or writer
                    // after the reply; wait for it, as the oracle does.
                    bool terminal = want.Skip(li + 1).TakeWhile(l => !l.StartsWith("resp", StringComparison.Ordinal))
                        .Any(l => l is "impl rclose" || l.StartsWith("impl wclose", StringComparison.Ordinal));
                    for (int t = 0; terminal && t < 10000 && !log.Peek().Any(l => l.StartsWith("rclose", StringComparison.Ordinal) || l.StartsWith("wclose", StringComparison.Ordinal)); t++)
                    {
                        Thread.Sleep(1);
                    }
                    lines.Add(line);
                    lines.AddRange(log.Take().Select(l => "impl " + l));
                    lines.Add(err is not null
                        ? "resp err " + Convert.ToHexStringLower(Encoding.UTF8.GetBytes(err.Message))
                        : $"resp {n} {Convert.ToHexStringLower(r.Ep.Data[..(8 + 12 * (int)n)])}");
                    if (err is not null || f[2].Length == 32)
                    {
                        r.Ep.Destroy();
                    }
                    break;
                }
                case "close-bad":
                case "close":
                {
                    var cr = new CloseResponse();
                    uint h = f[0] == "close" ? 2u : 42u;
                    Exception? e = Record.Exception(() => uc.Call("AsyncFileServer.Close", new CloseRequest { Handle = h }, ref cr, StateipcJson.Default.CloseRequest, StateipcJson.Default.CloseResponse));
                    lines.Add($"{f[0]} {Err(e)}");
                    if (f[0] == "close")
                    {
                        lines.AddRange(log.Take().Select(l => "impl " + l));
                        uc.Close();
                        us.Stop(0);
                        lines.AddRange(log.Take().Select(l => "impl " + l));
                    }
                    break;
                }
            }
        }
        Assert.Equal(want.Length, lines.Count);
        for (int i = 0; i < want.Length; i++)
        {
            Assert.Equal(want[i], lines[i]);
        }
    }

    /// <summary>Completes reads at once and records the serving thread's allocation counter.</summary>
    private sealed class AllocReader : IAsyncReader
    {
        private readonly List<Completion> _pending = new(4);
        public readonly long[] Counters = new long[64];
        public int Waits;

        public Errno Close() => Errno.NOERRNO;

        public ulong MaxReadBytes() => 1 << 20;

        public int MaxRanges() => 4;

        public int MaxParallel() => 4;

        public bool NeedRegisterDestinationFD() => false;

        public Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df)
        {
            df = null;
            return Errno.NOERRNO;
        }

        public void AddRead(int id, long off, object? dstFile, FileRange dstFR, Iovec dstMap) => _pending.Add(new Completion(id, dstMap.Len, Errno.NOERRNO));

        public void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps) =>
            _pending.Add(new Completion(id, total, Errno.NOERRNO));

        public Errno Wait(List<Completion> cs, int minCompletions)
        {
            Counters[Waits++ % Counters.Length] = Alloc.Now;
            cs.AddRange(_pending);
            _pending.Clear();
            return Errno.NOERRNO;
        }
    }

    private sealed class AllocImpl(AllocReader r) : IAsyncFileServerImpl
    {
        public void Destroy()
        {
        }

        public IAsyncReader OpenRead(string path) => r;

        public IAsyncWriter OpenWrite(string path) => throw new NotSupportedException();
    }

    [Fact]
    public void ReadRoundTripDoesNotAllocate()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("memfd is Linux-only");
        }
        var reader = new AllocReader();
        AsyncFileServer srv = AsyncFileServer.New(new AllocImpl(reader));
        var us = new UrpcServer();
        srv.RegisterOn(us);
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? cA, out UnetSocket? sB));
        us.StartHandling(sB!);
        AsyncFileClient c = AsyncFileClient.New(new UrpcClient(cA!));
        IAsyncReader ar = c.OpenRead("alloc");
        (int fd, _) = Memfd(1 << 16);
        Assert.Equal(Errno.NOERRNO, ar.RegisterDestinationFD(fd, 1 << 16, null, out object? dst));
        var cs = new List<Completion>(4);
        var frs = new FileRange[] { new(0, 100), new(200, 300) };
        var maps = new Iovec[2];
        void Round()
        {
            ar.AddRead(0, 0, dst, new FileRange(0, 4096), default);
            ar.AddReadv(1, 0, 200, dst, frs, maps);
            cs.Clear();
            if (ar.Wait(cs, 2) != Errno.NOERRNO || cs.Count != 2)
            {
                throw new InvalidOperationException("wait failed");
            }
        }
        for (int i = 0; i < 20; i++)
        {
            Round();
        }
        int before = reader.Waits;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 10; i++)
            {
                Round();
            }
        });
        Assert.Equal(0, bytes);
        // The serving thread: no growth between its last waits.
        int last = (reader.Waits - 1) % reader.Counters.Length;
        int prev = (reader.Waits - 2) % reader.Counters.Length;
        Assert.True(reader.Waits - before >= 2);
        Assert.Equal(reader.Counters[prev], reader.Counters[last]);
        ar.Close();
        c.DecRef();
        us.Stop(0);
        Posix.Close(fd);
    }

    [Fact]
    public void GetDataSizeAndErrnos()
    {
        Assert.Equal(8u + 4 * (24 + 3 * 16), Stateipc.GetDataSize(3, 4, Stateipc.OpenModeRead));
        Assert.Equal(16u + 2 * (16 + 3 * 16), Stateipc.GetDataSize(3, 2, Stateipc.OpenModeWrite));
        Assert.Equal(8u + 100 * 24, Stateipc.GetDataSize(0, 100, Stateipc.OpenModeRead));
        Assert.Equal(16u + 100 * 16, Stateipc.GetDataSize(0, 100, Stateipc.OpenModeWrite));
        Assert.Throws<InvalidOperationException>(() => Stateipc.GetDataSize(1, 1, 0));
        Assert.Equal(0, Stateipc.IOErrnoFromError(Errno.NOERRNO, "x"));
        Assert.Equal(-1, Stateipc.IOErrnoFromError(GoErr.EOF, "x"));
        Assert.Equal(-1, Stateipc.IOErrnoFromError(GoErr.UnexpectedEOF, "x"));
        Assert.Equal(28, Stateipc.IOErrnoFromError(Errno.ENOSPC, "x"));
        Assert.Equal((int)Errno.EIO, Stateipc.IOErrnoFromError(GoErr.ShortWrite, "x"));
        Assert.True(Stateipc.IOErrorFromErrno(-1) == GoErr.EOF);
        Assert.True(Stateipc.IOErrorFromErrno(-7) == Stateipc.ErrUnknownErrno);
        Assert.Equal("unknown stateipc completion errno -7", Stateipc.UnknownErrnoMessage("completion", -7));
    }
}
