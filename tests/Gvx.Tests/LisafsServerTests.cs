using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Lisafs;
using Gvx.Unet;

namespace Gvx.Tests;

/// <summary>
/// Tests the lisafs server against oracle/lisafs_server_golden_test.go: the
/// Go server, serving the memfs fixture, answering the Go client and raw
/// requests on two connections.
/// </summary>
public class LisafsServerTests
{
    private static string[] GoldenLines() => Golden.Lines("lisafs", "server.txt");

    private static string B(bool b) => b ? "true" : "false";

    private static byte[]? ReadMsg(Socket s, int wantFDs, out int[] fds)
    {
        var hdr = new byte[8];
        if (SockCommunicator.ReadFrom(s, hdr, wantFDs, out fds) != Errno.NOERRNO)
        {
            return null;
        }
        var msg = new byte[8 + BinaryPrimitives.ReadUInt32LittleEndian(hdr)];
        hdr.CopyTo(msg, 0);
        if (msg.Length > 8 && SockCommunicator.ReadFrom(s, msg.AsSpan(8), 0, out _) != Errno.NOERRNO)
        {
            return null;
        }
        return msg;
    }

    private static Connection StartConn(Server server, MemFS fs, string mount, bool ro, bool walkStat, uint max, MID without, out Socket peer)
    {
        Assert.Equal(Errno.NOERRNO, Socket.SocketPair(false, out var p, out var serverSock));
        var mids = MemConnImpl.AllMIDs().Where(m => m != without).ToArray();
        var opts = new ConnectionOpts { Readonly = ro, WalkStatSupported = walkStat };
        Assert.Equal(Errno.NOERRNO, server.CreateConnection(serverSock!, mount, opts, new MemConnImpl(fs, max, mids), out var conn));
        server.StartConnection(conn!);
        peer = p!;
        return conn!;
    }

    /// <summary>Feeds every recorded request to the C# server and compares each response byte for byte.</summary>
    [Fact]
    public void ServerMatchesGoServer()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var fs = MemFS.NewServerFS();
        var server = new Server();
        var peers = new Dictionary<string, Socket>();
        var mismatches = new List<string>();
        string? pending = null;
        string? pendingConn = null;
        int exchanges = 0;
        foreach (var line in GoldenLines())
        {
            var f = line.Split(' ');
            switch (f[0])
            {
                case "conn":
                    StartConn(server, fs, f[2], f[3] == "true", f[4] == "true", uint.Parse(f[5], CultureInfo.InvariantCulture),
                        (MID)ushort.Parse(f[6], CultureInfo.InvariantCulture), out var peer);
                    peers[f[1]] = peer;
                    break;
                case "req":
                    var req = Convert.FromHexString(f[2]);
                    Assert.Equal(Errno.NOERRNO, SockCommunicator.WriteTo(peers[f[1]], req, []));
                    var resp = ReadMsg(peers[f[1]], 4, out var fds);
                    Assert.NotNull(resp);
                    foreach (int fd in fds)
                    {
                        Posix.Close(fd);
                    }
                    pending = $"resp {f[1]} {fds.Length} {Convert.ToHexStringLower(resp)}";
                    pendingConn = f[2];
                    break;
                case "resp":
                    exchanges++;
                    if (pending != line)
                    {
                        mismatches.Add($"request {pendingConn}\n go {line}\n cs {pending}");
                    }
                    pending = null;
                    break;
            }
        }
        foreach (var p in peers.Values)
        {
            p.Shutdown();
        }
        server.Wait();
        server.Destroy();
        foreach (var p in peers.Values)
        {
            p.Close();
        }
        Assert.True(exchanges > 100);
        Assert.Empty(mismatches);
    }

    /// <summary>
    /// Records a C# client and the C# server through a relay, running the
    /// oracle's scenario, and compares the whole transcript with Go's.
    /// </summary>
    [Fact]
    public void ClientAndServerMatchGoTranscript()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var got = new Scenario().Run();
        var want = GoldenLines();
        for (int i = 0; i < Math.Min(want.Length, got.Count); i++)
        {
            Assert.True(want[i] == got[i], $"line {i + 1}:\n go {want[i]}\n cs {got[i]}");
        }
        Assert.Equal(want.Length, got.Count);
    }

    /// <summary>The C# relay: lisafs_server_golden_test.go's lisafsTap.</summary>
    private sealed class Tap(string name, Socket server, Action<string> output)
    {
        private readonly Lock _mu = new();

        public byte[]? Exchange(byte[] req, out int[] fds)
        {
            lock (_mu)
            {
                fds = [];
                output($"req {name} {Convert.ToHexStringLower(req)}");
                if (SockCommunicator.WriteTo(server, req, []) != Errno.NOERRNO)
                {
                    return null;
                }
                var resp = ReadMsg(server, 4, out fds);
                if (resp is null)
                {
                    return null;
                }
                output($"resp {name} {fds.Length} {Convert.ToHexStringLower(resp)}");
                return resp;
            }
        }

        public void Relay(Socket client)
        {
            while (true)
            {
                var req = ReadMsg(client, 0, out _);
                if (req is null)
                {
                    server.Shutdown();
                    return;
                }
                var resp = Exchange(req, out var fds);
                if (resp is null)
                {
                    return;
                }
                if (SockCommunicator.WriteTo(client, resp, fds) != Errno.NOERRNO)
                {
                    return;
                }
                foreach (int fd in fds)
                {
                    Posix.Close(fd);
                }
            }
        }

        public byte[] Raw(MID mid, ReadOnlySpan<byte> payload)
        {
            var frame = new byte[8 + payload.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)payload.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4), (ushort)mid);
            payload.CopyTo(frame.AsSpan(8));
            var resp = Exchange(frame, out var fds) ?? throw new InvalidOperationException("relay failed");
            foreach (int fd in fds)
            {
                Posix.Close(fd);
            }
            return resp[8..];
        }

        public byte[] Msg<T>(MID mid, T m)
            where T : IMessage
        {
            var b = new byte[m.SizeBytes()];
            m.MarshalBytes(b);
            return Raw(mid, b);
        }

        public ulong Open(ulong fd, uint flags)
        {
            var p = Msg(MID.OpenAt, new OpenAtReq { FD = fd, Flags = flags });
            return p.Length == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(p) : 0;
        }
    }

    private sealed class Conn
    {
        public required Tap Tap;
        public required Client Client;
        public required Inode Root;
        public required Thread Relay;
    }

    /// <summary>The scenario of TestGoldenLisafsServer, step for step.</summary>
    private sealed class Scenario
    {
        private readonly Lock _linesMu = new();
        private readonly List<string> _lines = [];
        private readonly MemFS _fs = MemFS.NewServerFS();
        private readonly Server _server = new();

        private void Out(string s)
        {
            lock (_linesMu)
            {
                _lines.Add(s);
            }
        }

        private Conn Connect(string name, string mount, ConnectionOpts opts, uint maxSize, MID without)
        {
            Out($"conn {name} {mount} {B(opts.Readonly)} {B(opts.WalkStatSupported)} {maxSize} {(ushort)without}");
            Assert.Equal(Errno.NOERRNO, Socket.SocketPair(false, out var clientSock, out var relayClient));
            Assert.Equal(Errno.NOERRNO, Socket.SocketPair(false, out var relayServer, out var serverSock));
            var mids = MemConnImpl.AllMIDs().Where(m => m != without).ToArray();
            Assert.Equal(Errno.NOERRNO, _server.CreateConnection(serverSock!, mount, opts, new MemConnImpl(_fs, maxSize, mids), out var c));
            _server.StartConnection(c!);
            var tap = new Tap(name, relayServer!, Out);
            var relay = new Thread(() => tap.Relay(relayClient!)) { IsBackground = true };
            relay.Start();
            Assert.Equal(Errno.NOERRNO, Client.NewClient(clientSock!, out var client, out var root, out int hostFD));
            if (hostFD >= 0)
            {
                Posix.Close(hostFD);
            }
            return new Conn { Tap = tap, Client = client!, Root = root, Relay = relay };
        }

        private static string ErrText(Errno e) => e == Errno.NOERRNO ? "ok" : $"errno_{(int)e}";

        private static string InodeText(Inode i)
        {
            var b = new byte[Inode.EncodedSize];
            i.MarshalUnsafe(b);
            return Convert.ToHexStringLower(b);
        }

        private static bool CloseHost(int fd)
        {
            if (fd >= 0)
            {
                Posix.Close(fd);
            }
            return fd >= 0;
        }

        private static byte[] S(string s) => Encoding.UTF8.GetBytes(s);

        private static SizedString Z(string s) => new(s);

        private static StringArray Path(params string[] names) => new([.. names.Select(S)]);

        private const uint NoUID = Lisafs.Lisafs.NoUID;
        private const uint NoGID = Lisafs.Lisafs.NoGID;
        private const uint ORdonly = 0, OWronly = 1, ORdwr = 2, OCreat = 0x40, OTrunc = 0x200, ODirectory = 0x10000, ONofollow = 0x20000;
        private const uint StatxMode = 0x2, StatxUID = 0x8, StatxGID = 0x10, StatxAtime = 0x20, StatxMtime = 0x40, StatxIno = 0x100, StatxSize = 0x200;
        private const uint SockStream = 1, SockDgram = 2;

        public List<string> Run()
        {
            var a = Connect("a", "/", default, 1 << 20, 0);
            Out($"res mount-a {InodeText(a.Root)}");
            var ra = a.Tap;
            var rootFD = a.Client.NewFD(a.Root.ControlFD);
            ulong rootID = a.Root.ControlFD;

            // Malformed and unsupported requests.
            ra.Raw(MID.Error, []);
            ra.Raw((MID)99, []);
            ra.Raw(MID.Mount, []);
            ra.Raw(MID.FStat, [1, 0, 0, 0]);
            ra.Raw(MID.Walk, [1, 0, 0, 0, 0, 0, 0, 0, 5, 0]);

            // Walks.
            var e = rootFD.Walk(Z("file"), out var fileIno);
            Out($"res walk {ErrText(e)} {InodeText(fileIno)}");
            ulong fileID = fileIno.ControlFD;
            var fileFD = a.Client.NewFD(fileID);
            e = rootFD.Walk(Z("missing"), out _);
            Out($"res walk-missing {ErrText(e)}");
            e = rootFD.WalkMultiple([S("dir"), S("sub"), S("none")], out byte status, out var inodes);
            Out($"res walk-multiple {ErrText(e)} {status} {inodes.Length}");
            foreach (var i in inodes)
            {
                Out($"res walk-multiple-inode {InodeText(i)}");
            }
            ulong dirID = inodes[0].ControlFD;
            e = rootFD.WalkMultiple([S("lnk"), S("x")], out status, out inodes);
            Out($"res walk-symlink {ErrText(e)} {status} {inodes.Length}");
            ulong lnkID = inodes[0].ControlFD;
            e = rootFD.WalkStat([S(""), S("dir"), S("sub"), S("none")], out var stats);
            Out($"res walk-stat {ErrText(e)} {stats.Length}");
            e = rootFD.WalkStat([S("lnk"), S("x")], out stats);
            Out($"res walk-stat-symlink {ErrText(e)} {stats.Length}");
            ra.Msg(MID.Walk, new WalkReq { DirFD = fileID, Path = Path("x") });
            foreach (var badName in new[] { "..", ".", "a/b", "" })
            {
                ra.Msg(MID.Walk, new WalkReq { DirFD = rootID, Path = Path("dir", badName) });
            }
            ra.Msg(MID.WalkStat, new WalkReq { DirFD = fileID, Path = Path("") });
            ra.Msg(MID.WalkStat, new WalkReq { DirFD = fileID, Path = Path("x") });
            ra.Msg(MID.WalkStat, new WalkReq { DirFD = rootID, Path = Path("dir", "..") });
            ra.Msg(MID.WalkStat, new WalkReq { DirFD = rootID, Path = Path("file", "x") });

            // Stat, open, read, and write.
            var st = new Statx();
            e = fileFD.StatTo(ref st);
            Out($"res stat {ErrText(e)} {st.Size} {st.Ino}");
            e = fileFD.OpenAt(ORdwr, out ulong openID, out int openHost);
            Out($"res open {ErrText(e)} {openID} {B(CloseHost(openHost))}");
            var openFD = a.Client.NewFD(openID);
            var buf = new byte[64];
            e = openFD.Read(buf, 2, out ulong n);
            Out($"res read {ErrText(e)} {n} {Convert.ToHexStringLower(buf.AsSpan(0, (int)n))}");
            e = openFD.Write("hello"u8.ToArray(), 3, out n);
            Out($"res write {ErrText(e)} {n}");
            e = openFD.Read(buf.AsMemory(0, 10), 0, out n);
            Out($"res read2 {ErrText(e)} {n} {Convert.ToHexStringLower(buf.AsSpan(0, (int)n))}");
            e = openFD.Write("x"u8.ToArray(), 2 << 20, out n);
            Out($"res write-big {ErrText(e)} {n}");
            ra.Msg(MID.FStat, new StatReq { FD = openID });
            ra.Msg(MID.Walk, new WalkReq { DirFD = openID, Path = Path("x") });
            ra.Open(rootID, ORdwr);
            ra.Open(rootID, ORdonly | OTrunc);
            ulong rawDir = ra.Open(rootID, ORdonly | OCreat | ODirectory | ONofollow);
            ra.Open(lnkID, ORdonly);
            ulong wronly = ra.Open(fileID, OWronly);
            ra.Msg(MID.PRead, new PReadReq { FD = wronly, Count = 4 });
            ra.Msg(MID.PWrite, new PWriteReq { FD = rawDir, Offset = 0, NumBytes = 2, Buf = "zz"u8.ToArray() });
            ra.Msg(MID.PWrite, new PWriteReq { FD = wronly, Offset = 1, NumBytes = 2, Buf = "zz"u8.ToArray() });
            ra.Msg(MID.PRead, new PReadReq { FD = openID, Count = 0xffffffff });
            ra.Msg(MID.PRead, new PReadReq { FD = openID, Count = 8, Offset = 100 });
            ra.Msg(MID.PRead, new PReadReq { FD = openID, Count = 8, Offset = 4 });
            ra.Msg(MID.Getdents64, new Getdents64Req { DirFD = openID, Count = 100 });
            ra.Msg(MID.FSync, new FsyncReq { FDs = new FdArray([openID, 9999, rawDir]) });
            ra.Msg(MID.FSync, new FsyncReq { FDs = new FdArray([rawDir, openID]) });
            ra.Msg(MID.Close, new CloseReq { FDs = new FdArray([12345, wronly]) });

            // Creation.
            e = rootFD.OpenCreateAt(Z("new"), ORdwr, 0x1a4, NoUID, NoGID, out var newIno, out ulong newID, out int newHost);
            Out($"res create {ErrText(e)} {InodeText(newIno)} {newID} {B(CloseHost(newHost))}");
            e = rootFD.OpenCreateAt(Z("new"), ORdwr, 0x1a4, NoUID, NoGID, out _, out _, out _);
            Out($"res create-again {ErrText(e)}");
            e = rootFD.OpenCreateAt(Z("x/y"), ORdwr, 0x1a4, NoUID, NoGID, out _, out _, out _);
            Out($"res create-bad {ErrText(e)}");
            e = fileFD.OpenCreateAt(Z("x"), ORdwr, 0x1a4, NoUID, NoGID, out _, out _, out _);
            Out($"res create-notdir {ErrText(e)}");
            e = rootFD.MkdirAt(Z("d2"), 0x1ed, 5, 6, out var dirIno);
            Out($"res mkdir {ErrText(e)} {InodeText(dirIno)}");
            e = rootFD.MkdirAt(Z("panic"), 0x1ed, NoUID, NoGID, out _);
            Out($"res mkdir-panic {ErrText(e)}");
            e = rootFD.SymlinkAt(Z("ln"), Z("file"), NoUID, NoGID, out var lnIno);
            Out($"res symlink {ErrText(e)} {InodeText(lnIno)}");
            var lnFD = a.Client.NewFD(lnIno.ControlFD);
            e = lnFD.ReadLinkAt(out var target);
            Out($"res readlink {ErrText(e)} {Encoding.UTF8.GetString(target)}");
            e = fileFD.ReadLinkAt(out _);
            Out($"res readlink-file {ErrText(e)}");
            e = rootFD.LinkAt(fileID, Z("hard"), out var hardIno);
            Out($"res link {ErrText(e)} {InodeText(hardIno)}");
            e = rootFD.LinkAt(dirID, Z("hard2"), out _);
            Out($"res link-dir {ErrText(e)}");
            e = rootFD.MknodAt(Z("fifo"), 0x1000 | 0x1a4, NoUID, NoGID, 0, 0, out var fifoIno);
            Out($"res mknod {ErrText(e)} {InodeText(fifoIno)}");
            e = rootFD.MknodAt(Z("chr"), 0x2000 | 0x180, NoUID, NoGID, 3, 1, out var chrIno);
            Out($"res mknod-chr {ErrText(e)} {InodeText(chrIno)}");
            e = rootFD.MknodAt(Z("md"), 0x4000 | 0x180, NoUID, NoGID, 0, 0, out _);
            Out($"res mknod-dir {ErrText(e)}");
            ra.Open(fifoIno.ControlFD, ORdonly);
            e = rootFD.Walk(Z("null"), out var nullIno);
            Out($"res walk-null {ErrText(e)}");
            e = a.Client.NewFD(nullIno.ControlFD).OpenAt(ORdwr, out ulong nullOpen, out int nullHost);
            Out($"res open-null {ErrText(e)} {nullOpen} {B(CloseHost(nullHost))}");

            // Attributes.
            e = fileFD.SetStat(StatxSize | StatxMode | StatxMtime, 0x180, 0, 0, 7, default, new Lisafs.Timespec { Sec = 42 }, out uint mask, out var serr);
            Out($"res setstat {ErrText(e)} {mask} {ErrText(serr)}");
            e = a.Client.NewFD(dirID).SetStat(StatxSize | StatxUID | StatxGID | StatxAtime, 0, 7, 8, 1, new Lisafs.Timespec { Sec = 9 }, default, out mask, out serr);
            Out($"res setstat-dir {ErrText(e)} {mask} {ErrText(serr)}");
            ra.Msg(MID.SetStat, new SetStatReq { FD = fileID, Mask = StatxIno });
            ra.Msg(MID.SetStat, new SetStatReq { FD = openID, Mask = StatxSize });
            var sfs = new StatFS();
            e = rootFD.StatFSTo(ref sfs);
            Out($"res statfs {ErrText(e)} {sfs.Type} {sfs.Files} {sfs.NameLength}");
            Out($"res allocate {ErrText(openFD.Allocate(0, 0, 100))}");
            Out($"res allocate-mode {ErrText(openFD.Allocate(1, 0, 10))}");
            ra.Msg(MID.FAllocate, new FAllocateReq { FD = rawDir, Length = 1 });

            // Directory listings.
            e = rootFD.OpenAt(ORdonly, out ulong dirOpenID, out int dirHost);
            Out($"res open-dir {ErrText(e)} {dirOpenID} {B(CloseHost(dirHost))}");
            var dirOpenFD = a.Client.NewFD(dirOpenID);
            foreach (int count in new[] { 4096, 4096, -60, 60, 60 })
            {
                e = dirOpenFD.Getdents64(count, out var dirents);
                Out($"res getdents {count} {ErrText(e)} {dirents.Length}");
                foreach (var d in dirents)
                {
                    Out($"res dirent {d.Ino} {d.Off} {d.Type} {d.Name}");
                }
            }

            // Extended attributes.
            foreach (var (xname, size) in new[] { ("user.a", 64UL), ("user.b", 4UL), ("user.b", 0UL), ("user.none", 64UL) })
            {
                e = fileFD.GetXattr(Z(xname), size, out var v);
                Out($"res getxattr {xname} {size} {ErrText(e)} {Encoding.UTF8.GetString(v)}");
            }
            Out($"res setxattr {ErrText(fileFD.SetXattr(Z("user.c"), Z("vc"), 0))}");
            Out($"res setxattr-create {ErrText(fileFD.SetXattr(Z("user.c"), Z("x"), 1))}");
            Out($"res setxattr-replace {ErrText(fileFD.SetXattr(Z("user.d"), Z("x"), 2))}");
            foreach (ulong size in new[] { 0UL, 5UL, 1UL << 40 })
            {
                e = fileFD.ListXattr(size, out var names);
                Out($"res listxattr {size} {ErrText(e)} {string.Join(",", names.Select(Encoding.UTF8.GetString))}");
            }
            Out($"res removexattr {ErrText(fileFD.RemoveXattr(Z("user.a")))}");
            Out($"res removexattr-again {ErrText(fileFD.RemoveXattr(Z("user.a")))}");
            ra.Msg(MID.FGetXattr, new FGetXattrReq { FD = fileID, Name = Z("user.b"), BufSize = 0xffffffff });

            // Sockets.
            e = rootFD.BindAt(SockStream, Z("sock"), 0x1ed, NoUID, NoGID, out var sockIno, out var bound);
            Out($"res bind {ErrText(e)} {InodeText(sockIno)} {B(bound is not null && bound.NotificationFD >= 0)}");
            e = rootFD.BindAt(SockDgram, Z("sock2"), 0x1ed, NoUID, NoGID, out _, out _);
            Out($"res bind-dgram {ErrText(e)}");
            e = bound!.Accept(out _);
            Out($"res accept-early {ErrText(e)}");
            Out($"res listen-bad {ErrText(bound.Listen(-1))}");
            Out($"res listen {ErrText(bound.Listen(5))}");
            e = bound.Accept(out int fd);
            Out($"res accept {ErrText(e)} {B(CloseHost(fd))}");
            var sockFD = a.Client.NewFD(sockIno.ControlFD);
            e = sockFD.Connect(SockStream, NoUID, NoGID, [], out fd);
            Out($"res connect {ErrText(e)} {B(CloseHost(fd))}");
            e = sockFD.Connect(SockDgram, NoUID, NoGID, [], out fd);
            Out($"res connect-dgram {ErrText(e)} {B(CloseHost(fd))}");
            e = sockFD.Connect(SockStream, 5, 6, [1], out fd);
            Out($"res connect-groups {ErrText(e)} {B(CloseHost(fd))}");
            e = sockFD.Connect(SockStream, 5, 6, [1, 2, 3], out fd);
            Out($"res connect-groups-many {ErrText(e)} {B(CloseHost(fd))}");
            e = fileFD.Connect(SockStream, NoUID, NoGID, [], out fd);
            Out($"res connect-file {ErrText(e)} {B(CloseHost(fd))}");
            ra.Msg(MID.ConnectWithCreds, new ConnectWithCredsReq { ConnectReq = new ConnectReq { FD = sockIno.ControlFD, SockType = SockStream }, UID = 0, GID = 0 });
            ra.Msg(MID.ConnectWithCreds, new ConnectWithCredsReq { ConnectReq = new ConnectReq { FD = sockIno.ControlFD, SockType = SockStream }, UID = 1, GID = 0 });
            ra.Msg(MID.Listen, new ListenReq { FD = sockIno.ControlFD });
            ra.Msg(MID.Accept, new AcceptReq { FD = fileID });

            // A second, read-only connection mounted on /dir.
            var b = Connect("b", "/dir", new ConnectionOpts { Readonly = true, WalkStatSupported = true }, 4096, MID.Flush);
            Out($"res mount-b {InodeText(b.Root)}");
            var rb = b.Tap;
            var bRoot = b.Client.NewFD(b.Root.ControlFD);
            e = bRoot.Walk(Z("f2"), out var f2Ino);
            Out($"res b-walk {ErrText(e)} {InodeText(f2Ino)}");
            e = bRoot.WalkStat([S(""), S("sub"), S("none")], out stats);
            Out($"res b-walk-stat {ErrText(e)} {stats.Length}");
            e = bRoot.WalkStat([S("f2"), S("x")], out stats);
            Out($"res b-walk-stat-notdir {ErrText(e)} {stats.Length}");
            e = b.Client.NewFD(f2Ino.ControlFD).OpenAt(ORdonly, out ulong f2Open, out _);
            Out($"res b-open {ErrText(e)} {f2Open}");
            e = b.Client.NewFD(f2Ino.ControlFD).OpenAt(ORdwr, out _, out _);
            Out($"res b-open-rw {ErrText(e)}");
            e = bRoot.MkdirAt(Z("m"), 0x1ed, NoUID, NoGID, out _);
            Out($"res b-mkdir {ErrText(e)}");
            Out($"res b-flush {ErrText(b.Client.NewFD(f2Open).Flush())}");
            rb.Msg(MID.Flush, new FlushReq { FD = f2Open });
            rb.Msg(MID.SetStat, new SetStatReq { FD = f2Ino.ControlFD, Mask = StatxMode });
            rb.Open(f2Ino.ControlFD, ORdonly | OTrunc);
            rb.Msg(MID.PRead, new PReadReq { FD = f2Open, Count = 5000 });
            rb.Msg(MID.PRead, new PReadReq { FD = f2Open, Count = 4088 });
            rb.Msg(MID.PWrite, new PWriteReq { FD = f2Open, NumBytes = 1, Buf = "q"u8.ToArray() });
            rb.Raw(MID.FStat, new byte[5000]);
            var many = Enumerable.Repeat("sub", 27).ToArray();
            rb.Msg(MID.Walk, new WalkReq { DirFD = b.Root.ControlFD, Path = Path(many) });
            rb.Msg(MID.WalkStat, new WalkReq { DirFD = b.Root.ControlFD, Path = Path([.. many, "x", "y"]) });
            foreach (var op in new[] { MID.UnlinkAt, MID.RenameAt, MID.RenameAt2, MID.FSetXattr, MID.FRemoveXattr, MID.FAllocate, MID.OpenCreateAt, MID.MknodAt, MID.SymlinkAt, MID.LinkAt, MID.BindAt })
            {
                rb.Raw(op, []);
            }

            // Removal and renames, seen from both connections.
            Out($"res unlink {ErrText(rootFD.UnlinkAt(Z("hard"), 0))}");
            Out($"res unlink-missing {ErrText(rootFD.UnlinkAt(Z("hard"), 0))}");
            Out($"res unlink-dir {ErrText(rootFD.UnlinkAt(Z("dir"), 0))}");
            Out($"res unlink-notempty {ErrText(rootFD.UnlinkAt(Z("dir"), 0x200))}");
            Out($"res rename {ErrText(rootFD.RenameAt(Z("new"), rootID, Z("new2"), 0))}");
            Out($"res rename-same {ErrText(rootFD.RenameAt(Z("new2"), rootID, Z("new2"), 0))}");
            Out($"res rename-noreplace {ErrText(rootFD.RenameAt(Z("new2"), rootID, Z("file"), 1))}");
            Out($"res rename-exchange {ErrText(rootFD.RenameAt(Z("fifo"), rootID, Z("ln"), 2))}");
            Out($"res rename-bad {ErrText(rootFD.RenameAt(Z("fifo"), rootID, Z("ln"), 8))}");
            Out($"res rename-over {ErrText(rootFD.RenameAt(Z("new2"), dirID, Z("f2"), 0))}");
            Out($"res rename-notdir {ErrText(rootFD.RenameAt(Z("fifo"), fileID, Z("x"), 0))}");
            e = lnFD.ReadLinkAt(out target);
            Out($"res readlink-after {ErrText(e)} {Encoding.UTF8.GetString(target)}");
            var st2 = new Statx();
            e = b.Client.NewFD(f2Ino.ControlFD).StatTo(ref st2);
            Out($"res b-stat-replaced {ErrText(e)} {st2.Size}");
            rb.Open(f2Ino.ControlFD, ORdonly);
            rb.Msg(MID.PRead, new PReadReq { FD = f2Open, Count = 16 });
            e = bRoot.Walk(Z("f2"), out var f2New);
            Out($"res b-walk-renamed {ErrText(e)} {InodeText(f2New)}");

            var d2FD = a.Client.NewFD(dirIno.ControlFD);
            e = d2FD.MkdirAt(Z("s"), 0x1c0, NoUID, NoGID, out var subIno);
            Out($"res mkdir-sub {ErrText(e)} {InodeText(subIno)}");
            e = d2FD.OpenAt(ORdonly, out ulong d2Open, out _);
            Out($"res open-d2 {ErrText(e)} {d2Open}");
            Out($"res unlink-sub {ErrText(d2FD.UnlinkAt(Z("s"), 0x200))}");
            Out($"res unlink-d2 {ErrText(rootFD.UnlinkAt(Z("d2"), 0x200))}");
            e = d2FD.MkdirAt(Z("t"), 0x1c0, NoUID, NoGID, out _);
            Out($"res mkdir-deleted {ErrText(e)}");
            e = d2FD.WalkMultiple([S("t")], out status, out inodes);
            Out($"res walk-deleted {ErrText(e)} {status} {inodes.Length}");
            e = a.Client.NewFD(subIno.ControlFD).WalkStat([S(""), S("x")], out stats);
            Out($"res walk-stat-deleted {ErrText(e)} {stats.Length}");
            e = a.Client.NewFD(d2Open).Getdents64(100, out _);
            Out($"res getdents-deleted {ErrText(e)}");
            e = d2FD.SetStat(StatxMode, 0x1c0, 0, 0, 0, default, default, out mask, out serr);
            Out($"res setstat-deleted {ErrText(e)} {mask} {ErrText(serr)}");
            Out($"res setxattr-deleted {ErrText(d2FD.SetXattr(Z("user.x"), Z("y"), 0))}");
            e = d2FD.ListXattr(0, out _);
            Out($"res listxattr-deleted {ErrText(e)}");
            e = d2FD.GetXattr(Z("user.x"), 0, out _);
            Out($"res getxattr-deleted {ErrText(e)}");
            Out($"res removexattr-deleted {ErrText(d2FD.RemoveXattr(Z("user.x")))}");
            Out($"res unlink-deleted {ErrText(d2FD.UnlinkAt(Z("x"), 0))}");
            Out($"res rename-deleted {ErrText(d2FD.RenameAt(Z("x"), rootID, Z("y"), 0))}");
            e = d2FD.OpenAt(ORdonly, out _, out _);
            Out($"res open-deleted {ErrText(e)}");
            ra.Raw(MID.Channel, []);

            // Final syncs and closes.
            Out($"res sync {ErrText(openFD.Sync())}");
            Out($"res flush {ErrText(openFD.Flush())}");
            var bad = a.Client.NewFD(9999);
            Out($"res stat-bad {ErrText(bad.StatTo(ref st))}");
            Out($"res syncfds {ErrText(a.Client.SyncFDs([openID, newID]))}");
            foreach (ulong id in new[] { openID, newID, dirOpenID, lnIno.ControlFD, fileID, dirID, lnkID, rawDir })
            {
                a.Client.CloseFD(id, false);
            }
            Out($"res flushcloses {ErrText(a.Client.FlushCloses())}");
            bound.Close();
            b.Client.Close();
            b.Relay.Join();
            a.Client.Close();
            a.Relay.Join();
            _server.Wait();
            _server.Destroy();
            return _lines;
        }
    }

    /// <summary>Runs the C# client against the C# server over flipcall channels.</summary>
    [Fact]
    public void ClientServerOverChannels()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var fs = MemFS.NewServerFS();
        var server = new Server();
        Assert.Equal(Errno.NOERRNO, Socket.SocketPair(false, out var clientSock, out var serverSock));
        Assert.Equal(Errno.NOERRNO, server.CreateConnection(serverSock!, "/", default, new MemConnImpl(fs, 1 << 20, MemConnImpl.AllMIDs()), out var conn));
        server.StartConnection(conn!);
        Assert.Equal(Errno.NOERRNO, Client.NewClient(clientSock!, out var client, out var root, out _));
        Assert.Equal(Errno.NOERRNO, client!.StartChannels());
        var rootFD = client.NewFD(root.ControlFD);
        var threads = new Thread[4];
        var errors = new List<string>();
        for (int t = 0; t < threads.Length; t++)
        {
            int id = t;
            threads[t] = new Thread(() =>
            {
                string name = $"f{id}";
                var e = rootFD.OpenCreateAt(new SizedString(name), 2, 0x1a4, 0, 0, out var ino, out ulong ofd, out _);
                var data = Encoding.UTF8.GetBytes($"data of {name}");
                var openFD = client.NewFD(ofd);
                for (int i = 0; i < 200 && e == Errno.NOERRNO; i++)
                {
                    e = openFD.Write(data, (ulong)(i * data.Length), out _);
                    if (e == Errno.NOERRNO)
                    {
                        var got = new byte[data.Length];
                        e = openFD.Read(got, (ulong)(i * data.Length), out ulong n);
                        if (n != (ulong)data.Length || !got.AsSpan().SequenceEqual(data))
                        {
                            lock (errors)
                            {
                                errors.Add($"{name}: read back {Convert.ToHexStringLower(got)}");
                            }
                            return;
                        }
                    }
                    if (e == Errno.NOERRNO)
                    {
                        e = rootFD.Walk(new SizedString(name), out var w);
                        client.CloseFD(w.ControlFD, false);
                    }
                }
                if (e != Errno.NOERRNO)
                {
                    lock (errors)
                    {
                        errors.Add($"{name}: {e}");
                    }
                }
                client.CloseFD(ofd, false);
                client.CloseFD(ino.ControlFD, false);
            });
            threads[t].Start();
        }
        foreach (var t in threads)
        {
            t.Join();
        }
        Assert.Empty(errors);
        Assert.Equal(Errno.NOERRNO, client.FlushCloses());
        var st = new Statx();
        Assert.Equal(Errno.NOERRNO, rootFD.WalkStat([[], "f3"u8.ToArray()], out var stats));
        Assert.Equal(2, stats.Length);
        Assert.Equal(200UL * 10, stats[1].Size);
        Assert.Equal(Errno.NOERRNO, rootFD.StatTo(ref st));
        client.Close();
        server.Wait();
        server.Destroy();
    }

    /// <summary>A communicator over a plain buffer, for calling handlers directly.</summary>
    private sealed class BufComm : FdTracker, ICommunicator
    {
        public readonly byte[] Buf = new byte[1 << 16];

        public Span<byte> PayloadBuf(uint size) => Buf.AsSpan(0, (int)size);

        public Errno SndRcvMessage(MID m, uint payloadLen, byte wantFDs, out MID respM, out uint respPayloadLen) =>
            throw new NotSupportedException();
    }

    /// <summary>The PRead and PWrite handler paths do not allocate.</summary>
    [Fact]
    public void ReadWriteHandlersDoNotAllocate()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var fs = MemFS.NewServerFS();
        var server = new Server();
        Assert.Equal(Errno.NOERRNO, Socket.SocketPair(false, out var clientSock, out var serverSock));
        Assert.Equal(Errno.NOERRNO, server.CreateConnection(serverSock!, "/", default, new MemConnImpl(fs, 1 << 20, MemConnImpl.AllMIDs()), out var conn));
        var comm = new BufComm();
        Assert.Equal(MID.Mount, conn!.HandleMsg(comm, MID.Mount, 0, out _, out _));
        new WalkReq { DirFD = 1, Path = new StringArray([S("file")]) }.MarshalBytes(comm.Buf);
        Assert.Equal(MID.Walk, conn.HandleMsg(comm, MID.Walk, 8 + 2 + 2 + 4, out _, out _));
        new OpenAtReq { FD = 2, Flags = 2 }.MarshalUnsafe(comm.Buf);
        Assert.Equal(MID.OpenAt, conn.HandleMsg(comm, MID.OpenAt, OpenAtReq.EncodedSize, out _, out _));
        ulong ofd = BinaryPrimitives.ReadUInt64LittleEndian(comm.Buf);
        var pread = new PReadReq { FD = ofd, Count = 16, Offset = 0 };
        var pwrite = new PWriteReq { FD = ofd, Offset = 0, NumBytes = 4, Buf = "abcd"u8.ToArray() };
        for (int round = 0; round < 2; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            MID m1 = 0, m2 = 0;
            for (int i = 0; i < 100; i++)
            {
                pread.MarshalUnsafe(comm.Buf);
                m1 = conn.HandleMsg(comm, MID.PRead, PReadReq.EncodedSize, out _, out _);
                pwrite.MarshalBytes(comm.Buf);
                m2 = conn.HandleMsg(comm, MID.PWrite, 24, out _, out _);
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.Equal(MID.PRead, m1);
            Assert.Equal(MID.PWrite, m2);
            if (round == 1)
            {
                Assert.Equal(0, allocated);
            }
        }
        clientSock!.Close();
        serverSock!.Close();
    }

    private static byte[] S(string s) => Encoding.UTF8.GetBytes(s);
}
