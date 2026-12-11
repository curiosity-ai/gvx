// Replays oracle/kernelgolden/sock_golden_test.go (tests/golden/sock): sockets
// from the unix and netstack providers in a kernel whose root network
// namespace wraps a loopback NIC and a channel NIC.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket;
using Gvx.Sentry.Socket.Control;
using Gvx.Sentry.Vfs;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Usermem;
using Gvx.Waiter;
using ControlPkg = Gvx.Sentry.Socket.Control.Control;
using ChannelEp = Gvx.Tcpip.Link.Channel.Endpoint;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using SysErr = Gvx.Syserr.Error;
using TcpipRoute = Gvx.Tcpip.Route;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tests;

/// <summary>Builds the socket golden network namespace and runs script operations.</summary>
internal sealed class SockTestFixture
{
    private static readonly System.Threading.Lock s_registerMu = new();
    private static bool s_registered;

    public readonly KernelTestFixture K;
    public readonly List<string> Out;
    public ChannelEp Ch = null!;
    public TcpipStack S = null!;
    private Addr _scratch;

    // Set once /dev/net/tun is registered.
    private bool _tunRegistered;
    private readonly Dictionary<ushort, int> _ports = [];

    /// <summary>The ID of the wireguard family, for the netlink type WG.</summary>
    public ushort WgFamily;

    public SockTestFixture()
    {
        K = new KernelTestFixture();
        Out = [];
    }

    /// <summary>
    /// Drives sockets of an initialized kernel fixture, printing to its
    /// output, and maps the scratch buffer (Go: kernelSaveOp's sockFixture).
    /// </summary>
    public SockTestFixture(KernelTestFixture k)
    {
        RegisterProviders();
        K = k;
        Out = k.Out;
        _scratch = k.MMap(1);
    }

    public static void RegisterProviders()
    {
        lock (s_registerMu)
        {
            if (!s_registered)
            {
                Gvx.Sentry.Socket.Unix.Unix.Register();
                Gvx.Sentry.Socket.Netstack.Netstack.Register();
                Gvx.Sentry.Socket.Netlink.Netlink.Register();
                s_registered = true;
            }
        }
    }

    public static InetNamespace NewNetNS(UserNamespace userNS, out TcpipStack s, out ChannelEp ch, Func<IClock, Gvx.MathRand.GoRand, IPTables>? defaultIPTables = null)
    {
        s = TcpipStack.New(new Options
        {
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol, Gvx.Tcpip.Network.Ipv6.Ipv6.NewProtocol, Gvx.Tcpip.Network.Arp.Arp.NewProtocol],
            TransportProtocols = [Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocol, Gvx.Tcpip.Transport.Udp.Udp.NewProtocol, Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol4, Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol6],
            HandleLocal = true,
            RawFactory = new Gvx.Tcpip.Transport.Raw.EndpointFactory(),
            DefaultIPTables = defaultIPTables,
        });
        Check(s.SetTransportProtocolOption(Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber, new TCPSACKEnabled { Value = true }));
        Check(s.SetNetworkProtocolOption(Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber, new DefaultTTLOption { Value = Gvx.Sentry.Socket.Netstack.Netstack.DefaultTTL }));
        Check(s.SetNetworkProtocolOption(Gvx.Tcpip.Network.Ipv6.Ipv6.ProtocolNumber, new DefaultTTLOption { Value = Gvx.Sentry.Socket.Netstack.Netstack.DefaultTTL }));
        Check(s.CreateNICWithOptions((NICID)1, Gvx.Tcpip.Link.Loopback.Loopback.New(), new NICOptions { Name = "lo" }));
        ch = Gvx.Tcpip.Link.Channel.Channel.New(256, 1500, new LinkAddress([2, 0, 0, 0, 0, 1]));
        Check(s.CreateNICWithOptions((NICID)2, ch, new NICOptions { Name = "eth0" }));
        var lo6 = new byte[16];
        lo6[15] = 1;
        Check(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4([127, 0, 0, 1]), 8) }, default));
        Check(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = Gvx.Tcpip.Network.Ipv6.Ipv6.ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom16(lo6), 128) }, default));
        Check(s.AddProtocolAddress((NICID)2, new ProtocolAddress { Protocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4([10, 0, 0, 2]), 24) }, default));
        Subnet.NewSubnet(Address.AddrFrom4([127, 0, 0, 0]), AddressMask.MaskFromBytes([255, 0, 0, 0]), out var lo4);
        Subnet.NewSubnet(Address.AddrFrom4([10, 0, 0, 0]), AddressMask.MaskFromBytes([255, 255, 255, 0]), out var eth4);
        s.SetRouteTable(
        [
            new TcpipRoute { Destination = lo4, NIC = (NICID)1 },
            new TcpipRoute { Destination = new AddressWithPrefix(Address.AddrFrom16(lo6), 128).Subnet(), NIC = (NICID)1 },
            new TcpipRoute { Destination = eth4, NIC = (NICID)2 },
        ]);
        return InetNamespace.NewRootNamespace(NetstackStack.NewStack(s, 1), null, userNS);
    }

    private static void Check(Error? err)
    {
        if (err is not null)
        {
            throw new InvalidOperationException($"stack setup: {err}");
        }
    }

    /// <summary>The scratch mapping that socket options read from.</summary>
    public Addr Scratch => _scratch;

    public void Init(Func<IClock, Gvx.MathRand.GoRand, IPTables>? defaultIPTables = null, Action<TcpipStack>? configure = null)
    {
        RegisterProviders();
        K.Init(new KernelTestOptions
        {
            NetNS = userNS =>
            {
                var ns = NewNetNS(userNS, out var s, out var ch, defaultIPTables);
                configure?.Invoke(s);
                S = s;
                Ch = ch;
                return ns;
            },
        });
        _scratch = K.MMap(1);
    }

    private string Port(ushort p)
    {
        if (p < 10000)
        {
            return p.ToString(CultureInfo.InvariantCulture);
        }
        if (!_ports.TryGetValue(p, out int n))
        {
            n = _ports.Count;
            _ports[p] = n;
        }
        return "e" + n.ToString(CultureInfo.InvariantCulture);
    }

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private string FormatAddr(ReadOnlySpan<byte> b)
    {
        if (b.Length < 2)
        {
            return $"len{b.Length}:{Hex(b)}";
        }
        switch (BinaryPrimitives.ReadUInt16LittleEndian(b))
        {
            case 2 when b.Length >= 8:
                return $"in:{b[4]}.{b[5]}.{b[6]}.{b[7]}:{Port(BinaryPrimitives.ReadUInt16BigEndian(b[2..]))}";
            case 10 when b.Length >= 28:
                return $"in6:{Hex(b[8..24])}:{Port(BinaryPrimitives.ReadUInt16BigEndian(b[2..]))}:{BinaryPrimitives.ReadUInt32LittleEndian(b[4..])}:{BinaryPrimitives.ReadUInt32LittleEndian(b[24..])}";
            case 1:
                return "un:" + Gvx.GoText.Quote(b[2..]);
            case 16 when b.Length >= 12:
                return $"nl:{BinaryPrimitives.ReadInt32LittleEndian(b[4..])}:{BinaryPrimitives.ReadUInt32LittleEndian(b[8..])}";
        }
        return "raw:" + Hex(b);
    }

    private string SockAddr(ISockAddr? a, uint n)
    {
        if (a is null)
        {
            return "nil/" + n.ToString(CultureInfo.InvariantCulture);
        }
        var b = new byte[a.SizeBytes()];
        a.MarshalBytes(b);
        return FormatAddr(n < b.Length ? b.AsSpan(0, (int)n) : b);
    }

    private static byte[] ParseAddr(string s)
    {
        int i = s.IndexOf(':');
        string kind = i < 0 ? s : s[..i];
        string rest = i < 0 ? "" : s[(i + 1)..];
        switch (kind)
        {
            case "in":
            {
                var parts = rest.Split(':');
                var b = new byte[16];
                BinaryPrimitives.WriteUInt16LittleEndian(b, 2);
                BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), ushort.Parse(parts[1], CultureInfo.InvariantCulture));
                var ip = parts[0].Split('.');
                for (int j = 0; j < ip.Length; j++)
                {
                    b[4 + j] = byte.Parse(ip[j], CultureInfo.InvariantCulture);
                }
                return b;
            }
            case "in6":
            {
                var parts = rest.Split(':');
                var b = new byte[28];
                BinaryPrimitives.WriteUInt16LittleEndian(b, 10);
                BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), ushort.Parse(parts[1], CultureInfo.InvariantCulture));
                Convert.FromHexString(parts[0]).CopyTo(b, 8);
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(24), uint.Parse(parts[2], CultureInfo.InvariantCulture));
                return b;
            }
            case "un":
            {
                var p = Encoding.ASCII.GetBytes(rest);
                if (p.Length > 0 && p[0] == '@')
                {
                    p[0] = 0;
                }
                var b = new byte[2 + p.Length];
                BinaryPrimitives.WriteUInt16LittleEndian(b, 1);
                p.CopyTo(b, 2);
                return b;
            }
            case "nl":
            {
                var parts = rest.Split(':');
                var b = new byte[12];
                BinaryPrimitives.WriteUInt16LittleEndian(b, 16);
                BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(4), int.Parse(parts[0], CultureInfo.InvariantCulture));
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), uint.Parse(parts[1], CultureInfo.InvariantCulture));
                return b;
            }
            case "unspec":
                return new byte[16];
            case "hex":
                return Convert.FromHexString(rest);
        }
        throw new InvalidOperationException("bad address " + s);
    }

    public static byte[] Pattern(int n)
    {
        var b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(i * 7 + (i >> 8));
        }
        return b;
    }

    private static string Data(ReadOnlySpan<byte> b)
    {
        if (b.Length <= 48)
        {
            return Hex(b);
        }
        uint h = 2166136261;
        foreach (byte c in b)
        {
            h = (h ^ c) * 16777619;
        }
        return $"#{b.Length}/{h:x8}";
    }

    internal static string Err(SysErr? err) => err is null ? "0" : "-" + ((int)err.ToLinux()).ToString(CultureInfo.InvariantCulture);

    internal static (FileDescription? File, ISocket? S) Sock(KTask t, int fd)
    {
        var file = t.GetFile(fd);
        return (file, file?.Impl() as ISocket);
    }

    private Errno Ioctl(KTask t, FileDescription file, ulong cmd, out ulong r)
    {
        SyscallArguments args = default;
        args[1] = new SyscallArgument(cmd);
        args[2] = new SyscallArgument(_scratch.Value);
        return file.Ioctl(t, t.MemoryManager()!, 16, args, out r);
    }

    private static void Nonblock(KTask t, FileDescription file)
    {
        if (file.SetStatusFlags(t, t.Credentials(), Linux.O_NONBLOCK) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("SetStatusFlags");
        }
    }

    private static byte[] Cmsg(uint level, uint typ, byte[] body)
    {
        int len = 16 + body.Length;
        var b = new byte[(len + 7) & ~7];
        BinaryPrimitives.WriteUInt64LittleEndian(b, (ulong)len);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), level);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(12), typ);
        body.CopyTo(b, 16);
        return b;
    }

    public void Op(string line)
    {
        Out.Add("> " + line);
        var fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        long N(int i) => fs[i].StartsWith("0x", StringComparison.Ordinal)
            ? long.Parse(fs[i].AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)
            : long.Parse(fs[i], CultureInfo.InvariantCulture);
        string output = "";
        if (fs[0] is "wait" or "waitn")
        {
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (true)
            {
                bool done = false;
                K.Run(1, t =>
                {
                    var (file, _) = Sock(t, (int)N(1));
                    try
                    {
                        if (fs[0] == "wait")
                        {
                            var r = file!.Readiness(EventMask.AllEvents);
                            if (((ulong)r & (ulong)N(2)) == (ulong)N(2))
                            {
                                done = true;
                                output = "0x" + ((ulong)r).ToString("x", CultureInfo.InvariantCulture);
                            }
                            return;
                        }
                        if (Ioctl(t, file!, Linux.FIONREAD, out ulong v) != Errno.NOERRNO)
                        {
                            throw new InvalidOperationException("FIONREAD");
                        }
                        Span<byte> b = stackalloc byte[4];
                        t.CopyInBytes(_scratch, b, out _);
                        if (BinaryPrimitives.ReadInt32LittleEndian(b) >= N(2))
                        {
                            done = true;
                            output = ((long)v).ToString(CultureInfo.InvariantCulture);
                        }
                    }
                    finally
                    {
                        file!.DecRef(t);
                    }
                });
                if (done)
                {
                    break;
                }
                if (DateTime.UtcNow > deadline)
                {
                    throw new InvalidOperationException($"{line} timed out");
                }
                Thread.Sleep(1);
            }
            Out.Add("= " + output);
            return;
        }
        K.Run(1, t => output = RunOp(t, fs, N));
        Out.Add("= " + output);
    }

    private string RunOp(KTask t, string[] fs, Func<int, long> n)
    {
        switch (fs[0])
        {
            case "socket":
            {
                var err = SocketPkg.New(t, n(1), (SockType)n(2), n(3), out var file);
                if (err is not null)
                {
                    return Err(err);
                }
                try
                {
                    Nonblock(t, file!);
                    if (t.NewFDFrom(0, file!, default, out int fd) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("NewFDFrom");
                    }
                    return fd.ToString(CultureInfo.InvariantCulture);
                }
                finally
                {
                    file!.DecRef(t);
                }
            }
            case "pair":
            {
                var err = SocketPkg.Pair(t, n(1), (SockType)n(2), n(3), out var a, out var b);
                if (err is not null)
                {
                    return Err(err);
                }
                try
                {
                    Nonblock(t, a!);
                    Nonblock(t, b!);
                    if (t.NewFDs(0, [a!, b!], default, out int[]? fds) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("NewFDs");
                    }
                    return $"{fds![0]} {fds[1]}";
                }
                finally
                {
                    a!.DecRef(t);
                    b!.DecRef(t);
                }
            }
            case "close":
            {
                var file = t.FDTable()!.Remove(t, (int)n(1));
                if (file is null)
                {
                    return "-9";
                }
                file.DecRef(t);
                return "0";
            }
        }
        if (fs[0] == "tun")
        {
            return TunOpen(t);
        }
        var (f, s) = Sock(t, (int)n(1));
        if (f is null)
        {
            return "-9";
        }
        try
        {
            if (s is null)
            {
                return FileOp(t, f, fs, n) ?? "-88";
            }
            return SockOp(t, f, s, fs, n);
        }
        finally
        {
            f.DecRef(t);
        }
    }

    private static string Errnum(Errno e) => (-(long)KTask.ExtractErrno(e)).ToString(CultureInfo.InvariantCulture);

    // Registers /dev/net/tun once and opens it, non-blocking, as the next descriptor.
    private string TunOpen(KTask t)
    {
        var vfsObj = t.Kernel().VFS();
        if (!_tunRegistered)
        {
            if (!Gvx.Sentry.Devices.Tundev.Tundev.IsNetTunSupported(t.NetworkContext()))
            {
                return "unsupported";
            }
            Gvx.Sentry.Devices.Tundev.Tundev.Register(vfsObj);
            _tunRegistered = true;
        }
        var root = t.FSContext().RootDirectory();
        try
        {
            var err = vfsObj.OpenDeviceSpecialFile(t, root.Mount, root.Dentry, DeviceKind.CharDevice, 10, 200,
                new OpenOptions { Flags = Linux.O_RDWR | Linux.O_NONBLOCK }, out var file);
            if (err != Errno.NOERRNO)
            {
                return Errnum(err);
            }
            try
            {
                if (t.NewFDFrom(0, file!, default, out int fd) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("NewFDFrom");
                }
                return fd.ToString(CultureInfo.InvariantCulture);
            }
            finally
            {
                file!.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
        }
    }

    // The operations that work on any file: ioctl, ready, fwrite, and fread.
    private string? FileOp(KTask t, FileDescription file, string[] fs, Func<int, long> n)
    {
        switch (fs[0])
        {
            case "ready":
                return "0x" + ((ulong)file.Readiness(EventMask.AllEvents)).ToString("x", CultureInfo.InvariantCulture);
            case "ioctl":
            {
                var input = new byte[40];
                if (fs.Length > 3)
                {
                    Encoding.ASCII.GetBytes(fs[3]).CopyTo(input, 0);
                }
                if (fs.Length > 4)
                {
                    Convert.FromHexString(fs[4]).CopyTo(input, 16);
                }
                t.CopyOutBytes(_scratch, input, out _);
                var e = Ioctl(t, file, (ulong)n(2), out ulong r);
                if (e != Errno.NOERRNO)
                {
                    return Errnum(e);
                }
                t.CopyInBytes(_scratch, input, out _);
                return $"{(long)r} {Hex(input)}";
            }
            case "fwrite":
            {
                byte[] b = fs[2] == "-" ? [] : Convert.FromHexString(fs[2]);
                t.CopyOutBytes(_scratch, b, out _);
                Assert.Equal(Errno.NOERRNO, t.SingleIOSequence(_scratch, b.Length, default, out var src));
                var err = file.Write(t, src, default, out long w);
                return err != Errno.NOERRNO ? $"{w} {Errnum(err)}" : w.ToString(CultureInfo.InvariantCulture);
            }
            case "fread":
            {
                Assert.Equal(Errno.NOERRNO, t.SingleIOSequence(_scratch, n(2), default, out var dst));
                var err = file.Read(t, dst, default, out long r);
                if (err != Errno.NOERRNO)
                {
                    return $"{r} {Errnum(err)}";
                }
                var b = new byte[r];
                t.CopyInBytes(_scratch, b, out _);
                return $"{r} {Data(b)}";
            }
        }
        return null;
    }

    private string SockOp(KTask t, FileDescription file, ISocket s, string[] fs, Func<int, long> n)
    {
        switch (fs[0])
        {
            case "bind":
                return Err(s.Bind(t, ParseAddr(fs[2])));
            case "connect":
                return Err(s.Connect(t, ParseAddr(fs[2]), false));
            case "listen":
                return Err(s.Listen(t, n(2)));
            case "accept":
            {
                var err = s.Accept(t, true, n(2) | Linux.SOCK_NONBLOCK, false, out int fd, out var a, out uint l);
                return err is not null ? Err(err) : $"{fd} {SockAddr(a, l)}";
            }
            case "shutdown":
                return Err(s.Shutdown(t, n(2)));
            case "send" or "sendn" or "rights" or "creds" or "nl":
            {
                byte[] data;
                byte[] to = [];
                ControlMessages cms = default;
                switch (fs[0])
                {
                    case "send":
                        data = Convert.FromHexString(fs[3]);
                        if (fs.Length > 4)
                        {
                            to = ParseAddr(fs[4]);
                        }
                        break;
                    case "sendn":
                        data = Pattern((int)n(3));
                        if (fs.Length > 4)
                        {
                            to = ParseAddr(fs[4]);
                        }
                        break;
                    case "nl":
                    {
                        // One netlink message with a computed length and port ID 0.
                        byte[] body = fs.Length > 5 ? Convert.FromHexString(fs[5]) : [];
                        data = new byte[16 + body.Length];
                        BinaryPrimitives.WriteUInt32LittleEndian(data, (uint)data.Length);
                        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(4), fs[2] == "WG" ? WgFamily : (ushort)n(2));
                        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(6), (ushort)n(3));
                        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(8), (uint)n(4));
                        body.CopyTo(data, 16);
                        break;
                    }
                    default:
                    {
                        data = "x"u8.ToArray();
                        byte[] cmsg;
                        if (fs[0] == "rights")
                        {
                            var body = new byte[4 * (fs.Length - 3)];
                            for (int i = 3; i < fs.Length; i++)
                            {
                                BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(4 * (i - 3)), uint.Parse(fs[i], CultureInfo.InvariantCulture));
                            }
                            cmsg = Cmsg(Linux.SOL_SOCKET, Linux.SCM_RIGHTS, body);
                        }
                        else
                        {
                            var body = new byte[12];
                            BinaryPrimitives.WriteUInt32LittleEndian(body, (uint)n(3));
                            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(4), (uint)n(4));
                            BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(8), (uint)n(5));
                            cmsg = Cmsg(Linux.SOL_SOCKET, Linux.SCM_CREDENTIALS, body);
                        }
                        var perr = ControlPkg.Parse(t, s, cmsg, 8, out cms);
                        if (perr != Errno.NOERRNO)
                        {
                            return "parse " + ((int)perr).ToString(CultureInfo.InvariantCulture);
                        }
                        break;
                    }
                }
                long sflags = fs[0] == "nl" ? Linux.MSG_DONTWAIT : n(2) | Linux.MSG_DONTWAIT;
                var err = s.SendMsg(t, IOSequence.OfBytes(data), to, sflags, false, default, cms, out long m);
                cms.Release(t);
                return err is not null ? $"{m} {Err(err)}" : m.ToString(CultureInfo.InvariantCulture);
            }
            case "recv" or "recvraw" or "recvx":
            {
                var buf = new byte[n(3)];
                ulong clen = fs.Length > 4 ? (ulong)n(4) : 0;
                long flags = n(2) | Linux.MSG_DONTWAIT;
                var err = s.RecvMsg(t, IOSequence.OfBytes(buf), flags, false, default, true, clen,
                    out long m, out long mflags, out var sender, out uint senderLen, out var cms);
                try
                {
                    if (err is not null)
                    {
                        return Err(err);
                    }
                    var cd = new byte[clen];
                    int clenOut = 0;
                    if (clen > 0)
                    {
                        clenOut = ControlPkg.PackControlMessages(t, cms, cd, clenOut);
                        if (s is Gvx.Sentry.Socket.Unix.Transport.ICredentialer cr && cr.Passcred())
                        {
                            clenOut = ControlPkg.PackCredentials(t, cms.Unix.Credentials as ISCMCredentials, cd, clenOut, ref mflags);
                        }
                        if (cms.Unix.Rights is not null)
                        {
                            clenOut = ControlPkg.PackRights(t, (ISCMRights)cms.Unix.Rights, (flags & Linux.MSG_CMSG_CLOEXEC) != 0, cd, clenOut, ref mflags);
                        }
                    }
                    else if (!cms.Unix.Empty())
                    {
                        mflags |= Linux.MSG_CTRUNC;
                    }
                    ReadOnlySpan<byte> got = buf;
                    if (m < got.Length)
                    {
                        got = got[..(int)m];
                    }
                    if (fs[0] == "recvraw" && got.Length >= 20)
                    {
                        got = got[20..];
                    }
                    return $"{m} f=0x{mflags:x} from={SockAddr(sender, senderLen)} d={(fs[0] == "recvx" ? Hex(got) : Data(got))} c={Hex(cd.AsSpan(0, clenOut))}";
                }
                finally
                {
                    cms.Release(t);
                }
            }
            case "getopt":
            {
                var err = s.GetSockOpt(t, n(2), n(3), _scratch, n(4), out var v);
                if (err is not null)
                {
                    return Err(err);
                }
                if (v is null)
                {
                    return "nil";
                }
                var b = new byte[v.SizeBytes()];
                v.MarshalBytes(b);
                return Hex(b);
            }
            case "setopt":
                return Err(s.SetSockOpt(t, n(2), n(3), Convert.FromHexString(fs[4])));
            case "name" or "peer":
            {
                ISockAddr? a;
                uint l;
                var err = fs[0] == "name" ? s.GetSockName(t, out a, out l) : s.GetPeerName(t, out a, out l);
                return err is not null ? Err(err) : SockAddr(a, l);
            }
            case "peercred":
            {
                var err = s.GetPeerCreds(t, out var v);
                if (err is not null)
                {
                    return Err(err);
                }
                var b = new byte[v!.SizeBytes()];
                v.MarshalBytes(b);
                return Hex(b);
            }
            case "ready":
                return "0x" + ((ulong)file.Readiness(EventMask.AllEvents)).ToString("x", CultureInfo.InvariantCulture);
            case "type":
            {
                var (fam, typ, proto) = s.Type();
                return $"{fam} {(long)typ} {proto} st={s.State()}";
            }
            case "ioctl":
            {
                var input = new byte[40];
                if (fs.Length > 3)
                {
                    Encoding.ASCII.GetBytes(fs[3]).CopyTo(input, 0);
                }
                if (fs.Length > 4)
                {
                    Convert.FromHexString(fs[4]).CopyTo(input, 16);
                }
                t.CopyOutBytes(_scratch, input, out _);
                var e = Ioctl(t, file, (ulong)n(2), out ulong r);
                if (e != Errno.NOERRNO)
                {
                    return (-(long)KTask.ExtractErrno(e)).ToString(CultureInfo.InvariantCulture);
                }
                t.CopyInBytes(_scratch, input, out _);
                return $"{(long)r} {Hex(input)}";
            }
        }
        throw new InvalidOperationException("unknown op " + string.Join(' ', fs));
    }
}

[Collection(KernelFixtureCollection.Name)]
public sealed class SockGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void SocketsMatchGo()
    {
        if (!Supported())
        {
            return;
        }
        string[] golden = Golden.Lines("sock", "sockets.txt");
        Assert.True(golden.Length > 100);
        var f = new SockTestFixture();
        f.Init();
        int i = 0;
        while (i < golden.Length)
        {
            string line = golden[i];
            Assert.StartsWith("> ", line);
            int start = f.Out.Count;
            f.Op(line[2..]);
            for (int j = start; j < f.Out.Count; j++, i++)
            {
                Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                Assert.Equal(golden[i], f.Out[j]);
            }
        }
    }

    /// <summary>
    /// A 4 KiB Unix stream round trip allocates no more than Go's 4592 bytes
    /// per operation (oracle BenchmarkSock/UnixStream4K).
    /// </summary>
    [Fact]
    public void UnixRoundTripAllocatesNoMoreThanGo()
    {
        if (!Supported())
        {
            return;
        }
        var f = new SockTestFixture();
        f.Init();
        long bytes = 0;
        f.K.Run(1, t =>
        {
            Assert.Null(SocketPkg.Pair(t, Linux.AF_UNIX, Linux.SOCK_STREAM, 0, out var fa, out var fc));
            try
            {
                var a = (ISocket)fa!.Impl();
                var c = (ISocket)fc!.Impl();
                IOSequence src = IOSequence.OfBytes(SockTestFixture.Pattern(4096));
                IOSequence dst = IOSequence.OfBytes(new byte[4096]);
                bytes = Alloc.Min(() =>
                {
                    a.SendMsg(t, src, [], Linux.MSG_DONTWAIT, false, default, default, out _);
                    c.RecvMsg(t, dst, Linux.MSG_DONTWAIT, false, default, false, 0, out _, out _, out _, out _, out ControlMessages cms);
                    cms.Release(t);
                });
            }
            finally
            {
                fa!.DecRef(t);
                fc!.DecRef(t);
            }
        });
        Assert.True(bytes <= 4592, $"allocated {bytes} bytes");
    }
}

