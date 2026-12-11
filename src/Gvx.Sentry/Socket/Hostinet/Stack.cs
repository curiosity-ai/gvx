// Port of pkg/sentry/socket/hostinet/stack.go and stack_unsafe.go: the
// inet.Stack of the host network. It reads interfaces, addresses, and routes
// over netlink, statistics from /proc/net, and settings from /proc/sys at
// Configure. Settings are read-only.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using ITransportEndpoint = Gvx.Tcpip.Stack.ITransportEndpoint;
using Route = Gvx.Sentry.Inet.Route;
using Gvx.Usermem;
using Microsoft.Win32.SafeHandles;
using SysErr = Gvx.Syserr.Error;
using TcpipStats = Gvx.Tcpip.Stats;

namespace Gvx.Sentry.Socket.Hostinet;

/// <summary>The inet.Stack of the host network (Go: hostinet.Stack).</summary>
public sealed partial class Stack : IStack
{
    private static readonly TCPBufferSize s_defaultRecvBufSize = new() { Min = 4096, Default = 87380, Max = 6291456 };
    private static readonly TCPBufferSize s_defaultSendBufSize = new() { Min = 4096, Default = 16384, Max = 4194304 };

    private bool _supportsIPv6;
    private readonly TCPLossRecovery _tcpRecovery = default;
    private TCPBufferSize _tcpRecvBufSize;
    private TCPBufferSize _tcpSendBufSize;
    private bool _tcpSACKEnabled;
    private (ushort Start, ushort End) _portRange;
    private bool _allowRawSockets;
    private bool _configured;
    private SafeFileHandle? _netDevFile;
    private SafeFileHandle? _netSNMPFile;
    private AllowedSocketType[] _allowedSocketTypes = [];
    private bool _ipv6KeepAddrOnDown;

    /// <summary>The socket types the provider creates; set by Configure.</summary>
    internal AllowedSocketType[] AllowedSocketTypes => _allowedSocketTypes;

    /// <summary>The root of the host files Configure reads. Tests point it at a fixture tree.</summary>
    internal string ProcRoot = "/proc";

    /// <summary>Returns an empty stack; Configure fills it (Go: NewStack).</summary>
    public static Stack NewStack() => new();

    /// <summary>Releases the host files the stack holds (Go: Destroy).</summary>
    public void Destroy()
    {
        _netDevFile?.Dispose();
        _netDevFile = null;
        _netSNMPFile?.Dispose();
        _netSNMPFile = null;
    }

    /// <summary>Reads the host network settings once (Go: Configure).</summary>
    public Errno Configure(bool allowRawSockets)
    {
        if (_configured)
        {
            return Errno.NOERRNO;
        }
        _allowRawSockets = allowRawSockets;
        if (File.Exists(Path.Combine(ProcRoot, "net/if_inet6")))
        {
            _supportsIPv6 = true;
        }
        _tcpRecvBufSize = s_defaultRecvBufSize;
        if (ReadTCPBufferSizeFile(Path.Combine(ProcRoot, "sys/net/ipv4/tcp_rmem"), out TCPBufferSize rmem) is null)
        {
            _tcpRecvBufSize = rmem;
        }
        else
        {
            Log.Warningf($"Failed to read TCP receive buffer size, using default values");
        }
        _tcpSendBufSize = s_defaultSendBufSize;
        if (ReadTCPBufferSizeFile(Path.Combine(ProcRoot, "sys/net/ipv4/tcp_wmem"), out TCPBufferSize wmem) is null)
        {
            _tcpSendBufSize = wmem;
        }
        else
        {
            Log.Warningf($"Failed to read TCP send buffer size, using default values");
        }
        _portRange = ReadPortRange(Path.Combine(ProcRoot, "sys/net/ipv4/ip_local_port_range"));
        // SACK matters for performance and compatibility; assume it is on
        // when the setting cannot be read.
        _tcpSACKEnabled = true;
        if (TryReadFile(Path.Combine(ProcRoot, "sys/net/ipv4/tcp_sack"), out byte[]? sack))
        {
            _tcpSACKEnabled = Encoding.Latin1.GetString(sack).Trim() != "0";
        }
        else
        {
            Log.Warningf($"Failed to read if TCP SACK if enabled, setting to true");
        }
        _netDevFile = OpenOrWarn(Path.Combine(ProcRoot, "net/dev"));
        _netSNMPFile = OpenOrWarn(Path.Combine(ProcRoot, "net/snmp"));
        // keep_addr_on_down is positive when enabled, and 0 (the default) or
        // negative when disabled.
        if (TryReadFile(Path.Combine(ProcRoot, "sys/net/ipv6/conf/all/keep_addr_on_down"), out byte[]? keep))
        {
            if (long.TryParse(Encoding.Latin1.GetString(keep).Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long v))
            {
                _ipv6KeepAddrOnDown = v > 0;
            }
            else
            {
                Log.Warningf($"Failed to parse IPv6 keep_addr_on_down, using default values (false)");
            }
        }
        else
        {
            Log.Warningf($"Failed to read IPv6 keep_addr_on_down, using default values (false)");
        }
        _allowedSocketTypes = allowRawSockets ? [.. Hostinet.AllowedSocketTypes, .. Hostinet.AllowedRawSocketTypes] : Hostinet.AllowedSocketTypes;
        _configured = true;
        return Errno.NOERRNO;
    }

    private static SafeFileHandle? OpenOrWarn(string path)
    {
        try
        {
            return File.OpenHandle(path, System.IO.FileMode.Open, FileAccess.Read);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Warningf($"Failed to open {path}: {e.Message}");
            return null;
        }
    }

    private static bool TryReadFile(string path, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out byte[]? data)
    {
        try
        {
            data = File.ReadAllBytes(path);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            data = null;
            return false;
        }
    }

    /// <summary>
    /// Parses a tcp_rmem or tcp_wmem file: three int32 values that must use
    /// the whole file (Go: readTCPBufferSizeFile). Returns the error text, or
    /// null on success.
    /// </summary>
    public static string? ReadTCPBufferSizeFile(string filename, out TCPBufferSize size)
    {
        size = default;
        if (!TryReadFile(filename, out byte[]? contents))
        {
            return $"failed to read {filename}";
        }
        return ParseTCPBufferSize(filename, contents, out size);
    }

    /// <summary>The parse step of <see cref="ReadTCPBufferSizeFile"/>.</summary>
    public static string? ParseTCPBufferSize(string filename, byte[] contents, out TCPBufferSize size)
    {
        size = default;
        IOSequence ioseq = IOSequence.OfBytes(contents);
        Span<int> fields = stackalloc int[3];
        Errno err = UsermemFuncs.CopyInt32StringsInVec(Context.Background(), ioseq.IO, ioseq.Addrs, fields, ioseq.Opts, out long n);
        if (n != ioseq.NumBytes || err != Errno.NOERRNO)
        {
            string got = err == Errno.NOERRNO ? "<nil>" : LinuxErr.HostMessage(err);
            return $"failed to parse {filename} ({GoText.Quote(contents)}): got {got} after {n}/{ioseq.NumBytes} bytes";
        }
        size = new TCPBufferSize { Min = fields[0], Default = fields[1], Max = fields[2] };
        return null;
    }

    /// <summary>Reads the host's ephemeral port range, or Linux's default (Go: ReadPortRange).</summary>
    public static (ushort Start, ushort End) ReadPortRange() => ReadPortRange("/proc/sys/net/ipv4/ip_local_port_range");

    private static (ushort Start, ushort End) ReadPortRange(string path)
    {
        string? err = ReadPortRangeFile(path, out var ports);
        if (err is not null)
        {
            Log.Warningf($"Failed to read host ephemeral port range, using default values: {err}");
            return (32768, 60999);
        }
        return ports;
    }

    /// <summary>Reads an ip_local_port_range file (Go: readPortRangeFile). Returns the error text, or null.</summary>
    public static string? ReadPortRangeFile(string filename, out (ushort Start, ushort End) ports)
    {
        ports = default;
        byte[] contents;
        try
        {
            contents = File.ReadAllBytes(filename);
        }
        catch (FileNotFoundException)
        {
            return $"open {filename}: no such file or directory";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return $"open {filename}: {e.Message}";
        }
        return ParsePortRange(filename, contents, out ports);
    }

    /// <summary>The parse step of <see cref="ReadPortRangeFile"/>.</summary>
    public static string? ParsePortRange(string filename, byte[] contents, out (ushort Start, ushort End) ports)
    {
        ports = default;
        string[] fields = Fields(Encoding.UTF8.GetString(contents));
        if (fields.Length != 2)
        {
            return $"invalid port range in {filename}: {GoText.Quote(contents)}";
        }
        Span<ushort> p = stackalloc ushort[2];
        for (int i = 0; i < 2; i++)
        {
            try
            {
                p[i] = (ushort)GoText.ParseUint(fields[i], 10, 16);
            }
            catch (GoNumError perr)
            {
                return $"invalid port range in {filename}: {perr.Message}";
            }
        }
        if (p[0] > p[1])
        {
            return $"invalid port range in {filename}: {GoText.Quote(contents)}";
        }
        ports = (p[0], p[1]);
        return null;
    }

    public Dictionary<int, Interface> Interfaces()
    {
        Dictionary<int, Interface>? ifs = HostNetlink.GetInterfaces(out string? err);
        if (ifs is null)
        {
            Log.Warningf($"could not get host interface: {err}");
            return [];
        }
        // Query the features of each host interface.
        Errno qerr = QueryInterfaceFeatures(ifs);
        if (qerr != Errno.NOERRNO)
        {
            Log.Warningf($"could not query host interfaces: {LinuxErr.HostMessage(qerr)}");
            return [];
        }
        return ifs;
    }

    public int[] InterfaceIDs()
    {
        Dictionary<int, Interface>? ifs = Interfaces();
        if (ifs is null)
        {
            return [];
        }
        int[] ids = [.. ifs.Keys];
        Array.Sort(ids);
        return ids;
    }

    public Errno RemoveInterface(IContext ctx, int idx) => HostNetlink.RemoveInterface(idx);

    public Dictionary<int, InterfaceAddr[]> InterfaceAddrs()
    {
        Dictionary<int, InterfaceAddr[]>? addrs = HostNetlink.GetInterfaceAddrs(out string? err);
        if (addrs is null)
        {
            Log.Warningf($"failed to get host interface addresses: {err}");
            return [];
        }
        return addrs;
    }

    public SysErr? SetInterface(IContext ctx, Message msg)
    {
        var ifinfomsg = default(InterfaceInfoMessage);
        if (!msg.GetData(ref ifinfomsg, out AttrsView attrs))
        {
            return Syserr.ErrInvalidArgument;
        }
        while (!attrs.Empty())
        {
            // The index is unspecified; look the interface up by name.
            if (!attrs.ParseFirst(out NetlinkAttrHeader ahdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return Syserr.ErrInvalidArgument;
            }
            attrs = rest;
            switch (ahdr.Type)
            {
                case Linux.IFLA_IFNAME:
                    if (value.Length < 1)
                    {
                        return Syserr.ErrInvalidArgument;
                    }
                    if (ifinfomsg.Index != 0)
                    {
                        // Renaming a device is not supported.
                        return Gvx.Tcpip.SyserrNetstack.ErrNotSupported;
                    }
                    string ifname = Encoding.UTF8.GetString(value.Span[..^1]);
                    Dictionary<int, Interface>? ifs = Interfaces();
                    if (ifs is not null)
                    {
                        foreach (var (idx, ifa) in ifs)
                        {
                            if (ifname == ifa.Name)
                            {
                                ifinfomsg.Index = idx;
                                break;
                            }
                        }
                    }
                    break;
                default:
                    Log.Warningf($"unexpected attribute: {ahdr.Type:x}");
                    return Gvx.Tcpip.SyserrNetstack.ErrNotSupported;
            }
        }
        if (ifinfomsg.Index == 0)
        {
            return Syserr.ErrNoDevice;
        }
        ushort flags = msg.Header().Flags;
        if ((flags & (Linux.NLM_F_EXCL | Linux.NLM_F_REPLACE)) != 0)
        {
            return Syserr.ErrExists;
        }
        if (ifinfomsg.Flags != 0 || ifinfomsg.Change != 0)
        {
            if ((ifinfomsg.Change & ~(uint)Linux.IFF_UP) != 0)
            {
                Log.Warningf($"Unsupported ifi_change flags: {ifinfomsg.Change:x}");
                return Syserr.ErrInvalidArgument;
            }
            if ((ifinfomsg.Flags & ~(uint)Linux.IFF_UP) != 0)
            {
                Log.Warningf($"Unsupported ifi_flags: {ifinfomsg.Change:x}");
                return Syserr.ErrInvalidArgument;
            }
            // Interfaces are always up.
        }
        return null;
    }

    public Errno AddInterfaceAddr(IContext ctx, int idx, InterfaceAddr addr) => HostNetlink.AddInterfaceAddr(idx, addr);

    public Errno RemoveInterfaceAddr(IContext ctx, int idx, InterfaceAddr addr) => HostNetlink.RemoveInterfaceAddr(idx, addr);

    public bool SupportsIPv6() => _supportsIPv6;

    public bool IPv6KeepAddrOnDown() => _ipv6KeepAddrOnDown;

    public Errno SetIPv6KeepAddrOnDown(bool enabled) => Errno.EACCES;

    public Errno TCPReceiveBufferSize(out TCPBufferSize size)
    {
        size = _tcpRecvBufSize;
        return Errno.NOERRNO;
    }

    public Errno SetTCPReceiveBufferSize(TCPBufferSize size) => Errno.EACCES;

    public Errno TCPSendBufferSize(out TCPBufferSize size)
    {
        size = _tcpSendBufSize;
        return Errno.NOERRNO;
    }

    public Errno SetTCPSendBufferSize(TCPBufferSize size) => Errno.EACCES;

    public Errno TCPSACKEnabled(out bool enabled)
    {
        enabled = _tcpSACKEnabled;
        return Errno.NOERRNO;
    }

    public Errno SetTCPSACKEnabled(bool enabled) => Errno.EACCES;

    public Errno TCPRecovery(out TCPLossRecovery recovery)
    {
        recovery = _tcpRecovery;
        return Errno.NOERRNO;
    }

    public Errno SetTCPRecovery(TCPLossRecovery recovery) => Errno.EACCES;

    /// <summary>
    /// Returns the first line of f's first 4 KiB that starts with prefix and
    /// a colon; withHeader skips the first such line (Go: getLine).
    /// </summary>
    internal static string GetLine(SafeFileHandle f, string prefix, bool withHeader)
    {
        var data = new byte[4096];
        int n;
        try
        {
            n = RandomAccess.Read(f, data, 0);
        }
        catch (IOException)
        {
            return "";
        }
        return GetLine(data.AsSpan(0, n), prefix, withHeader);
    }

    /// <summary>The search step of <see cref="GetLine(SafeFileHandle, string, bool)"/>.</summary>
    internal static string GetLine(ReadOnlySpan<byte> data, string prefix, bool withHeader)
    {
        prefix += ":";
        foreach (string line in Encoding.Latin1.GetString(data).Split('\n'))
        {
            string l = GoText.TrimSpace(line);
            if (l.StartsWith(prefix, StringComparison.Ordinal))
            {
                if (withHeader)
                {
                    withHeader = false;
                    continue;
                }
                return l;
            }
        }
        return "";
    }

    public Errno Statistics(object? stat, string arg)
    {
        switch (stat)
        {
            case StrongBox<StatDev> dev:
                return _netDevFile is null ? Errno.NOERRNO : Fill(dev.Value, GetLine(_netDevFile, arg, false), false);
            case StrongBox<StatSNMPIP> ip:
                return _netSNMPFile is null ? Errno.NOERRNO : Fill(ip.Value, GetLine(_netSNMPFile, arg, true), false);
            case StrongBox<StatSNMPICMP> icmp:
                return _netSNMPFile is null ? Errno.NOERRNO : Fill(icmp.Value, GetLine(_netSNMPFile, arg, true), false);
            case StrongBox<StatSNMPICMPMSG> icmpMsg:
                return _netSNMPFile is null ? Errno.NOERRNO : Fill(icmpMsg.Value, GetLine(_netSNMPFile, arg, true), false);
            case StrongBox<StatSNMPTCP> tcp:
                return _netSNMPFile is null ? Errno.NOERRNO : Fill(tcp.Value, GetLine(_netSNMPFile, arg, true), true);
            case StrongBox<StatSNMPUDP> udp:
                return _netSNMPFile is null ? Errno.NOERRNO : Fill(udp.Value, GetLine(_netSNMPFile, arg, true), false);
            case StrongBox<StatSNMPUDPLite> udpLite:
                return _netSNMPFile is null ? Errno.NOERRNO : Fill(udpLite.Value, GetLine(_netSNMPFile, arg, true), false);
            default:
                return Syserr.ErrEndpointOperation.ToError();
        }
    }

    /// <summary>
    /// Parses the fields of rawLine into sliceStat (the body of Go
    /// Statistics). Field 3 of the Tcp line (MaxConn) is signed. The Go
    /// error texts map to EINVAL; see <see cref="StatisticsError"/>.
    /// </summary>
    internal static Errno Fill(Span<ulong> sliceStat, string rawLine, bool snmpTCP) =>
        StatisticsError(sliceStat, rawLine, snmpTCP) is null ? Errno.NOERRNO : Errno.EINVAL;

    /// <summary>The Go error text of parsing rawLine into sliceStat, or null.</summary>
    internal static string? StatisticsError(Span<ulong> sliceStat, string rawLine, bool snmpTCP)
    {
        if (rawLine.Length == 0)
        {
            return "failed to get raw line";
        }
        int colon = rawLine.IndexOf(':', StringComparison.Ordinal);
        if (colon < 0)
        {
            return $"failed to get prefix from: {GoText.Quote(rawLine)}";
        }
        string[] fields = Fields(GoText.TrimSpace(rawLine[(colon + 1)..]));
        if (fields.Length != sliceStat.Length)
        {
            return $"failed to parse fields: {GoText.Quote(rawLine)}";
        }
        for (int i = 0; i < sliceStat.Length; i++)
        {
            try
            {
                // MaxConn is signed (RFC 2012).
                sliceStat[i] = snmpTCP && i == 3 ? (ulong)GoText.ParseInt(fields[i], 10, 64) : GoText.ParseUint(fields[i], 10, 64);
            }
            catch (GoNumError err)
            {
                return $"failed to parse field {i} from: {GoText.Quote(rawLine)}, {err.Message}";
            }
        }
        return null;
    }

    // Go: strings.Fields.
    private static string[] Fields(string s) => s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    public Route[] RouteTable()
    {
        Route[]? routes = HostNetlink.GetRoutes(out string? err);
        if (routes is null)
        {
            Log.Warningf($"failed to get routes: {err}");
            return [];
        }
        return routes;
    }

    public SysErr? NewRoute(IContext ctx, Message msg)
    {
        Errno err = HostNetlink.DoRouteRequest(Linux.RTM_NEWROUTE, msg);
        return err == Errno.NOERRNO ? null : Syserr.FromError(err);
    }

    public SysErr? RemoveRoute(IContext ctx, Message msg)
    {
        Errno err = HostNetlink.DoRouteRequest(Linux.RTM_DELROUTE, msg);
        return err == Errno.NOERRNO ? null : Syserr.FromError(err);
    }

    public void Pause()
    {
    }

    /// <summary>Re-creates the host sockets of restored listening sockets (Go: Restore).</summary>
    public void Restore() => Socket.RestoreListeners();

    public void ResetConfig()
    {
        _allowedSocketTypes = _allowRawSockets ? [.. Hostinet.AllowedSocketTypes, .. Hostinet.AllowedRawSocketTypes] : Hostinet.AllowedSocketTypes;
        _configured = true;
    }

    /// <summary>Replaces the host files and port range, as restore does (Go: SetHostConfig).</summary>
    public void SetHostConfig(SafeFileHandle? netDev, SafeFileHandle? netSNMP, (ushort Start, ushort End) ports)
    {
        _netDevFile?.Dispose();
        _netDevFile = netDev;
        _netSNMPFile?.Dispose();
        _netSNMPFile = netSNMP;
        _portRange = ports;
    }

    public void Resume()
    {
    }

    public ITransportEndpoint[] RegisteredEndpoints() => [];

    public ITransportEndpoint[] CleanupEndpoints() => [];

    public void RestoreCleanupEndpoints(ITransportEndpoint[] eps)
    {
    }

    public Errno SetForwarding(NetworkProtocolNumber protocol, bool enable) => Errno.EACCES;

    public Errno GetAllowExternalLoopbackTraffic(NetworkProtocolNumber protocol, out bool allowed)
    {
        allowed = false;
        return Errno.NOERRNO;
    }

    public Errno SetAllowExternalLoopbackTraffic(NetworkProtocolNumber protocol, bool enable) => Errno.EACCES;

    public (ushort Start, ushort End) PortRange() => _portRange;

    public Errno SetPortRange(ushort start, ushort end) => Errno.EACCES;

    public TcpipStats Stats() => default;

    public void SetRemoveConf(bool removeConf)
    {
    }

    public bool GetRemoveConf() => false;

    // Go: queryInterfaceFeatures. Each interface gets an ETHTOOL_GFEATURES
    // query for two feature blocks (64 features).
    private static Errno QueryInterfaceFeatures(Dictionary<int, Interface> interfaces)
    {
        int fd = QueryFD();
        if (fd < 0)
        {
            return HostErrno.FromResult(fd);
        }
        try
        {
            const int numFeatureBlocks = 2;
            int hdr = Unsafe.SizeOf<EthtoolGFeatures>(), blk = Unsafe.SizeOf<EthtoolGetFeaturesBlock>();
            foreach (int idx in interfaces.Keys.ToArray())
            {
                Interface nic = interfaces[idx];
                var ifr = default(IFReq);
                Span<byte> ifrBytes = Marshalling.Marshaller.AsBytes(ref ifr);
                byte[] name = Encoding.UTF8.GetBytes(nic.Name ?? "");
                name.AsSpan(0, Math.Min(name.Length, 16)).CopyTo(ifrBytes);
                byte[] b = GC.AllocateArray<byte>(hdr + numFeatureBlocks * blk, pinned: true);
                var gfeatures = new EthtoolGFeatures { Cmd = Linux.ETHTOOL_GFEATURES, Size = numFeatureBlocks };
                MemoryMarshal.Write(b, in gfeatures);
                BinaryPrimitives.WriteUInt64LittleEndian(ifrBytes[16..], (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(b, 0));
                int r = Posix.Ioctl(fd, Linux.SIOCETHTOOL, ifrBytes);
                GC.KeepAlive(b);
                if (r < 0)
                {
                    return HostErrno.FromResult(r);
                }
                gfeatures = MemoryMarshal.Read<EthtoolGFeatures>(b);
                var features = new EthtoolGetFeaturesBlock[gfeatures.Size];
                for (int i = 0; i < features.Length; i++)
                {
                    features[i] = MemoryMarshal.Read<EthtoolGetFeaturesBlock>(b.AsSpan(hdr + i * blk));
                }
                nic.Features = features;
                interfaces[idx] = nic;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    // Go: queryFD. Tries AF_INET6, then AF_INET.
    private static int QueryFD()
    {
        int fd = -1;
        foreach (int family in (ReadOnlySpan<int>)[Linux.AF_INET6, Linux.AF_INET])
        {
            fd = Posix.Socket(family, (int)Linux.SOCK_STREAM, 0);
            if (fd >= 0)
            {
                return fd;
            }
        }
        return fd;
    }
}
