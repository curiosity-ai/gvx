// Port of pkg/sentry/fsimpl/proc/tasks_sys_node_xplat.go,
// tasks_sys_conntrack_xplat.go, tasks_sys_kmsg_xplat.go, the sysctl specs of
// netconf_xplat.go and tasks_sys_neigh_xplat.go.
//
// Go keeps the node-scoped values of each kernel in a weak map; the port
// keeps them in a ConditionalWeakTable. kernel.printk and friends come from
// Kernel.KernelLog. Go reads shm_rmid_forced from IPCNamespace; the kernel
// port has no such field yet, so the port keeps it here, per IPC namespace.

using System.Buffers;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Usermem;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using DevkmsgModeT = Gvx.Sentry.Fsimpl.Proc.DevkmsgMode;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using IpcContextID = Gvx.Sentry.Kernel.Ipc.ContextID;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>A store of sysctl values, kept as text (Go sysctlStore).</summary>
public interface ISysctlStore
{
    bool SysctlValue(string key, out string value);

    void SetSysctlValue(string key, string value);
}

/// <summary>The forwarding switches of all and default (Go forwardingStack).</summary>
public interface IForwardingStack
{
    bool Forwarding(NetworkProtocolNumber protocol, bool isDefault);

    Errno SetForwardingSwitch(NetworkProtocolNumber protocol, bool isDefault, bool enable);
}

/// <summary>The conntrack table limits of a stack (Go conntrackStack).</summary>
public interface IConntrackStack
{
    int ConntrackMax();

    void SetConntrackMax(int max);

    long ConntrackCount();

    long ConntrackBuckets();
}

/// <summary>Optional stack knobs that sysctl writes apply (Go anonymous interfaces of the apply functions).</summary>
public interface ISysctlApplyStack
{
    /// <summary>Go SetTCPAlwaysUseSynCookies.</summary>
    Errno SetTCPAlwaysUseSynCookies(bool always) => Errno.NOERRNO;

    /// <summary>Go SetTCPKeepaliveDefaults; durations are nanoseconds.</summary>
    Errno SetTCPKeepaliveDefaults(long idle, long interval, int probes) => Errno.NOERRNO;

    /// <summary>Go SetTCPFinTimeout; the duration is nanoseconds.</summary>
    Errno SetTCPFinTimeout(long timeout) => Errno.NOERRNO;

    /// <summary>Go SetNeighborGCThresholds.</summary>
    Errno SetNeighborGCThresholds(NetworkProtocolNumber protocol, int thresh1, int thresh2, int thresh3) => Errno.NOERRNO;

    /// <summary>Go SetConntrackTimeout; the duration is nanoseconds.</summary>
    void SetConntrackTimeout(ConntrackTimeout t, long d)
    {
    }

    /// <summary>Go SetConntrackTCPMaxRetrans.</summary>
    void SetConntrackTCPMaxRetrans(byte v)
    {
    }
}

/// <summary>The kernel.printk_devkmsg modes (Go DevkmsgMode).</summary>
public enum DevkmsgMode
{
    /// <summary>Caps each /dev/kmsg descriptor at 10 writes per 5 seconds.</summary>
    Ratelimit,

    /// <summary>Accepts every /dev/kmsg write.</summary>
    On,

    /// <summary>Drops every /dev/kmsg write.</summary>
    Off,
}

/// <summary>
/// The kmsg sysctls of a kernel: a view of the settings of its
/// Gvx.Sentry.Kernel.KernelLog that speaks DevkmsgMode.
/// </summary>
public sealed class KernelLogSettings
{
    private readonly Gvx.Sentry.Kernel.KernelLog _log;

    private KernelLogSettings(Gvx.Sentry.Kernel.KernelLog log) => _log = log;

    /// <summary>The settings of k (Go Kernel.KernelLog).</summary>
    public static KernelLogSettings Of(KernelT k) => new(k.KernelLog());

    public bool DmesgRestrict() => _log.DmesgRestrict();

    public void SetDmesgRestrict(bool restrict) => _log.SetDmesgRestrict(restrict);

    public DevkmsgMode DevkmsgMode() => (DevkmsgMode)_log.DevkmsgMode();

    public void SetDevkmsgMode(DevkmsgMode m) => _log.SetDevkmsgMode((int)m);

    /// <summary>console_loglevel, default_message_loglevel, minimum_console_loglevel, default_console_loglevel.</summary>
    public int[] Levels() => _log.Levels();

    public void SetLevels(int[] levels) => _log.SetLevels(levels);

    /// <summary>Go DevkmsgMode.String.</summary>
    public static string ModeString(DevkmsgMode m) => m switch
    {
        DevkmsgModeT.On => "on",
        DevkmsgModeT.Off => "off",
        _ => "ratelimit",
    };

    /// <summary>Parses "on", "off", or "ratelimit" with an optional trailing newline (Go ParseDevkmsgMode).</summary>
    public static bool ParseDevkmsgMode(string text, out DevkmsgMode m)
    {
        if (text.EndsWith('\n'))
        {
            text = text[..^1];
        }
        switch (text)
        {
            case "on":
                m = DevkmsgModeT.On;
                return true;
            case "off":
                m = DevkmsgModeT.Off;
                return true;
            case "ratelimit":
                m = DevkmsgModeT.Ratelimit;
                return true;
        }
        m = default;
        return false;
    }
}

/// <summary>The scope of a sysctl's value (Go sysctlScope).</summary>
internal enum SysctlScope
{
    Node,
    Net,
    IPC,
}

/// <summary>A sysctl integer file with its default (Go confInt).</summary>
internal readonly record struct ConfInt(string Name, int Def);

/// <summary>A sysctl whose value is kept as text in a store (Go sysctlSpec).</summary>
internal sealed class SysctlSpec
{
    public int Id;
    public SysctlScope Scope;

    // The name of the file in its directory.
    public string Name = "";

    // Identifies the value in its store.
    public string Key = "";

    // The value before the first write, without a newline.
    public string Def = "";

    // Validates the text of a write and returns the text to store. cur is the
    // stored text, which a vector sysctl updates in part.
    public Func<string, string, (string, Errno)> Parse = null!;

    // Sets a knob of the network stack from the stored values. It runs after
    // the store changed. A failure restores the old value.
    public Func<IStack, ISysctlStore, Errno>? Apply;

    // Go sysctlSpec.withStore.
    public Errno WithStore(IContext ctx, ValueStore? nodeValues, Func<ISysctlStore, IStack?, Errno> f)
    {
        switch (Scope)
        {
            case SysctlScope.Net:
            {
                IStack? stack = SysNode.SysctlStack(ctx, null);
                if (stack is not ISysctlStore st)
                {
                    return Errno.ENOENT;
                }
                return f(st, stack);
            }
            case SysctlScope.IPC:
            {
                if (ctx.Value(IpcContextID.CtxIPCNamespace) is not IPCNamespace ns)
                {
                    return Errno.ENOENT;
                }
                try
                {
                    return f(new IpcStore(ns), null);
                }
                finally
                {
                    ns.DecRef(ctx);
                }
            }
            default:
                if (KernelT.KernelFromContext(ctx) is { } k)
                {
                    return f(nodeValues ?? SysNode.NodeStore(k), null);
                }
                if (nodeValues is not null)
                {
                    return f(nodeValues, null);
                }
                return Errno.ENOENT;
        }
    }
}

/// <summary>Node-scoped sysctl values of a kernel (Go valueStore).</summary>
internal sealed partial class ValueStore : ISysctlStore
{
    private readonly System.Threading.Lock _mu = new();
    private Dictionary<string, string>? _values;

    public bool SysctlValue(string key, out string value)
    {
        lock (_mu)
        {
            value = "";
            return _values is not null && _values.TryGetValue(key, out value!);
        }
    }

    public void SetSysctlValue(string key, string value)
    {
        lock (_mu)
        {
            _values ??= [];
            _values[key] = value;
        }
    }
}

/// <summary>The IPC namespace values (Go ipcStore). Only shm_rmid_forced exists.</summary>
internal readonly struct IpcStore(IPCNamespace ns) : ISysctlStore
{
    internal const string ShmRmidForcedKey = "shm_rmid_forced";

    private static readonly ConditionalWeakTable<IPCNamespace, StrongBoxInt32> s_shmRmidForced = new();

    private StrongBoxInt32 Value() => s_shmRmidForced.GetValue(ns, _ => new StrongBoxInt32());

    public bool SysctlValue(string key, out string value)
    {
        value = "";
        if (key != ShmRmidForcedKey)
        {
            return false;
        }
        value = Value().Load().ToString(System.Globalization.CultureInfo.InvariantCulture);
        return true;
    }

    public void SetSysctlValue(string key, string value)
    {
        if (key != ShmRmidForcedKey)
        {
            return;
        }
        GoText.TryAtoi(value, out long v, out _);
        Value().Store((int)v);
    }
}

/// <summary>The sysctl tables and helpers (Go tasks_sys_node_xplat.go package state).</summary>
internal static class SysNode
{
    // Deterministic sysctl IDs (Go sysctlID).
    private const int VMOvercommitMemory = 1;
    private const int VMPanicOnOOM = 2;
    private const int KernelPanic = 3;
    private const int KernelPanicOnOops = 4;
    private const int KernelShmRmidForced = 5;
    private const int KernelKeysRootMaxKeys = 6;
    private const int KernelKeysRootMaxBytes = 7;
    private const int IPv4UnprivilegedPortStart = 8;
    private const int IPv4TCPSynCookies = 9;
    private const int IPv4PingGroupRange = 10;
    private const int IPv4LocalReservedPorts = 11;
    private const int IPv4TCPKeepaliveTime = 12;
    private const int IPv4TCPKeepaliveIntvl = 13;
    private const int IPv4TCPKeepaliveProbes = 14;
    private const int IPv4TCPFinTimeout = 15;
    private const int IPv4NeighGCThresh1 = 16;
    private const int IPv4NeighGCThresh2 = 17;
    private const int IPv4NeighGCThresh3 = 18;
    private const int IPv6NeighGCThresh1 = 19;
    private const int IPv6NeighGCThresh2 = 20;
    private const int IPv6NeighGCThresh3 = 21;
    private const int ConntrackTimeoutBase = 100;
    private const int ConntrackTCPMaxRetrans = 150;
    private const int IPv4ConfAllBase = 300;
    private const int IPv4ConfDefaultBase = 400;
    private const int IPv4NeighDefaultBase = 500;

    private const int MaxSysctlSeconds = int.MaxValue / 250;

    // The largest group ID of ping_group_range (gid_t is 32 bits, and Linux
    // keeps 4294967295 for "no group").
    private const long MaxGroupID = uint.MaxValue - 1L;

    private const string KeepaliveTimeKey = "ipv4/tcp_keepalive_time";
    private const string KeepaliveIntvlKey = "ipv4/tcp_keepalive_intvl";
    private const string KeepaliveProbesKey = "ipv4/tcp_keepalive_probes";
    private const int MaxStackKeepaliveProbes = 127;

    // netstack.UnprivilegedPortStartKey and DefaultUnprivilegedPortStart.
    private const string UnprivilegedPortStartKey = "ipv4/ip_unprivileged_port_start";
    private const int DefaultUnprivilegedPortStart = 1024;

    // tcpip/stack DefaultNeighborGCThresh{1,2,3}.
    private const int DefaultNeighborGCThresh1 = 128;
    private const int DefaultNeighborGCThresh2 = 512;
    private const int DefaultNeighborGCThresh3 = 1024;

    // Serializes sysctl writes (Go sysctlWriteMu).
    internal static readonly System.Threading.Lock SysctlWriteMu = new();

    internal static readonly ConfInt[] IPv4ConfInts =
    [
        new("accept_local", 0), new("accept_redirects", 1), new("accept_source_route", 0),
        new("arp_accept", 0), new("arp_announce", 0), new("arp_filter", 0), new("arp_ignore", 0), new("arp_notify", 0),
        new("bc_forwarding", 0), new("bootp_relay", 0), new("disable_policy", 0), new("disable_xfrm", 0),
        new("drop_gratuitous_arp", 0), new("drop_unicast_in_l2_multicast", 0), new("force_igmp_version", 0),
        new("igmpv2_unsolicited_report_interval", 10000), new("igmpv3_unsolicited_report_interval", 1000),
        new("ignore_routes_with_linkdown", 0), new("log_martians", 0), new("mc_forwarding", 0), new("medium_id", 0),
        new("promote_secondaries", 0), new("proxy_arp", 0), new("proxy_arp_pvlan", 0), new("secure_redirects", 1),
        new("send_redirects", 1), new("shared_media", 1), new("src_valid_mark", 0), new("tag", 0),
    ];

    internal static readonly ConfInt[] IPv4NeighInts =
    [
        new("anycast_delay", 100), new("app_solicit", 0), new("base_reachable_time", 30), new("base_reachable_time_ms", 30000),
        new("delay_first_probe_time", 5), new("gc_stale_time", 60), new("locktime", 100), new("mcast_resolicit", 0),
        new("mcast_solicit", 3), new("proxy_delay", 80), new("proxy_qlen", 64), new("retrans_time", 100),
        new("retrans_time_ms", 1000), new("ucast_solicit", 3), new("unres_qlen", 101), new("unres_qlen_bytes", 212992),
    ];

    private static readonly ConfInt[] s_ipv4NeighDefaultOnly =
    [
        new("gc_interval", 30), new("gc_thresh1", 128), new("gc_thresh2", 512), new("gc_thresh3", 1024),
    ];

    private static readonly (string Name, ConntrackTimeout Timeout)[] s_conntrackTimeoutFiles =
    [
        ("nf_conntrack_generic_timeout", ConntrackTimeout.ConntrackTimeoutGeneric),
        ("nf_conntrack_tcp_timeout_syn_sent", ConntrackTimeout.ConntrackTimeoutTCPSynSent),
        ("nf_conntrack_tcp_timeout_syn_recv", ConntrackTimeout.ConntrackTimeoutTCPSynRecv),
        ("nf_conntrack_tcp_timeout_established", ConntrackTimeout.ConntrackTimeoutTCPEstablished),
        ("nf_conntrack_tcp_timeout_fin_wait", ConntrackTimeout.ConntrackTimeoutTCPFinWait),
        ("nf_conntrack_tcp_timeout_close_wait", ConntrackTimeout.ConntrackTimeoutTCPCloseWait),
        ("nf_conntrack_tcp_timeout_last_ack", ConntrackTimeout.ConntrackTimeoutTCPLastAck),
        ("nf_conntrack_tcp_timeout_time_wait", ConntrackTimeout.ConntrackTimeoutTCPTimeWait),
        ("nf_conntrack_tcp_timeout_close", ConntrackTimeout.ConntrackTimeoutTCPClose),
        ("nf_conntrack_tcp_timeout_max_retrans", ConntrackTimeout.ConntrackTimeoutTCPMaxRetrans),
        ("nf_conntrack_tcp_timeout_unacknowledged", ConntrackTimeout.ConntrackTimeoutTCPUnacknowledged),
        ("nf_conntrack_udp_timeout", ConntrackTimeout.ConntrackTimeoutUDP),
        ("nf_conntrack_udp_timeout_stream", ConntrackTimeout.ConntrackTimeoutUDPStream),
        ("nf_conntrack_icmp_timeout", ConntrackTimeout.ConntrackTimeoutICMP),
        ("nf_conntrack_icmpv6_timeout", ConntrackTimeout.ConntrackTimeoutICMPv6),
    ];

    // Go sysctlTable.
    private static readonly Dictionary<int, SysctlSpec> s_sysctlTable = [];

    // Go nodeSysctlSpecs.
    private static readonly Dictionary<string, List<SysctlSpec>> s_nodeSysctlSpecs = BuildNodeSysctlSpecs();

    private static readonly ConditionalWeakTable<KernelT, ValueStore> s_nodeStores = new();

    private static SysctlSpec Register(SysctlSpec spec)
    {
        if (spec.Id <= 0)
        {
            throw new InvalidOperationException($"sysctl {GoText.Quote(spec.Key)} missing deterministic sysctlID");
        }
        if (s_sysctlTable.TryGetValue(spec.Id, out SysctlSpec? prev))
        {
            throw new InvalidOperationException($"duplicate sysctlID {spec.Id} for {GoText.Quote(prev.Key)} and {GoText.Quote(spec.Key)}");
        }
        s_sysctlTable[spec.Id] = spec;
        return spec;
    }

    private static SysctlSpec Spec(int id, SysctlScope scope, string name, string key, string def, Func<string, string, (string, Errno)> parse, Func<IStack, ISysctlStore, Errno>? apply = null) =>
        Register(new SysctlSpec { Id = id, Scope = scope, Name = name, Key = key, Def = def, Parse = parse, Apply = apply });

    private static Dictionary<string, List<SysctlSpec>> BuildNodeSysctlSpecs()
    {
        var c = System.Globalization.CultureInfo.InvariantCulture;
        // The package-level map literal.
        var specs = new Dictionary<string, List<SysctlSpec>>
        {
            ["vm"] =
            [
                Spec(VMOvercommitMemory, SysctlScope.Node, "overcommit_memory", "vm/overcommit_memory", "0", IntVecParser(1, 0, 2, null)),
                Spec(VMPanicOnOOM, SysctlScope.Node, "panic_on_oom", "vm/panic_on_oom", "0", IntVecParser(1, 0, 2, null)),
            ],
            ["kernel"] =
            [
                Spec(KernelPanic, SysctlScope.Node, "panic", "kernel/panic", "0", IntVecParser(1, int.MinValue, int.MaxValue, null)),
                Spec(KernelPanicOnOops, SysctlScope.Node, "panic_on_oops", "kernel/panic_on_oops", "0", IntVecParser(1, int.MinValue, int.MaxValue, null)),
                Spec(KernelShmRmidForced, SysctlScope.IPC, "shm_rmid_forced", IpcStore.ShmRmidForcedKey, "0", IntVecParser(1, 0, 1, null)),
            ],
            ["kernel/keys"] =
            [
                Spec(KernelKeysRootMaxKeys, SysctlScope.Node, "root_maxkeys", "kernel/keys/root_maxkeys", "1000000", IntVecParser(1, 1, int.MaxValue, null)),
                Spec(KernelKeysRootMaxBytes, SysctlScope.Node, "root_maxbytes", "kernel/keys/root_maxbytes", "25000000", IntVecParser(1, 1, int.MaxValue, null)),
            ],
            ["net/ipv4"] =
            [
                Spec(IPv4UnprivilegedPortStart, SysctlScope.Net, "ip_unprivileged_port_start", UnprivilegedPortStartKey, DefaultUnprivilegedPortStart.ToString(c), IntVecParser(1, 0, ushort.MaxValue, null)),
                Spec(IPv4TCPSynCookies, SysctlScope.Net, "tcp_syncookies", "ipv4/tcp_syncookies", "1", IntVecParser(1, 0, 2, null), ApplySynCookies),
                Spec(IPv4PingGroupRange, SysctlScope.Net, "ping_group_range", "ipv4/ping_group_range", "1\t0", IntVecParser(2, 0, MaxGroupID, FixPingGroupRange)),
                Spec(IPv4LocalReservedPorts, SysctlScope.Net, "ip_local_reserved_ports", "ipv4/ip_local_reserved_ports", "", ParseReservedPorts),
                Spec(IPv4TCPKeepaliveTime, SysctlScope.Net, "tcp_keepalive_time", KeepaliveTimeKey, "7200", IntVecParser(1, 0, MaxSysctlSeconds, null), ApplyKeepalive),
                Spec(IPv4TCPKeepaliveIntvl, SysctlScope.Net, "tcp_keepalive_intvl", KeepaliveIntvlKey, "75", IntVecParser(1, 0, MaxSysctlSeconds, null), ApplyKeepalive),
                Spec(IPv4TCPKeepaliveProbes, SysctlScope.Net, "tcp_keepalive_probes", KeepaliveProbesKey, "9", IntVecParser(1, 1, int.MaxValue, null), ApplyKeepalive),
                Spec(IPv4TCPFinTimeout, SysctlScope.Net, "tcp_fin_timeout", "ipv4/tcp_fin_timeout", "60", IntVecParser(1, 0, MaxSysctlSeconds, null), ApplyFinTimeout),
            ],
            ["net/netfilter"] = ConntrackNetfilterSpecs(),
        };

        // netconf_xplat.go init.
        foreach ((string sub, int @base) in new[] { ("all", IPv4ConfAllBase), ("default", IPv4ConfDefaultBase) })
        {
            string path = "net/" + SysXplat.ConfDirIPv4 + "/" + sub;
            for (int i = 0; i < IPv4ConfInts.Length; i++)
            {
                AppendSpec(specs, path, ConfSpec(@base + i, SysXplat.ConfDirIPv4, sub, IPv4ConfInts[i]));
            }
        }
        ConfInt[] neigh = [.. IPv4NeighInts, .. s_ipv4NeighDefaultOnly];
        for (int i = 0; i < neigh.Length; i++)
        {
            string path = "net/" + SysXplat.NeighDirIPv4 + "/default";
            AppendSpec(specs, path, ConfSpec(IPv4NeighDefaultBase + i, SysXplat.NeighDirIPv4, "default", neigh[i]));
        }

        // tasks_sys_neigh_xplat.go init runs after netconf_xplat.go's and
        // replaces the specs of net/ipv4/neigh/default.
        specs["net/ipv4/neigh/default"] = NeighSpecs("net/ipv4/neigh/default", SysNet.IPv4, IPv4NeighGCThresh1, IPv4NeighGCThresh2, IPv4NeighGCThresh3);
        specs["net/ipv6/neigh/default"] = NeighSpecs("net/ipv6/neigh/default", SysNet.IPv6, IPv6NeighGCThresh1, IPv6NeighGCThresh2, IPv6NeighGCThresh3);
        return specs;
    }

    private static void AppendSpec(Dictionary<string, List<SysctlSpec>> specs, string path, SysctlSpec spec)
    {
        if (!specs.TryGetValue(path, out List<SysctlSpec>? list))
        {
            list = [];
            specs[path] = list;
        }
        list.Add(spec);
    }

    private static SysctlSpec ConfSpec(int id, string dir, string sub, ConfInt c) =>
        Spec(id, SysctlScope.Net, c.Name, dir + "/" + sub + "/" + c.Name, c.Def.ToString(System.Globalization.CultureInfo.InvariantCulture),
            IntVecParser(1, int.MinValue, int.MaxValue, null));

    // Go neighFamily.specs.
    private static List<SysctlSpec> NeighSpecs(string dir, NetworkProtocolNumber protocol, int id1, int id2, int id3)
    {
        (string Name, int Def, int Id)[] files =
        [
            ("gc_thresh1", DefaultNeighborGCThresh1, id1),
            ("gc_thresh2", DefaultNeighborGCThresh2, id2),
            ("gc_thresh3", DefaultNeighborGCThresh3, id3),
        ];
        var specs = new List<SysctlSpec>(files.Length);
        foreach ((string name, int def, int id) in files)
        {
            specs.Add(Spec(id, SysctlScope.Net, name, dir + "/" + name, def.ToString(System.Globalization.CultureInfo.InvariantCulture),
                IntVecParser(1, 0, int.MaxValue, null),
                (stk, st) => stk is ISysctlApplyStack s
                    ? s.SetNeighborGCThresholds(protocol,
                        StoredInt(st, dir + "/gc_thresh1", DefaultNeighborGCThresh1),
                        StoredInt(st, dir + "/gc_thresh2", DefaultNeighborGCThresh2),
                        StoredInt(st, dir + "/gc_thresh3", DefaultNeighborGCThresh3))
                    : Errno.NOERRNO));
        }
        return specs;
    }

    // Go conntrackNetfilterSpecs.
    private static List<SysctlSpec> ConntrackNetfilterSpecs()
    {
        var specs = new List<SysctlSpec>();
        for (int i = 0; i < s_conntrackTimeoutFiles.Length; i++)
        {
            (string name, ConntrackTimeout timeout) = s_conntrackTimeoutFiles[i];
            string key = "netfilter/" + name;
            int def = (int)(ConnTrack.DefaultConntrackTimeout(timeout).Nanoseconds() / 1_000_000_000L);
            specs.Add(Spec(ConntrackTimeoutBase + i, SysctlScope.Net, name, key, def.ToString(System.Globalization.CultureInfo.InvariantCulture),
                IntVecParser(1, 0, MaxSysctlSeconds, null),
                (s, st) =>
                {
                    if (s is ISysctlApplyStack cs)
                    {
                        cs.SetConntrackTimeout(timeout, StoredInt(st, key, def) * 1_000_000_000L);
                    }
                    return Errno.NOERRNO;
                }));
        }
        const string maxRetransKey = "netfilter/nf_conntrack_tcp_max_retrans";
        specs.Add(Spec(ConntrackTCPMaxRetrans, SysctlScope.Net, "nf_conntrack_tcp_max_retrans", maxRetransKey, "3",
            IntVecParser(1, 0, byte.MaxValue, null),
            (s, st) =>
            {
                if (s is ISysctlApplyStack cs)
                {
                    cs.SetConntrackTCPMaxRetrans((byte)StoredInt(st, maxRetransKey, 3));
                }
                return Errno.NOERRNO;
            }));
        return specs;
    }

    /// <summary>The spec with id, or null (Go sysctlFile.spec).</summary>
    internal static SysctlSpec? SpecOf(int id) => s_sysctlTable.GetValueOrDefault(id);

    /// <summary>The node values of k (Go nodeStore).</summary>
    internal static ValueStore NodeStore(KernelT k) => s_nodeStores.GetValue(k, _ => new ValueStore());

    /// <summary>Makes s the node sysctl values of k (Go attachNodeStore).</summary>
    internal static void AttachNodeStore(KernelT k, ValueStore s) => s_nodeStores.AddOrUpdate(k, s);

    /// <summary>The network namespace of the caller (Go sysctlNamespace).</summary>
    internal static Namespace? SysctlNamespace(IContext ctx)
    {
        if (KernelT.TaskFromContext(ctx) is { } t)
        {
            return t.NetworkNamespace();
        }
        return KernelT.KernelFromContext(ctx)?.RootNetworkNamespace();
    }

    /// <summary>The network stack of the caller, or fallback (Go sysctlStack).</summary>
    internal static IStack? SysctlStack(IContext ctx, IStack? fallback)
    {
        if (SysctlNamespace(ctx) is { } ns && ns.Stack() is { } s)
        {
            return s;
        }
        return fallback ?? Inet.Inet.StackFromContext(ctx);
    }

    /// <summary>Reads the text of a sysctl write (Go readSysctlText).</summary>
    internal static Errno ReadSysctlText(IContext ctx, IOSequence src, out string text, out long n)
    {
        text = "";
        n = 0;
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        src = src.TakeFirst((long)HostArch.PageSize - 1);
        var buf = new byte[src.NumBytes];
        Errno err = src.CopyIn(ctx, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        text = Encoding.UTF8.GetString(buf);
        n = buf.Length;
        return Errno.NOERRNO;
    }


    // Go strings.Fields.
    internal static string[] Fields(string s) => s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    /// <summary>
    /// Returns a parser of up to count integers in [lo, hi] (Go
    /// intVecParser). Fields not written keep their value in cur.
    /// </summary>
    internal static Func<string, string, (string, Errno)> IntVecParser(int count, long lo, long hi, Action<long[]>? fix) => (text, cur) =>
    {
        string[] fields = Fields(text);
        if (fields.Length > count)
        {
            return ("", Errno.EINVAL);
        }
        var vals = new long[count];
        string[] curFields = Fields(cur);
        for (int i = 0; i < curFields.Length && i < count; i++)
        {
            GoText.TryParseInt(Encoding.UTF8.GetBytes(curFields[i]), 10, out vals[i]);
        }
        for (int i = 0; i < fields.Length; i++)
        {
            if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(fields[i]), 10, out long v) || v < lo || v > hi)
            {
                return ("", Errno.EINVAL);
            }
            vals[i] = v;
        }
        fix?.Invoke(vals);
        var parts = new string[count];
        for (int i = 0; i < count; i++)
        {
            parts[i] = vals[i].ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        return (string.Join("\t", parts), Errno.NOERRNO);
    };

    // Go parseReservedPorts.
    private static (string, Errno) ParseReservedPorts(string text, string cur)
    {
        var reserved = new bool[ushort.MaxValue + 1];
        string[] parts = text.Split(ch => ch == ',' || char.IsWhiteSpace(ch));
        foreach (string part in parts)
        {
            int dash = part.IndexOf('-');
            string loText = dash < 0 ? part : part[..dash];
            if (!GoText.TryParseUint(Encoding.UTF8.GetBytes(loText), 10, out ulong lo, 16))
            {
                return ("", Errno.EINVAL);
            }
            ulong hi = lo;
            if (dash >= 0)
            {
                if (!GoText.TryParseUint(Encoding.UTF8.GetBytes(part[(dash + 1)..]), 10, out hi, 16) || hi < lo)
                {
                    return ("", Errno.EINVAL);
                }
            }
            for (ulong p = lo; p <= hi; p++)
            {
                reserved[p] = true;
            }
        }
        var outParts = new List<string>();
        for (int p = 0; p < reserved.Length; p++)
        {
            if (!reserved[p])
            {
                continue;
            }
            int end = p;
            while (end + 1 < reserved.Length && reserved[end + 1])
            {
                end++;
            }
            outParts.Add(end == p ? p.ToString(System.Globalization.CultureInfo.InvariantCulture) : $"{p}-{end}");
            p = end;
        }
        return (string.Join(",", outParts), Errno.NOERRNO);
    }

    private static string[] Split(this string s, Func<char, bool> sep)
    {
        // Go strings.FieldsFunc.
        var parts = new List<string>();
        int start = -1;
        for (int i = 0; i < s.Length; i++)
        {
            if (sep(s[i]))
            {
                if (start >= 0)
                {
                    parts.Add(s[start..i]);
                    start = -1;
                }
            }
            else if (start < 0)
            {
                start = i;
            }
        }
        if (start >= 0)
        {
            parts.Add(s[start..]);
        }
        return [.. parts];
    }

    private static void FixPingGroupRange(long[] vals)
    {
        if (vals[1] < vals[0])
        {
            vals[0] = 1;
            vals[1] = 0;
        }
    }

    // Go storedInt.
    internal static int StoredInt(ISysctlStore st, string key, int def)
    {
        if (st.SysctlValue(key, out string text) && GoText.TryAtoi(text, out long v, out _))
        {
            return (int)v;
        }
        return def;
    }

    private static long StackSeconds(int seconds) => Math.Max(seconds, 1) * 1_000_000_000L;

    private static Errno ApplySynCookies(IStack stack, ISysctlStore st) =>
        stack is ISysctlApplyStack s ? s.SetTCPAlwaysUseSynCookies(StoredInt(st, "ipv4/tcp_syncookies", 1) == 2) : Errno.NOERRNO;

    private static Errno ApplyKeepalive(IStack stack, ISysctlStore st) =>
        stack is ISysctlApplyStack s
            ? s.SetTCPKeepaliveDefaults(
                StackSeconds(StoredInt(st, KeepaliveTimeKey, 7200)),
                StackSeconds(StoredInt(st, KeepaliveIntvlKey, 75)),
                Math.Min(Math.Max(StoredInt(st, KeepaliveProbesKey, 9), 1), MaxStackKeepaliveProbes))
            : Errno.NOERRNO;

    private static Errno ApplyFinTimeout(IStack stack, ISysctlStore st) =>
        stack is ISysctlApplyStack s ? s.SetTCPFinTimeout(StackSeconds(StoredInt(st, "ipv4/tcp_fin_timeout", 60))) : Errno.NOERRNO;

    /// <summary>
    /// Adds the sysctl files of the directory at path (Go
    /// filesystem.addNodeSysctlFiles).
    /// </summary>
    internal static void AddNodeSysctlFiles(IContext ctx, ProcFilesystem fs, Credentials root, KernelT k, IStack? stack, string path, Dictionary<string, KInode> files)
    {
        if (s_nodeSysctlSpecs.TryGetValue(path, out List<SysctlSpec>? specs))
        {
            foreach (SysctlSpec spec in specs)
            {
                ValueStore? nv = spec.Scope == SysctlScope.Node ? NodeStore(k) : null;
                Put(files, spec.Name, fs.NewInode(ctx, root, 0x1A4, new SysctlFile(spec.Id, nv)));
            }
        }
        AddConntrackFiles(ctx, fs, root, stack, path, files);
        switch (path)
        {
            case "kernel":
                foreach ((string name, KInode inode) in KmsgSysctlFiles(ctx, fs, root))
                {
                    Put(files, name, inode);
                }
                break;
            case "net/ipv4":
                Put(files, "ip_forward", fs.NewInode(ctx, root, 0x1A4, new NsForwarding(stack, SysNet.IPv4, false)));
                break;
            case "net/ipv4/conf/all":
                Put(files, "forwarding", fs.NewInode(ctx, root, 0x1A4, new NsForwarding(stack, SysNet.IPv4, false)));
                Put(files, "rp_filter", fs.NewInode(ctx, root, 0x1A4, new NsRPFilter(stack, false)));
                break;
            case "net/ipv4/conf/default":
                Put(files, "forwarding", fs.NewInode(ctx, root, 0x1A4, new NsForwarding(stack, SysNet.IPv4, true)));
                Put(files, "rp_filter", fs.NewInode(ctx, root, 0x1A4, new NsRPFilter(stack, true)));
                break;
            case "net/ipv6/conf/all":
                Put(files, "forwarding", fs.NewInode(ctx, root, 0x1A4, new NsForwarding(stack, SysNet.IPv6, false)));
                break;
            case "net/ipv6/conf/default":
                Put(files, "forwarding", fs.NewInode(ctx, root, 0x1A4, new NsForwarding(stack, SysNet.IPv6, true)));
                break;
        }
    }

    // Adds or replaces the file name. A replaced file goes last: the
    // directory orders its files by inode number, and the new inode has the
    // highest one.
    private static void Put(Dictionary<string, KInode> files, string name, KInode inode)
    {
        if (files.Remove(name))
        {
            // A removed entry's slot takes the next add: rebuild to keep order.
            KeyValuePair<string, KInode>[] rest = [.. files];
            files.Clear();
            foreach ((string k, KInode v) in rest)
            {
                files[k] = v;
            }
        }
        files[name] = inode;
    }

    // Go filesystem.addConntrackFiles.
    private static void AddConntrackFiles(IContext ctx, ProcFilesystem fs, Credentials root, IStack? stack, string path, Dictionary<string, KInode> files)
    {
        switch (path)
        {
            case "net":
                Put(files, "nf_conntrack_max", fs.NewInode(ctx, root, 0x1A4, new ConntrackMaxFile(stack)));
                break;
            case "net/netfilter":
                Put(files, "nf_conntrack_max", fs.NewInode(ctx, root, 0x1A4, new ConntrackMaxFile(stack)));
                Put(files, "nf_conntrack_count", fs.NewInode(ctx, root, 0x124, new ConntrackCountFile(stack, false)));
                Put(files, "nf_conntrack_buckets", fs.NewInode(ctx, root, 0x124, new ConntrackCountFile(stack, true)));
                break;
        }
    }

    // Go filesystem.kmsgSysctlFiles.
    private static Dictionary<string, KInode> KmsgSysctlFiles(IContext ctx, ProcFilesystem fs, Credentials root) => new()
    {
        ["dmesg_restrict"] = fs.NewInode(ctx, root, 0x1A4, new KmsgSysctl(KmsgSysctlKind.DmesgRestrict)),
        ["printk_devkmsg"] = fs.NewInode(ctx, root, 0x1A4, new KmsgSysctl(KmsgSysctlKind.PrintkDevkmsg)),
        ["printk"] = fs.NewInode(ctx, root, 0x1A4, new KmsgSysctl(KmsgSysctlKind.Printk)),
    };
}

/// <summary>A sysctl backed by a store (Go sysctlFile).</summary>
internal sealed partial class SysctlFile(int id, ValueStore? nodeValues) : DynamicInode, IWritableDynamicBytesSource
{
    internal int SavedId => id;

    internal ValueStore? SavedNodeValues => nodeValues;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        SysctlSpec? spec = SysNode.SpecOf(id);
        if (spec is null)
        {
            return Errno.ENOENT;
        }
        return spec.WithStore(ctx, nodeValues, (st, _) =>
        {
            if (!st.SysctlValue(spec.Key, out string v))
            {
                v = spec.Def;
            }
            ProcText.WriteString(buf, v);
            ProcText.WriteByte(buf, (byte)'\n');
            return Errno.NOERRNO;
        });
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0)
        {
            return Errno.EINVAL;
        }
        SysctlSpec? spec = SysNode.SpecOf(id);
        if (spec is null)
        {
            return Errno.ENOENT;
        }
        Errno err = SysNode.ReadSysctlText(ctx, src, out string text, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        lock (SysNode.SysctlWriteMu)
        {
            err = spec.WithStore(ctx, nodeValues, (st, stack) =>
            {
                bool had = st.SysctlValue(spec.Key, out string old);
                string cur = had ? old : spec.Def;
                (string val, Errno perr) = spec.Parse(text, cur);
                if (perr != Errno.NOERRNO)
                {
                    return perr;
                }
                st.SetSysctlValue(spec.Key, val);
                if (spec.Apply is null || stack is null)
                {
                    return Errno.NOERRNO;
                }
                Errno aerr = spec.Apply(stack, st);
                if (aerr != Errno.NOERRNO)
                {
                    st.SetSysctlValue(spec.Key, cur);
                    return aerr;
                }
                return Errno.NOERRNO;
            });
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = c;
        return Errno.NOERRNO;
    }
}

/// <summary>conf/{all,default}/forwarding of a namespace (Go nsForwarding).</summary>
internal sealed class NsForwarding(IStack? stack, NetworkProtocolNumber protocol, bool isDefault) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack? SavedStack => stack;
    internal NetworkProtocolNumber SavedProtocol => protocol;
    internal bool SavedIsDefault => isDefault;

    private Errno Switches(IContext ctx, out IForwardingStack? s)
    {
        s = SysNode.SysctlStack(ctx, stack) as IForwardingStack;
        return s is null ? Errno.ENOENT : Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Errno err = Switches(ctx, out IForwardingStack? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Linux preserves the written integer; this file reports a boolean,
        // so a nonzero value such as "2" is read back as "1".
        buf.Write(s!.Forwarding(protocol, isDefault) ? "1\n"u8 : "0\n"u8);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        Errno err = SysctlWrite.ReadOne(ctx, src, offset, out int v, out n);
        if (err != Errno.NOERRNO || n == 0)
        {
            n = 0;
            return err;
        }
        err = Switches(ctx, out IForwardingStack? s);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        lock (SysNode.SysctlWriteMu)
        {
            err = s!.SetForwardingSwitch(protocol, isDefault, v != 0);
        }
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>nf_conntrack_max (Go conntrackMaxFile).</summary>
internal sealed class ConntrackMaxFile(IStack? stack) : DynamicInode, IWritableDynamicBytesSource
{
    // The stack, for the state model.
    internal IStack? SavedStack => stack;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (SysNode.SysctlStack(ctx, stack) is not IConntrackStack s)
        {
            return Errno.ENOENT;
        }
        ProcText.WriteInt(buf, s.ConntrackMax());
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0)
        {
            return Errno.EINVAL;
        }
        Errno err = SysNode.ReadSysctlText(ctx, src, out string text, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        if (KernelT.KernelFromContext(ctx) is { } k)
        {
            if (SysNode.SysctlNamespace(ctx) is { } ns && ns != k.RootNetworkNamespace())
            {
                return Errno.EACCES;
            }
        }
        if (SysNode.SysctlStack(ctx, stack) is not IConntrackStack s)
        {
            return Errno.ENOENT;
        }
        lock (SysNode.SysctlWriteMu)
        {
            (string val, Errno perr) = SysNode.IntVecParser(1, int.MinValue, int.MaxValue, null)(text, s.ConntrackMax().ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (perr != Errno.NOERRNO)
            {
                return perr;
            }
            GoText.TryParseInt(Encoding.UTF8.GetBytes(val), 10, out long v, 32);
            s.SetConntrackMax((int)v);
        }
        n = c;
        return Errno.NOERRNO;
    }
}

/// <summary>nf_conntrack_count and nf_conntrack_buckets (Go conntrackCountFile).</summary>
internal sealed class ConntrackCountFile(IStack? stack, bool buckets) : DynamicInode
{
    // The stack and the buckets flag, for the state model.
    internal IStack? SavedStack => stack;

    internal bool SavedBuckets => buckets;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (SysNode.SysctlStack(ctx, stack) is not IConntrackStack s)
        {
            return Errno.ENOENT;
        }
        ProcText.WriteInt(buf, buckets ? s.ConntrackBuckets() : s.ConntrackCount());
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }
}

/// <summary>The kmsg sysctls (Go kmsgSysctlKind).</summary>
internal enum KmsgSysctlKind
{
    // kernel/dmesg_restrict, 0 or 1.
    DmesgRestrict,

    // kernel/printk_devkmsg: on, off, or ratelimit.
    PrintkDevkmsg,

    // kernel/printk: console_loglevel, default_message_loglevel,
    // minimum_console_loglevel, and default_console_loglevel.
    Printk,
}

/// <summary>kernel/dmesg_restrict, printk_devkmsg, and printk (Go kmsgSysctl).</summary>
internal sealed partial class KmsgSysctl(KmsgSysctlKind kind) : DynamicInode, IWritableDynamicBytesSource
{
    internal KmsgSysctlKind SavedKind => kind;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (KernelT.KernelFromContext(ctx) is not { } k)
        {
            return Errno.ENOENT;
        }
        KernelLogSettings klog = KernelLogSettings.Of(k);
        switch (kind)
        {
            case KmsgSysctlKind.DmesgRestrict:
                buf.Write(klog.DmesgRestrict() ? "1\n"u8 : "0\n"u8);
                break;
            case KmsgSysctlKind.PrintkDevkmsg:
                ProcText.WriteString(buf, KernelLogSettings.ModeString(klog.DevkmsgMode()));
                ProcText.WriteByte(buf, (byte)'\n');
                break;
            case KmsgSysctlKind.Printk:
                int[] levels = klog.Levels();
                ProcText.WriteInt(buf, levels[0]);
                for (int i = 1; i < levels.Length; i++)
                {
                    ProcText.WriteByte(buf, (byte)'\t');
                    ProcText.WriteInt(buf, levels[i]);
                }
                ProcText.WriteByte(buf, (byte)'\n');
                break;
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0)
        {
            return Errno.EINVAL;
        }
        if (KernelT.KernelFromContext(ctx) is not { } k)
        {
            return Errno.ENOENT;
        }
        Errno err = SysNode.ReadSysctlText(ctx, src, out string text, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        KernelLogSettings klog = KernelLogSettings.Of(k);
        lock (SysNode.SysctlWriteMu)
        {
            switch (kind)
            {
                case KmsgSysctlKind.DmesgRestrict:
                {
                    Credentials creds = AuthPkg.CredentialsFromContext(ctx);
                    UserNamespace rootNS = k.RootUserNamespace() ?? creds.UserNamespace;
                    if (!creds.HasCapabilityIn(new Capability(Linux.CAP_SYS_ADMIN), rootNS))
                    {
                        return Errno.EPERM;
                    }
                    (string val, Errno perr) = SysNode.IntVecParser(1, 0, 1, null)(text, klog.DmesgRestrict() ? "1" : "0");
                    if (perr != Errno.NOERRNO)
                    {
                        return perr;
                    }
                    klog.SetDmesgRestrict(val == "1");
                    break;
                }
                case KmsgSysctlKind.PrintkDevkmsg:
                {
                    int nl = text.IndexOf('\n');
                    string line = nl < 0 ? text : text[..nl];
                    if (!KernelLogSettings.ParseDevkmsgMode(line, out DevkmsgMode mode))
                    {
                        return Errno.EINVAL;
                    }
                    klog.SetDevkmsgMode(mode);
                    break;
                }
                case KmsgSysctlKind.Printk:
                {
                    int[] cur = klog.Levels();
                    string curText = string.Join("\t", cur);
                    (string val, Errno perr) = SysNode.IntVecParser(4, int.MinValue, int.MaxValue, null)(text, curText);
                    if (perr != Errno.NOERRNO)
                    {
                        return perr;
                    }
                    var levels = new int[4];
                    string[] fields = SysNode.Fields(val);
                    for (int i = 0; i < fields.Length && i < 4; i++)
                    {
                        GoText.TryAtoi(fields[i], out long lv, out _);
                        levels[i] = (int)lv;
                    }
                    klog.SetLevels(levels);
                    break;
                }
            }
        }
        n = c;
        return Errno.NOERRNO;
    }
}
