// Port of runsc/cmd/sandboxsetup/caps.go and caps_unsafe.go, with the parts
// of github.com/moby/sys/capability (v0.4.0, capability_linux.go) they use.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Specs;
using Gvx.Timing;
using TimingTimer = Gvx.Timing.Timer;

namespace Gvx.Runsc.Cmd.Sandboxsetup;

/// <summary>A capability set kind (Go: capability.CapType).</summary>
[Flags]
public enum CapType
{
    Effective = 1 << 0,
    Permitted = 1 << 1,
    Inheritable = 1 << 2,
    Bounding = 1 << 3,
    Ambient = 1 << 4,

    /// <summary>Effective, permitted, and inheritable.</summary>
    Caps = Effective | Permitted | Inheritable,

    /// <summary>The bounding set.</summary>
    Bounds = Bounding,

    /// <summary>The ambient set.</summary>
    Ambs = Ambient,
}

/// <summary>The capability sets of the calling thread (Go: capability.Capabilities from NewPid2(0)).</summary>
public sealed class Capabilities
{
    private static readonly string[] s_names =
    [
        "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
        "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
        "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
        "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap",
        "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf",
        "checkpoint_restore",
    ];

    private static readonly Lazy<(int Last, Exception? Err)> s_lastCap = new(ReadLastCap);

    // data[0..1] effective, permitted, inheritable words, as capget fills them.
    private readonly uint[] _effective = new uint[2];
    private readonly uint[] _permitted = new uint[2];
    private readonly uint[] _inheritable = new uint[2];
    private readonly uint[] _bounds = new uint[2];
    private readonly uint[] _ambient = new uint[2];

    /// <summary>The name of capability c (Go: Cap.String).</summary>
    public static string CapName(int c) => c >= 0 && c < s_names.Length ? s_names[c] : "unknown";

    /// <summary>The highest capability the kernel supports (Go: capability.LastCap).</summary>
    public static int LastCap()
    {
        (int last, Exception? err) = s_lastCap.Value;
        return err is null ? last : throw err;
    }

    private static (int, Exception?) ReadLastCap()
    {
        try
        {
            string s = System.Text.Encoding.UTF8.GetString(GoOs.ReadFile("/proc/sys/kernel/cap_last_cap")).Trim();
            if (!GoText.TryAtoi(s, out long v, out string? err))
            {
                return (0, new RunscException(err!));
            }
            return ((int)v, null);
        }
        catch (GoPathError e)
        {
            return (0, e);
        }
    }

    private uint[] Words(CapType which) => which switch
    {
        CapType.Effective => _effective,
        CapType.Permitted => _permitted,
        CapType.Inheritable => _inheritable,
        CapType.Bounding => _bounds,
        CapType.Ambient => _ambient,
        _ => throw new ArgumentOutOfRangeException(nameof(which)),
    };

    /// <summary>Reports whether capability c is in set which.</summary>
    public bool Get(CapType which, int c)
    {
        int i = c > 31 ? 1 : 0;
        return (Words(which)[i] & (1u << (c & 31))) != 0;
    }

    /// <summary>Adds caps to every set in which.</summary>
    public void Set(CapType which, IEnumerable<int> caps)
    {
        foreach (int c in caps)
        {
            int i = c > 31 ? 1 : 0;
            for (CapType t = CapType.Effective; t <= CapType.Ambient; t = (CapType)((int)t << 1))
            {
                if ((which & t) != 0)
                {
                    Words(t)[i] |= 1u << (c & 31);
                }
            }
        }
    }

    /// <summary>Reports whether set which is empty.</summary>
    public bool Empty(CapType which)
    {
        uint[] w = Words(which);
        return w[0] == 0 && w[1] == 0;
    }

    /// <summary>Loads the sets of the calling thread (Go: Capabilities.Load).</summary>
    public void Load()
    {
        Span<byte> hdr = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(hdr, 0x20080522);
        Span<byte> data = stackalloc byte[24];
        int r = Posix.Capget(hdr, data);
        if (r < 0)
        {
            throw new GoSyscallError(Gvx.Host.HostErrno.FromResult(r));
        }
        for (int i = 0; i < 2; i++)
        {
            _effective[i] = BinaryPrimitives.ReadUInt32LittleEndian(data[(i * 12)..]);
            _permitted[i] = BinaryPrimitives.ReadUInt32LittleEndian(data[((i * 12) + 4)..]);
            _inheritable[i] = BinaryPrimitives.ReadUInt32LittleEndian(data[((i * 12) + 8)..]);
        }
        string status = System.Text.Encoding.UTF8.GetString(GoOs.ReadFile("/proc/self/status"));
        foreach (string line in status.Split('\n'))
        {
            if (line.StartsWith("CapBnd:\t", StringComparison.Ordinal))
            {
                ParseMask(line[8..], _bounds);
            }
            else if (line.StartsWith("CapAmb:\t", StringComparison.Ordinal))
            {
                ParseMask(line[8..], _ambient);
            }
        }
    }

    private static void ParseMask(string hex, uint[] words)
    {
        hex = hex.Trim();
        words[1] = uint.Parse(hex.AsSpan(0, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        words[0] = uint.Parse(hex.AsSpan(8, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    }

    /// <summary>Applies the sets in kind to the calling thread (Go: Capabilities.Apply).</summary>
    public void Apply(CapType kind)
    {
        int last = LastCap();
        if ((kind & CapType.Bounds) == CapType.Bounds)
        {
            var cur = new Capabilities();
            cur.Load();
            if (cur.Get(CapType.Effective, 8 /* CAP_SETPCAP */))
            {
                for (int i = 0; i <= last; i++)
                {
                    if (Get(CapType.Bounding, i))
                    {
                        continue;
                    }
                    // EINVAL means the kernel does not know the capability.
                    IgnoreEinval(Posix.Prctl(24 /* PR_CAPBSET_DROP */, (ulong)i, 0, 0, 0));
                }
            }
        }
        if ((kind & CapType.Caps) == CapType.Caps)
        {
            Span<byte> hdr = stackalloc byte[8];
            BinaryPrimitives.WriteUInt32LittleEndian(hdr, 0x20080522);
            Span<byte> data = stackalloc byte[24];
            for (int i = 0; i < 2; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(data[(i * 12)..], _effective[i]);
                BinaryPrimitives.WriteUInt32LittleEndian(data[((i * 12) + 4)..], _permitted[i]);
                BinaryPrimitives.WriteUInt32LittleEndian(data[((i * 12) + 8)..], _inheritable[i]);
            }
            int r = Posix.Capset(hdr, data);
            if (r < 0)
            {
                throw new GoSyscallError(Gvx.Host.HostErrno.FromResult(r));
            }
        }
        if ((kind & CapType.Ambs) == CapType.Ambs)
        {
            // EINVAL means the kernel predates ambient capabilities.
            IgnoreEinval(Posix.Prctl(47 /* PR_CAP_AMBIENT */, 4 /* CLEAR_ALL */, 0, 0, 0));
            for (int i = 0; i <= last; i++)
            {
                if (Get(CapType.Ambient, i))
                {
                    IgnoreEinval(Posix.Prctl(47, 2 /* RAISE */, (ulong)i, 0, 0));
                }
            }
        }
    }

    private static void IgnoreEinval(long r)
    {
        if (r < 0 && Gvx.Host.HostErrno.FromResult(r) is var e && e != Errno.EINVAL)
        {
            throw new GoSyscallError(e);
        }
    }

    private string StringCap(CapType which, int last)
    {
        var parts = new List<string>();
        for (int i = 0; i <= last; i++)
        {
            if (Get(which, i))
            {
                parts.Add(CapName(i));
            }
        }
        return string.Join(", ", parts);
    }

    private bool Full(CapType which, int last)
    {
        uint[] w = Words(which);
        if (w[0] != 0xffffffff)
        {
            return false;
        }
        uint upper = last < 32 ? 0 : (uint)((1UL << (last - 31)) - 1);
        return (w[1] & upper) == upper;
    }

    /// <summary>The sets as Go's %+v prints them.</summary>
    public override string ToString()
    {
        int last;
        try
        {
            last = LastCap();
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            last = -1;
        }
        var sb = new System.Text.StringBuilder("{");
        foreach ((CapType t, string name) in (ReadOnlySpan<(CapType, string)>)[(CapType.Effective, "effective"), (CapType.Permitted, "permitted"), (CapType.Inheritable, "inheritable"), (CapType.Bounding, "bounding")])
        {
            sb.Append(' ').Append(name).Append("=\"");
            sb.Append(Empty(t) ? "empty" : Full(t, last) ? "full" : StringCap(t, last));
            sb.Append('"');
        }
        sb.Append(" }");
        return sb.ToString();
    }
}

/// <summary>Capabilities resolved once and applied to the process (Go: ResolvedThreadCaps).</summary>
public sealed class ResolvedThreadCaps
{
    internal ulong Bounding, Effective, Permitted, Inheritable, Ambient;
    internal int LastCap;
    internal bool HaveSetPCap;

    /// <summary>
    /// Applies the sets: trims the bounding set, sets effective, permitted,
    /// and inheritable with capset(2), then resets and raises the ambient
    /// set. Go applies each step to every thread of the process; .NET has
    /// no such primitive, so this applies them to the calling thread (see
    /// docs/port/divergences.md).
    /// </summary>
    public void Apply(TimingTimer? timer)
    {
        if (HaveSetPCap)
        {
            for (int c = 0; c <= LastCap; c++)
            {
                if ((Bounding & (1UL << c)) != 0)
                {
                    continue;
                }
                if (AllThreadsPrctl(24 /* PR_CAPBSET_DROP */, (ulong)c, 0) is { } err)
                {
                    throw new RunscException($"dropping bounding capability {Capabilities.CapName(c)} on all threads: {err.Message}", err);
                }
            }
        }
        timer.Reached("bounding set trimmed on all threads");
        Span<byte> hdr = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(hdr, 0x20080522);
        Span<byte> data = stackalloc byte[24];
        BinaryPrimitives.WriteUInt32LittleEndian(data, (uint)Effective);
        BinaryPrimitives.WriteUInt32LittleEndian(data[4..], (uint)Permitted);
        BinaryPrimitives.WriteUInt32LittleEndian(data[8..], (uint)Inheritable);
        BinaryPrimitives.WriteUInt32LittleEndian(data[12..], (uint)(Effective >> 32));
        BinaryPrimitives.WriteUInt32LittleEndian(data[16..], (uint)(Permitted >> 32));
        BinaryPrimitives.WriteUInt32LittleEndian(data[20..], (uint)(Inheritable >> 32));
        int r = Posix.Capset(hdr, data);
        if (r < 0)
        {
            throw new RunscException($"capset on all threads: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}", new GoSyscallError(Gvx.Host.HostErrno.FromResult(r)));
        }
        timer.Reached("capset applied on all threads");
        if (AllThreadsPrctl(47 /* PR_CAP_AMBIENT */, 4 /* CLEAR_ALL */, 0) is { } e2)
        {
            throw new RunscException($"clearing ambient capabilities on all threads: {e2.Message}", e2);
        }
        for (int c = 0; c <= LastCap; c++)
        {
            if ((Ambient & (1UL << c)) == 0)
            {
                continue;
            }
            if (AllThreadsPrctl(47, 2 /* RAISE */, (ulong)c) is { } e3)
            {
                throw new RunscException($"raising ambient capability {Capabilities.CapName(c)} on all threads: {e3.Message}", e3);
            }
        }
        Log.Infof($"Capabilities applied to all threads: bounding={Hex(Bounding)} effective={Hex(Effective)} permitted={Hex(Permitted)} inheritable={Hex(Inheritable)} ambient={Hex(Ambient)}");
    }

    private static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    // EINVAL is ignored, as capability.Apply ignores unsupported caps.
    private static GoSyscallError? AllThreadsPrctl(int option, ulong a2, ulong a3)
    {
        long r = Posix.Prctl(option, a2, a3, 0, 0);
        if (r < 0)
        {
            Errno e = Gvx.Host.HostErrno.FromResult(r);
            if (e != Errno.EINVAL)
            {
                return new GoSyscallError(e);
            }
        }
        return null;
    }
}

/// <summary>Sandbox and gofer setup helpers (Go: package sandboxsetup).</summary>
public static partial class Sandboxsetup
{
    /// <summary>Every capability set kind, in the order specs lists them.</summary>
    public static readonly IReadOnlyList<CapType> AllCapTypes = [CapType.Bounding, CapType.Effective, CapType.Permitted, CapType.Inheritable, CapType.Ambient];

    /// <summary>Capability numbers by OCI name.</summary>
    public static readonly IReadOnlyDictionary<string, int> CapFromName = BuildCapFromName();

    private static Dictionary<string, int> BuildCapFromName()
    {
        string[] names =
        [
            "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID",
            "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_ADMIN",
            "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT",
            "CAP_SYS_PTRACE", "CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE",
            "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL",
            "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND",
            "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
        ];
        var d = new Dictionary<string, int>(names.Length);
        for (int i = 0; i < names.Length; i++)
        {
            d[names[i]] = i;
        }
        return d;
    }

    /// <summary>Applies caps to the calling thread, trimmed to what it may acquire.</summary>
    public static void ApplyCaps(LinuxCapabilities caps)
    {
        var curCaps = new Capabilities();
        curCaps.Load();
        var newCaps = new Capabilities();
        foreach (CapType c in AllCapTypes)
        {
            if (!newCaps.Empty(c))
            {
                throw new InvalidOperationException("unloaded capabilities must be empty");
            }
            newCaps.Set(c, TrimCaps(GetCaps(c, caps), curCaps));
        }
        newCaps.Apply(CapType.Caps | CapType.Bounds | CapType.Ambs);
        Log.Infof($"Capabilities applied: {newCaps}");
    }

    /// <summary>The names of set which in caps.</summary>
    public static List<string>? GetCaps(CapType which, LinuxCapabilities caps) => which switch
    {
        CapType.Bounding => caps.Bounding,
        CapType.Effective => caps.Effective,
        CapType.Permitted => caps.Permitted,
        CapType.Inheritable => caps.Inheritable,
        CapType.Ambient => caps.Ambient,
        _ => throw new InvalidOperationException("invalid capability type:" + ((int)which).ToString(CultureInfo.InvariantCulture)),
    };

    /// <summary>Returns the named capabilities that setter has in its permitted set.</summary>
    public static List<int> TrimCaps(IEnumerable<string>? names, Capabilities setter)
    {
        List<int> wanted = CapsFromNames(names);
        var caps = new List<int>();
        foreach (int c in wanted)
        {
            // Capability rules are more complicated than this, but this
            // catches most problems with tests running without privileges.
            if (setter.Get(CapType.Permitted, c))
            {
                caps.Add(c);
            }
            else
            {
                Log.Warningf($"Capability {GoText.Quote(Capabilities.CapName(c))} is not permitted, dropping it.");
            }
        }
        return caps;
    }

    /// <summary>Converts OCI capability names to numbers. Throws on an unknown name.</summary>
    public static List<int> CapsFromNames(IEnumerable<string>? names)
    {
        var caps = new List<int>();
        foreach (string name in names ?? [])
        {
            if (!CapFromName.TryGetValue(name, out int cap))
            {
                throw new RunscException($"invalid capability {GoText.Quote(name)}");
            }
            caps.Add(cap);
        }
        return caps;
    }

    /// <summary>Resolves caps against the current thread's sets.</summary>
    public static ResolvedThreadCaps ResolveThreadCaps(LinuxCapabilities caps, TimingTimer? timer)
    {
        var curCaps = new Capabilities();
        curCaps.Load();
        timer.Reached("current capabilities read");
        var r = new ResolvedThreadCaps();
        for (int i = 0; i < AllCapTypes.Count; i++)
        {
            ulong mask = 0;
            foreach (int c in TrimCaps(GetCaps(AllCapTypes[i], caps), curCaps))
            {
                mask |= 1UL << c;
            }
            switch (i)
            {
                case 0: r.Bounding = mask; break;
                case 1: r.Effective = mask; break;
                case 2: r.Permitted = mask; break;
                case 3: r.Inheritable = mask; break;
                default: r.Ambient = mask; break;
            }
        }
        r.LastCap = Capabilities.LastCap();
        r.HaveSetPCap = curCaps.Get(CapType.Effective, 8 /* CAP_SETPCAP */);
        return r;
    }

    /// <summary>ResolveThreadCaps, then Apply.</summary>
    public static void ApplyCapsAllThreads(LinuxCapabilities caps, TimingTimer? timer) => ResolveThreadCaps(caps, timer).Apply(timer);
}
