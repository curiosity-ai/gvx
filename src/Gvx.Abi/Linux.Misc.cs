// Port of pkg/abi/linux/{capability,tty,ioctl,socket,seccomp,utsname,sched,
// errqueue,netdevice,iouring}.go (functions and methods).

using System.Globalization;
using System.Text;

namespace Gvx.Abi;

public static partial class Linux
{
    internal const byte DisabledCharValue = 0;

    internal static readonly string[] s_capNames =
    [
        "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
        "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE",
        "CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
        "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT",
        "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME",
        "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL",
        "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
        "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ",
    ];

    /// <summary>Parses a capability name such as CAP_CHOWN.</summary>
    public static bool CapabilityFromString(string capability, out Capability cp)
    {
        for (long c = 0; c <= CAP_LAST_CAP; c++)
        {
            if (new Capability(c).ToString() == capability)
            {
                cp = c;
                return true;
            }
        }
        cp = -1;
        return false;
    }

    /// <summary>Returns every valid capability in ascending order.</summary>
    public static Capability[] AllCapabilities()
    {
        var all = new Capability[CAP_LAST_CAP + 1];
        for (long c = 0; c <= CAP_LAST_CAP; c++)
        {
            all[c] = c;
        }
        return all;
    }

    /// <summary>Returns the control character for a letter: A is 1, B is 2.</summary>
    public static byte ControlCharacter(byte c) => (byte)(c - 'A' + 1);

    /// <summary>Encodes an ioctl request number.</summary>
    public static uint IOC(uint dir, uint typ, uint nr, uint size) =>
        dir << IOC_DIRSHIFT | typ << IOC_TYPESHIFT | nr << IOC_NRSHIFT | size << IOC_SIZESHIFT;

    /// <summary>Encodes an ioctl with no argument.</summary>
    public static uint IO(uint typ, uint nr) => IOC(IOC_NONE, typ, nr, 0);

    /// <summary>Encodes an ioctl that reads from the kernel.</summary>
    public static uint IOR(uint typ, uint nr, uint size) => IOC(IOC_READ, typ, nr, size);

    /// <summary>Encodes an ioctl that writes to the kernel.</summary>
    public static uint IOW(uint typ, uint nr, uint size) => IOC(IOC_WRITE, typ, nr, size);

    /// <summary>Encodes an ioctl that reads and writes.</summary>
    public static uint IOWR(uint typ, uint nr, uint size) => IOC(IOC_READ | IOC_WRITE, typ, nr, size);

    /// <summary>Extracts the number from an ioctl request.</summary>
    public static uint IOC_NR(uint nr) => (nr >> IOC_NRSHIFT) & ((1u << IOC_NRBITS) - 1);

    /// <summary>Extracts the size from an ioctl request.</summary>
    public static uint IOC_SIZE(uint nr) => (nr >> IOC_SIZESHIFT) & ((1u << IOC_SIZEBITS) - 1);

    /// <summary>Rounds x up to TPACKET_ALIGNMENT.</summary>
    public static uint TPacketAlign(uint x) => (x + TPACKET_ALIGNMENT - 1) & ~(uint)(TPACKET_ALIGNMENT - 1);

    /// <summary>Splits an I/O priority into class and data.</summary>
    public static (sbyte IOClass, ushort IOPrioData) UnwrapIOPrio(long ioprio) =>
        ((sbyte)((ioprio >> IOPRIO_CLASS_SHIFT) & IOPRIO_CLASS_MASK), (ushort)(ioprio & IOPRIO_PRIO_MASK));

    /// <summary>Returns the submission ring offsets of the gvx io_uring layout.</summary>
    public static IOSqRingOffsets PreComputedIOSqRingOffsets() => new()
    {
        Head = 0 + 0,
        Tail = 0 + 64,
        RingMask = 256,
        RingEntries = 264,
        Flags = 276,
        Dropped = 272,
    };

    /// <summary>Returns the completion ring offsets of the gvx io_uring layout.</summary>
    public static IOCqRingOffsets PreComputedIOCqRingOffsets() => new()
    {
        Head = 128 + 0,
        Tail = 128 + 64,
        RingMask = 260,
        RingEntries = 268,
        Overflow = 284,
        Flags = 280,
    };

    internal static ReadOnlySpan<byte> TrimNul(ReadOnlySpan<byte> s) => s.TrimEnd((byte)0);
}

public readonly partial record struct Capability
{
    /// <summary>Reports whether the capability is in [0, CAP_LAST_CAP].</summary>
    public bool Ok() => Value >= 0 && Value <= Linux.CAP_LAST_CAP;

    /// <summary>Returns the CAP_ name, or UNKNOWN.</summary>
    public override string ToString() =>
        (ulong)Value < (ulong)s_names.Length ? s_names[Value] : "UNKNOWN";

    /// <summary>Returns the name without the CAP_ prefix.</summary>
    public string TrimmedString()
    {
        string s = ToString();
        return s.StartsWith("CAP_", StringComparison.Ordinal) ? s[4..] : s;
    }

    private static readonly string[] s_names = Linux.s_capNames;
}

public partial struct VfsCapData
{
    /// <summary>Returns the 64-bit permitted set.</summary>
    public readonly ulong Permitted() => (ulong)PermittedHi << 32 | PermittedLo;

    /// <summary>Returns the 64-bit inheritable set.</summary>
    public readonly ulong Inheritable() => (ulong)InheritableHi << 32 | InheritableLo;

    /// <summary>Reports whether this is a revision 2 capability.</summary>
    public readonly bool IsRevision2() => (MagicEtc & Linux.VFS_CAP_REVISION_MASK) == Linux.VFS_CAP_REVISION_2;

    /// <summary>Returns the xattr encoding (Go: ToString returns the bytes).</summary>
    public readonly byte[] ToBytes() => Marshalling.Marshaller.Marshal(this);
}

public partial struct VfsNsCapData
{
    /// <summary>Converts to revision 3 with the given root ID.</summary>
    public void ConvertToV3(uint rootid)
    {
        RootID = rootid;
        if (VfsCapData.IsRevision2())
        {
            VfsCapData.MagicEtc = Linux.VFS_CAP_REVISION_3 | VfsCapData.MagicEtc & Linux.VFS_CAP_FLAGS_EFFECTIVE;
        }
    }

    /// <summary>Converts to revision 2.</summary>
    public void ConvertToV2()
    {
        RootID = 0;
        if (!VfsCapData.IsRevision2())
        {
            VfsCapData.MagicEtc = Linux.VFS_CAP_REVISION_2 | VfsCapData.MagicEtc & Linux.VFS_CAP_FLAGS_EFFECTIVE;
        }
    }

    /// <summary>Returns the xattr encoding: 20 bytes for revision 2, 24 otherwise.</summary>
    public readonly byte[] ToBytes() =>
        VfsCapData.IsRevision2() ? VfsCapData.ToBytes() : Marshalling.Marshaller.Marshal(this);
}

public partial struct KernelTermios
{
    /// <summary>Reports whether all input flags in flag are set.</summary>
    public readonly bool IEnabled(uint flag) => (InputFlags & flag) == flag;

    /// <summary>Reports whether all output flags in flag are set.</summary>
    public readonly bool OEnabled(uint flag) => (OutputFlags & flag) == flag;

    /// <summary>Reports whether all control flags in flag are set.</summary>
    public readonly bool CEnabled(uint flag) => (ControlFlags & flag) == flag;

    /// <summary>Reports whether all local flags in flag are set.</summary>
    public readonly bool LEnabled(uint flag) => (LocalFlags & flag) == flag;

    /// <summary>Returns the termios without speeds.</summary>
    public readonly Termios ToTermios() => new()
    {
        InputFlags = InputFlags,
        OutputFlags = OutputFlags,
        ControlFlags = ControlFlags,
        LocalFlags = LocalFlags,
        LineDiscipline = LineDiscipline,
        ControlCharacters = ControlCharacters,
    };

    /// <summary>Copies a termios in, keeping speeds.</summary>
    public void FromTermios(in Termios term)
    {
        InputFlags = term.InputFlags;
        OutputFlags = term.OutputFlags;
        ControlFlags = term.ControlFlags;
        LocalFlags = term.LocalFlags;
        LineDiscipline = term.LineDiscipline;
        ControlCharacters = term.ControlCharacters;
    }

    /// <summary>Reports whether cBytes is a single line-terminating character.</summary>
    public readonly bool IsTerminating(ReadOnlySpan<byte> cBytes)
    {
        if (cBytes.Length != 1)
        {
            return false;
        }
        byte c = cBytes[0];
        if (IsEOF(c))
        {
            return true;
        }
        if (c == Linux.DisabledCharValue)
        {
            return false;
        }
        if (c == '\n' || c == ControlCharacters[Linux.VEOL])
        {
            return true;
        }
        if (c == ControlCharacters[Linux.VEOL2])
        {
            return LEnabled(Linux.IEXTEN);
        }
        return false;
    }

    /// <summary>Reports whether c is the enabled EOF character.</summary>
    public readonly bool IsEOF(byte c) =>
        c == ControlCharacters[Linux.VEOF] && ControlCharacters[Linux.VEOF] != Linux.DisabledCharValue;
}

public readonly partial record struct BPFAction
{
    /// <summary>Returns the SECCOMP_RET_DATA part.</summary>
    public ushort Data() => (ushort)(Value & Linux.SECCOMP_RET_DATA);

    /// <summary>Returns the action with a new return code. Throws unless ERRNO or TRACE.</summary>
    public BPFAction WithReturnCode(ushort code)
    {
        uint baseAction = Value & Linux.SECCOMP_RET_ACTION_FULL;
        if (baseAction == Linux.SECCOMP_RET_ERRNO || baseAction == Linux.SECCOMP_RET_TRACE)
        {
            return new(baseAction | code);
        }
        throw new InvalidOperationException("WithReturnCode only valid for SECCOMP_RET_ERRNO and SECCOMP_RET_TRACE");
    }

    /// <summary>Formats the action as Go does.</summary>
    public override string ToString()
    {
        var c = CultureInfo.InvariantCulture;
        switch (Value & Linux.SECCOMP_RET_ACTION_FULL)
        {
            case Linux.SECCOMP_RET_KILL_PROCESS:
                return "kill process";
            case Linux.SECCOMP_RET_KILL_THREAD:
                return "kill thread";
            case Linux.SECCOMP_RET_TRAP:
                return Data() == 0 ? "trap" : "trap (data=" + Hex(Data()) + ")";
            case Linux.SECCOMP_RET_ERRNO:
                return "return errno=" + Hex(Data());
            case Linux.SECCOMP_RET_TRACE:
                return Data() == 0 ? "trace" : "trace (data=" + Hex(Data()) + ")";
            case Linux.SECCOMP_RET_LOG:
                return "log";
            case Linux.SECCOMP_RET_ALLOW:
                return "allow";
            case Linux.SECCOMP_RET_USER_NOTIF:
                return "unotify";
        }
        return "invalid action: " + Hex(Value);

        string Hex(ulong v) => "0x" + v.ToString("x", c);
    }
}

public partial struct SeccompData
{
    /// <summary>Formats the data as Go does.</summary>
    public override readonly string ToString()
    {
        var c = CultureInfo.InvariantCulture;
        static string H(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);
        return string.Create(c, $"sysno={Nr} arch={H(Arch)} rip={H(InstructionPointer)} args=[{H(Args[0])} {H(Args[1])} {H(Args[2])} {H(Args[3])} {H(Args[4])} {H(Args[5])}]");
    }
}

public partial struct UtsName
{
    /// <summary>Formats the names as Go does. Bytes are decoded as UTF-8.</summary>
    public override readonly string ToString()
    {
        static string S(ReadOnlySpan<byte> s) => Encoding.UTF8.GetString(Linux.TrimNul(s));
        return $"{{Sysname: {S(Sysname)}, Nodename: {S(Nodename)}, Release: {S(Release)}, Version: {S(Version)}, Machine: {S(Machine)}, Domainname: {S(Domainname)}}}";
    }
}

public partial struct IFReq
{
    /// <summary>Returns the interface name up to the first NUL.</summary>
    public readonly ByteString Name()
    {
        ReadOnlySpan<byte> n = IFName;
        int i = n.IndexOf((byte)0);
        return new ByteString(i < 0 ? n : n[..i]);
    }

    /// <summary>Sets the interface name, truncating and zero-filling.</summary>
    public void SetName(ReadOnlySpan<byte> name)
    {
        Span<byte> d = IFName;
        int n = Math.Min(name.Length, d.Length);
        name[..n].CopyTo(d);
        d[n..].Clear();
    }
}

public partial struct SockErrCMsgIPv4
{
    /// <summary>The control message level.</summary>
    public static uint CMsgLevel() => Linux.SOL_IP;

    /// <summary>The control message type.</summary>
    public static uint CMsgType() => Linux.IP_RECVERR;
}

public partial struct SockErrCMsgIPv6
{
    /// <summary>The control message level.</summary>
    public static uint CMsgLevel() => Linux.SOL_IPV6;

    /// <summary>The control message type.</summary>
    public static uint CMsgType() => Linux.IPV6_RECVERR;
}
