// Port of pkg/ebpf/ebpf.go and types.go.

using Gvx.Abi;

namespace Gvx.Ebpf;

/// <summary>A sequential, globally unique ID of an eBPF program (Go <c>ebpf.BPFID</c>).</summary>
public readonly record struct BPFID(uint Value);

/// <summary>An eBPF program from user space that has not been validated (Go <c>ebpf.UnverifiedProgram</c>).</summary>
public readonly struct UnverifiedProgram(EBPFInstruction[] instructions)
{
    private readonly EBPFInstruction[] _instructions = instructions;

    /// <summary>The instructions. Immutable.</summary>
    public ReadOnlySpan<EBPFInstruction> Instructions => _instructions;

    /// <summary>
    /// Validates the program. No validation is performed yet, so the result
    /// must not be run. Never fails.
    /// </summary>
    public Program Validate(BPFID id, BPFProgramType progType) => new(_instructions, id, progType);
}

/// <summary>A validated eBPF program; every field is immutable (Go <c>ebpf.Program</c>).</summary>
public sealed class Program
{
    private readonly EBPFInstruction[] _instructions;
    private readonly BPFID _id;
    private readonly BPFProgramType _progType;

    internal Program(EBPFInstruction[] instructions, BPFID id, BPFProgramType progType)
    {
        _instructions = instructions;
        _id = id;
        _progType = progType;
    }

    /// <summary>The instructions.</summary>
    public ReadOnlySpan<EBPFInstruction> Instructions => _instructions;

    /// <summary>The unique identifier of the program.</summary>
    public BPFID ID() => _id;

    /// <summary>The program type.</summary>
    public BPFProgramType ProgType() => _progType;
}

/// <summary>A subsystem's subset of attachment types (Go <c>ebpf.AttachType</c>).</summary>
public interface IAttachType
{
    /// <summary>
    /// The program type that expects to attach here (Linux
    /// kernel/bpf/syscall.c:attach_type_to_prog_type()).
    /// </summary>
    BPFProgramType MatchingProgType();
}

/// <summary>An attachment type that is valid for a cgroup eBPF program (Go <c>ebpf.CgroupAttachType</c>).</summary>
public readonly record struct CgroupAttachType(ulong Value) : IAttachType
{
    public static readonly CgroupAttachType CGROUP_INET_INGRESS = new(0);

    public static readonly CgroupAttachType CGROUP_INET_EGRESS = new(1);

    public static readonly CgroupAttachType CGROUP_INET_SOCK_CREATE = new(2);

    public static readonly CgroupAttachType CGROUP_SOCK_OPS = new(3);

    public static readonly CgroupAttachType CGROUP_DEVICE = new(4);

    public static readonly CgroupAttachType CGROUP_INET4_BIND = new(5);

    public static readonly CgroupAttachType CGROUP_INET6_BIND = new(6);

    public static readonly CgroupAttachType CGROUP_INET4_CONNECT = new(7);

    public static readonly CgroupAttachType CGROUP_INET6_CONNECT = new(8);

    public static readonly CgroupAttachType CGROUP_UNIX_CONNECT = new(9);

    public static readonly CgroupAttachType CGROUP_INET4_POST_BIND = new(10);

    public static readonly CgroupAttachType CGROUP_INET6_POST_BIND = new(11);

    public static readonly CgroupAttachType CGROUP_UDP4_SENDMSG = new(12);

    public static readonly CgroupAttachType CGROUP_UDP6_SENDMSG = new(13);

    public static readonly CgroupAttachType CGROUP_UNIX_SENDMSG = new(14);

    public static readonly CgroupAttachType CGROUP_SYSCTL = new(15);

    public static readonly CgroupAttachType CGROUP_UDP4_RECVMSG = new(16);

    public static readonly CgroupAttachType CGROUP_UDP6_RECVMSG = new(17);

    public static readonly CgroupAttachType CGROUP_UNIX_RECVMSG = new(18);

    public static readonly CgroupAttachType CGROUP_GETSOCKOPT = new(19);

    public static readonly CgroupAttachType CGROUP_SETSOCKOPT = new(20);

    public static readonly CgroupAttachType CGROUP_INET4_GETPEERNAME = new(21);

    public static readonly CgroupAttachType CGROUP_INET6_GETPEERNAME = new(22);

    public static readonly CgroupAttachType CGROUP_UNIX_GETPEERNAME = new(23);

    public static readonly CgroupAttachType CGROUP_INET4_GETSOCKNAME = new(24);

    public static readonly CgroupAttachType CGROUP_INET6_GETSOCKNAME = new(25);

    public static readonly CgroupAttachType CGROUP_UNIX_GETSOCKNAME = new(26);

    public static readonly CgroupAttachType CGROUP_INET_SOCK_RELEASE = new(27);

    /// <summary>The number of cgroup attachment types.</summary>
    public const ulong MAX_CGROUP_BPF_ATTACH_TYPE = 28;

    /// <inheritdoc/>
    public BPFProgramType MatchingProgType() => Value switch
    {
        0 or 1 => Linux.BPF_PROG_TYPE_CGROUP_SKB,
        2 or 27 or 10 or 11 => Linux.BPF_PROG_TYPE_CGROUP_SOCK,
        5 or 6 or 7 or 8 or 9 or 21 or 22 or 23 or 24 or 25 or 26 or 12 or 13 or 14 or 16 or 17 or 18 => Linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        3 => Linux.BPF_PROG_TYPE_SOCK_OPS,
        4 => Linux.BPF_PROG_TYPE_CGROUP_DEVICE,
        15 => Linux.BPF_PROG_TYPE_CGROUP_SYSCTL,
        19 or 20 => Linux.BPF_PROG_TYPE_CGROUP_SOCKOPT,
        _ => Linux.BPF_PROG_TYPE_UNSPEC,
    };
}

/// <summary>Package-level members of pkg/ebpf.</summary>
public static class Ebpf
{
    /// <summary>Returns an unverified program over instructions (Go <c>NewUnverifiedProgram</c>).</summary>
    public static UnverifiedProgram NewUnverifiedProgram(EBPFInstruction[] instructions) => new(instructions);

    /// <summary>
    /// Converts a raw attachment type from user space to the typed attachment
    /// type of its subsystem, or null if it is unknown or unsupported.
    /// </summary>
    public static IAttachType? ParseAttachmentType(BPFAttachType b) => b.Value switch
    {
            Linux.BPF_CGROUP_INET_INGRESS => CgroupAttachType.CGROUP_INET_INGRESS,
            Linux.BPF_CGROUP_INET_EGRESS => CgroupAttachType.CGROUP_INET_EGRESS,
            Linux.BPF_CGROUP_INET_SOCK_CREATE => CgroupAttachType.CGROUP_INET_SOCK_CREATE,
            Linux.BPF_CGROUP_SOCK_OPS => CgroupAttachType.CGROUP_SOCK_OPS,
            Linux.BPF_CGROUP_DEVICE => CgroupAttachType.CGROUP_DEVICE,
            Linux.BPF_CGROUP_INET4_BIND => CgroupAttachType.CGROUP_INET4_BIND,
            Linux.BPF_CGROUP_INET6_BIND => CgroupAttachType.CGROUP_INET6_BIND,
            Linux.BPF_CGROUP_INET4_CONNECT => CgroupAttachType.CGROUP_INET4_CONNECT,
            Linux.BPF_CGROUP_INET6_CONNECT => CgroupAttachType.CGROUP_INET6_CONNECT,
            Linux.BPF_CGROUP_UNIX_CONNECT => CgroupAttachType.CGROUP_UNIX_CONNECT,
            Linux.BPF_CGROUP_INET4_POST_BIND => CgroupAttachType.CGROUP_INET4_POST_BIND,
            Linux.BPF_CGROUP_INET6_POST_BIND => CgroupAttachType.CGROUP_INET6_POST_BIND,
            Linux.BPF_CGROUP_UDP4_SENDMSG => CgroupAttachType.CGROUP_UDP4_SENDMSG,
            Linux.BPF_CGROUP_UDP6_SENDMSG => CgroupAttachType.CGROUP_UDP6_SENDMSG,
            Linux.BPF_CGROUP_UNIX_SENDMSG => CgroupAttachType.CGROUP_UNIX_SENDMSG,
            Linux.BPF_CGROUP_SYSCTL => CgroupAttachType.CGROUP_SYSCTL,
            Linux.BPF_CGROUP_UDP4_RECVMSG => CgroupAttachType.CGROUP_UDP4_RECVMSG,
            Linux.BPF_CGROUP_UDP6_RECVMSG => CgroupAttachType.CGROUP_UDP6_RECVMSG,
            Linux.BPF_CGROUP_UNIX_RECVMSG => CgroupAttachType.CGROUP_UNIX_RECVMSG,
            Linux.BPF_CGROUP_GETSOCKOPT => CgroupAttachType.CGROUP_GETSOCKOPT,
            Linux.BPF_CGROUP_SETSOCKOPT => CgroupAttachType.CGROUP_SETSOCKOPT,
            Linux.BPF_CGROUP_INET4_GETPEERNAME => CgroupAttachType.CGROUP_INET4_GETPEERNAME,
            Linux.BPF_CGROUP_INET6_GETPEERNAME => CgroupAttachType.CGROUP_INET6_GETPEERNAME,
            Linux.BPF_CGROUP_UNIX_GETPEERNAME => CgroupAttachType.CGROUP_UNIX_GETPEERNAME,
            Linux.BPF_CGROUP_INET4_GETSOCKNAME => CgroupAttachType.CGROUP_INET4_GETSOCKNAME,
            Linux.BPF_CGROUP_INET6_GETSOCKNAME => CgroupAttachType.CGROUP_INET6_GETSOCKNAME,
            Linux.BPF_CGROUP_UNIX_GETSOCKNAME => CgroupAttachType.CGROUP_UNIX_GETSOCKNAME,
            Linux.BPF_CGROUP_INET_SOCK_RELEASE => CgroupAttachType.CGROUP_INET_SOCK_RELEASE,
        _ => null,
    };
}
